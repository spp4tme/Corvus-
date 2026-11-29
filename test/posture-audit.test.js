// AUDIT DE SÉCURITÉ du jalon 1.4 — chaque test exploite d'abord un problème (rouge), puis le correctif le ferme (vert).
//
// Point 1 (HAUTE) : les playbooks de correction fabriqués par Corvus étaient des playbooks ORDINAIRES. Un opérateur accordé sur l'hôte pouvait donc les
//   lancer par la route générique /api/automation/playbooks/:id/run : sans le nom d'hôte retapé, sans exigence « administrateur de l'hôte », sans la
//   vérification de l'accès par une nouvelle connexion (donc sans retour arrière) — et avec un paramètre « rid » libre, utilisé dans des chemins de fichiers.
//   Correctif : ces playbooks sont RÉSERVÉS (préfixe « Posture-fix »), refusés par la route générique pour tout le monde ; seul FixService les lance.
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startCorvus, CorvusClient, makeUser } from './helpers/corvus.js';
import { startFakeSshd } from './helpers/fake-sshd.js';
import { fakeHost, debianGood, K } from './helpers/posture-host.js';
import { FixService } from '../server/lib/posture/fixes.js';
import { remediationCatalog } from '../server/lib/posture/remediations.js';
import { isListing, isApply } from '../server/lib/posture/packages.js';
import { validateArgv } from '../server/lib/posture/readonly.js';
import { CHECKS } from '../server/lib/posture/checks.js';

const bashPath = (p) => p.replace(/\\/g, '/').replace(/^([A-Za-z]):/, (_m, d) => `/${d.toLowerCase()}`);

describe('audit 1.4 : correctifs non détournables', () => {
  let env; let ctx; let sshd; let admin; let op; let H; let dir; let conf;
  const mk = async (username, role, grants) => {
    const u = makeUser(env.corvus, { username, password: `mot-de-passe-${username}-test`, role });
    if (grants) ctx.users.setGrants(u.id, grants);
    const c = new CorvusClient(env.base, { corvus: env.corvus, user: u });
    assert.equal((await c.login()).status, 200);
    return c;
  };
  before(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'corvus-audit-'));
    fs.mkdirSync(path.join(dir, 'etc/ssh'), { recursive: true }); fs.mkdirSync(path.join(dir, 'var/tmp'), { recursive: true });
    conf = path.join(dir, 'etc/ssh/sshd_config'); fs.writeFileSync(conf, 'PermitRootLogin yes\n');
    sshd = await startFakeSshd();
    env = await startCorvus({ rateBackupPerMin: 1000 });
    ctx = env.corvus.ctx;
    H = ctx.hosts.create({ name: 'Serveur audit', hostname: '127.0.0.1', port: sshd.port, username: sshd.user, authType: 'password', password: sshd.password });
    admin = env.client; assert.equal((await admin.login()).status, 200);
    op = await mk('op-audit', 'operator', [{ scope: 'host', target: H.id, role: 'operator' }]);
    const f = debianGood();
    f[K(['sudo', '-n', 'sshd', '-T'])] = ['permitrootlogin yes\npasswordauthentication no\npermitemptypasswords no\nx11forwarding no\nmaxauthtries 4\nciphers aes256-gcm@openssh.com\nmacs hmac-sha2-512-etm@openssh.com\nkexalgorithms curve25519-sha256\n', 0];
    ctx.posture.execFor = () => fakeHost(f, { sudo: true });
    await ctx.posture.audit(H, {});
    ctx.automation.setEnabled(true, {});
    const prefix = bashPath(dir);
    ctx.fixes = new FixService({ automation: ctx.automation, runs: ctx.automationRuns, hosts: ctx.hosts, pool: ctx.pool, journal: ctx.journal, posture: ctx.posture, options: { prefix, sudo: 'never', check: 'true', reload: 'true', timerSec: 2 }, pollMs: 100, graceMs: 3000, execFor: () => (s, o) => ctx.pool.exec(H.id, s, o) });
  });
  after(async () => { await env?.close(); await sshd?.close(); fs.rmSync(dir, { recursive: true, force: true }); });

  test('POINT 1 — le playbook d\'une correction ne se lance PAS par la route générique (ni opérateur, ni administrateur), et reste invisible des opérateurs', async () => {
    const r = await admin.api('POST', `/api/hosts/${H.id}/posture/fix/ssh.root-login`, { confirm: true, hostName: H.name });
    assert.equal(r.status, 202, JSON.stringify(r.body));
    for (let i = 0; i < 200 && !['done', 'failed', 'rolled-back', 'lost'].includes(ctx.fixes.view(r.body.fixId).status); i += 1) await new Promise((x) => setTimeout(x, 50));
    const pb = ctx.automation.list().find((p) => /^(Correction|Posture-fix) /.test(p.name));
    assert.ok(pb, 'le playbook de correction existe (réservé)');
    const before = fs.readFileSync(conf, 'utf8');
    fs.writeFileSync(conf, 'PermitRootLogin yes\nPort 22\n');
    // l'opérateur ne le voit ni ne le lit ni ne le lance
    assert.ok(!(await op.api('GET', '/api/automation/playbooks')).body.playbooks.some((p) => p.id === pb.id), 'invisible pour un opérateur');
    for (const [nom, c] of [['opérateur', op], ['administrateur', admin]]) {
      const run = await c.api('POST', `/api/automation/playbooks/${pb.id}/run`, { confirm: true, values: { rid: 'abcd' } });
      assert.ok([403, 404, 409].includes(run.status), `${nom} : la route générique ne doit pas lancer une correction (reçu ${run.status})`);
      assert.notEqual(run.status, 202);
    }
    assert.equal(fs.readFileSync(conf, 'utf8'), 'PermitRootLogin yes\nPort 22\n', 'aucune modification de l\'hôte par la route générique');
    assert.equal(ctx.automationRuns.active.size, 0);
    void before;
  });

  test('POINT 1b — défense en profondeur : le script refuse un « rid » qui n\'est pas hexadécimal (chemins), dans chaque correction à filet', () => {
    const cat = remediationCatalog();
    for (const [key, r] of Object.entries(cat)) {
      if (!r.timer) continue;
      assert.match(r.steps[0].run, /case "\$RID" in \*\[!a-f0-9\]\*\)/, `${key} : rid non validé dans le script`);
    }
  });
});

describe('audit 1.4 : lecture seule, jamais de commande modifiante', () => {
  test('aucune commande du catalogue ne passe par un shell, ni ne contient d\'opérateur ; la liste d\'application ne sert JAMAIS à lire', () => {
    for (const c of CHECKS) for (const a of c.commands) {
      assert.equal(validateArgv(a).ok, true);
      // aucun opérateur shell dans un argument — sauf le programme awk FIXE (déjà validé à l'identique, entre quotes)
      if (!(a.includes('awk') && validateArgv(a).ok)) assert.ok(!a.some((x) => /[;&|`$(){}<>\\]/.test(x)), `${c.id} : ${JSON.stringify(a)}`);
      assert.equal(isApply(a), false, `${c.id} : une commande de lecture ne doit jamais être une commande d'application`);
    }
    for (const bad of [['apt-get', '-y', 'upgrade'], ['dnf', '-y', 'upgrade'], ['rm', '-rf', '/'], ['sh', '-c', 'id']]) assert.equal(isListing(bad), false);
  });

  test('un contrôle ne peut PAS faire lire les empreintes de mots de passe : /etc/shadow n\'est lisible que par le programme awk fixe', () => {
    assert.equal(validateArgv(['cat', '/etc/shadow']).ok, false);
    assert.equal(validateArgv(['sudo', '-n', 'cat', '/etc/shadow']).ok, false);
    assert.equal(validateArgv(['awk', '-F:', '{ print $2 }', '/etc/shadow']).ok, false);
    assert.equal(validateArgv(['sudo', '-n', 'awk', '-F:', '$2 == "" { print $1 }', '/etc/shadow']).ok, true);
  });
});

describe('audit 1.4 : noms réservés et bornes', () => {
  let env; let admin;
  before(async () => { env = await startCorvus({ rateBackupPerMin: 1000 }); admin = env.client; assert.equal((await admin.login()).status, 200); });
  after(() => env?.close());

  test('un administrateur ne peut ni créer ni renommer un playbook vers le nom réservé des corrections', async () => {
    const h = env.corvus.ctx.hosts.create({ name: 'H', hostname: '127.0.0.1', port: 22, username: 'u', authType: 'password', password: 'p' });
    const body = (name) => ({ name, steps: [{ name: 'x', run: 'echo ok' }], targets: { hostIds: [h.id] } });
    const r = await admin.api('POST', '/api/automation/playbooks', body('Posture-fix ssh.root-login pirate'));
    assert.equal(r.status, 400); assert.equal(r.body.error.code, 'RESERVED_NAME');
    const ok = await admin.api('POST', '/api/automation/playbooks', body('Playbook normal'));
    assert.equal(ok.status, 201);
    const rename = await admin.api('PUT', `/api/automation/playbooks/${ok.body.playbook.id}`, body('Posture-fix renommé'));
    assert.ok([400, 409].includes(rename.status), String(rename.status));
    assert.equal(env.corvus.ctx.automation.list().filter((p) => p.name.startsWith('Posture-fix ')).length, 0);
  });

  test('DoS : une sortie géante d\'hôte est bornée (par commande et au total), l\'audit rend un verdict sans exploser', async () => {
    const { runAudit } = await import('../server/lib/posture/engine.js');
    const huge = 'x'.repeat(8 * 1024 * 1024);
    const exec = async (script) => ({ code: 0, stdout: Buffer.from(`${huge}\n`), truncated: true });
    const t0 = Date.now();
    const a = await runAudit({ exec, checks: CHECKS, profile: 'server' });
    assert.ok(Date.now() - t0 < 5000, 'rapide malgré 8 Mo');
    assert.equal(a.results.length, CHECKS.length);
    assert.ok(JSON.stringify(a).length < 200_000, 'le résultat reste petit : rien de brut n\'est gardé');
  });
});
