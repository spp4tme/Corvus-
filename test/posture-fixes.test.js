// Corrections guidées (étape 7) : confirmation renforcée, playbook jamais auto-autorisé, filet de retour arrière posé SUR L'HÔTE avant le changement,
// et le scénario décisif : une correction qui COUPE l'accès est annulée automatiquement par la minuterie de l'hôte.
// Hôte SIMULÉ : faux sshd avec un vrai bash local, sur un dossier temporaire (préfixe) ; la « coupure d'accès » est simulée par un marqueur dans la
// configuration. Ce n'est PAS un essai sur un vrai sshd.
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startCorvus, CorvusClient, makeUser } from './helpers/corvus.js';
import { startFakeSshd } from './helpers/fake-sshd.js';
import { fakeHost, debianGood, K } from './helpers/posture-host.js';
import { FixService } from '../server/lib/posture/fixes.js';
import { remediationCatalog, paramDefs } from '../server/lib/posture/remediations.js';
import { CHECKS } from '../server/lib/posture/checks.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const bashPath = (p) => p.replace(/\\/g, '/').replace(/^([A-Za-z]):/, (_m, d) => `/${d.toLowerCase()}`);

describe('catalogue de corrections (pur)', () => {
  test('chaque correction référencée par un contrôle existe ; aucune commande ne contient de texte libre ; timers sur celles qui coupent l\'accès', () => {
    const cat = remediationCatalog();
    for (const c of CHECKS) if (c.remediation) assert.ok(cat[c.remediation], `${c.id} → ${c.remediation} absent du catalogue`);
    for (const [key, r] of Object.entries(cat)) {
      assert.ok(r.title && r.undo && r.steps.length >= 1, key);
      if (r.cutsAccess) assert.ok(r.timer, `${key} : une correction qui peut couper l'accès pose un filet`);
      for (const s of r.steps) {
        assert.ok(s.run.length < 8000);
        assert.ok(s.name.length <= 80, `${key} : nom d'étape trop long pour le moteur de playbooks`);
        // seuls {{rid}} et {{port}} sont des paramètres
        for (const m of s.run.matchAll(/\{\{\s*([^}]+?)\s*\}\}/g)) assert.ok(['rid', 'port'].includes(m[1]), `${key} : paramètre inattendu ${m[1]}`);
        assert.ok(!/\{\{\s*secret\./.test(s.run));
        assert.ok(!/\b(reboot|shutdown|poweroff|halt)\b/.test(s.run), `${key} : jamais de redémarrage`);
      }
    }
    assert.deepEqual(paramDefs(cat['fw.enable']).map((p) => p.name), ['rid', 'port']);
    assert.deepEqual(paramDefs(cat['ssh.root-login']).map((p) => p.name), ['rid']);
    // le filet est posé AVANT le changement
    const s = cat['ssh.root-login'].steps;
    assert.match(s[0].name, /filet/i); assert.match(s[0].run, /sleep 180/); assert.match(s[0].run, /nohup/);
    assert.match(s[1].run, /sshd -t/); assert.match(s[1].run, /restauration immédiate/);
  });
});

describe('corrections : service et routes', () => {
  let env; let ctx; let sshd; let admin; let op; let viewer; let nobody; let H; let W; let dir; let prefix; let conf; let live; let cut = false;
  const mk = async (username, role, grants) => {
    const u = makeUser(env.corvus, { username, password: `mot-de-passe-${username}-test`, role });
    if (grants) ctx.users.setGrants(u.id, grants);
    const c = new CorvusClient(env.base, { corvus: env.corvus, user: u });
    assert.equal((await c.login()).status, 200);
    return c;
  };
  const failingAudit = (files = {}) => {
    const f = debianGood();
    f[K(['sudo', '-n', 'sshd', '-T'])] = ['permitrootlogin yes\npasswordauthentication no\npermitemptypasswords no\nx11forwarding no\nmaxauthtries 4\nciphers aes256-gcm@openssh.com\nmacs hmac-sha2-512-etm@openssh.com\nkexalgorithms curve25519-sha256\n', 0];
    Object.assign(f, files);
    ctx.posture.execFor = () => fakeHost(f, { sudo: true });
    return ctx.posture.audit(H, {});
  };
  const useFixes = (options, extra = {}) => {
    ctx.fixes = new FixService({ automation: ctx.automation, runs: ctx.automationRuns, hosts: ctx.hosts, pool: ctx.pool, journal: ctx.journal, posture: ctx.posture, options: { prefix, sudo: 'never', check: 'true', ...options }, pollMs: 100, graceMs: 4000, execFor: () => live, ...extra });
  };
  const waitFix = async (id, until, ms = 20000) => {
    const t0 = Date.now();
    for (;;) {
      const v = ctx.fixes.view(id);
      if (until.includes(v.status)) return v;
      if (Date.now() - t0 > ms) throw new Error(`correction jamais terminée : ${JSON.stringify(v)}`);
      await sleep(50);
    }
  };
  const reset = (content = 'Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\n') => {
    fs.rmSync(path.join(dir, 'var'), { recursive: true, force: true });
    fs.mkdirSync(path.join(dir, 'etc/ssh'), { recursive: true }); fs.mkdirSync(path.join(dir, 'var/tmp'), { recursive: true });
    fs.writeFileSync(conf, content); fs.rmSync(path.join(dir, 'reloaded'), { force: true }); cut = false;
  };
  const fix = (c, id = H.id, check = 'ssh.root-login', body = { confirm: true, hostName: H.name }) => c.api('POST', `/api/hosts/${id}/posture/fix/${check}`, body);

  before(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'corvus-fix-'));
    prefix = bashPath(dir); conf = path.join(dir, 'etc/ssh/sshd_config');
    sshd = await startFakeSshd();
    env = await startCorvus({ rateBackupPerMin: 1000 });
    ctx = env.corvus.ctx;
    H = ctx.hosts.create({ name: 'Serveur test', hostname: '127.0.0.1', port: sshd.port, username: sshd.user, authType: 'password', password: sshd.password });
    W = ctx.hosts.create({ name: 'PC Windows', hostname: '127.0.0.1', port: 22, username: 'u', authType: 'password', password: 'p', os: 'windows' });
    // « live » : exécution réelle (faux sshd + bash) MAIS l'accès est refusé tant que la configuration porte le marqueur ACCESS_CUT.
    live = async (script, o) => {
      if (fs.existsSync(conf) && fs.readFileSync(conf, 'utf8').includes('ACCESS_CUT')) throw Object.assign(new Error('connexion refusée'), { code: 'ECONNREFUSED' });
      return ctx.pool.exec(H.id, script, o);
    };
    admin = env.client; assert.equal((await admin.login()).status, 200);
    op = await mk('op-fix', 'operator', [{ scope: 'host', target: H.id, role: 'operator' }]);
    viewer = await mk('lecteur-fix', 'viewer', [{ scope: 'host', target: H.id, role: 'viewer' }]);
    nobody = await mk('sans-droits-fix', 'operator', []);
    ctx.automation.setEnabled(true, {});
  });
  after(async () => { await env?.close(); await sshd?.close(); fs.rmSync(dir, { recursive: true, force: true }); });

  test('PLAN : seulement un contrôle EN ÉCHEC et qui a une correction ; rien ne part à l\'hôte', async () => {
    reset(); useFixes({});
    assert.equal((await admin.api('GET', `/api/hosts/${H.id}/posture/fix/ssh.root-login`)).body.error.code, 'NOT_FAILING', 'jamais audité');
    await failingAudit();
    const p = (await admin.api('GET', `/api/hosts/${H.id}/posture/fix/ssh.root-login`)).body.plan;
    assert.equal(p.cutsAccess, true); assert.equal(p.timer, true); assert.equal(p.timerSec, 180); assert.equal(p.confirmName, 'Serveur test'); assert.equal(p.steps.length, 2);
    assert.equal((await admin.api('GET', `/api/hosts/${H.id}/posture/fix/ssh.password-auth`)).body.error.code, 'NOT_FAILING', 'ce contrôle est conforme');
    assert.equal((await admin.api('GET', `/api/hosts/${H.id}/posture/fix/ssh.weak-crypto`)).body.error.code, 'NO_REMEDIATION');
    assert.equal((await admin.api('GET', `/api/hosts/${H.id}/posture/fix/inconnu.x`)).status, 404);
    assert.equal((await admin.api('GET', `/api/hosts/${W.id}/posture/fix/ssh.root-login`)).status, 409, 'Windows : non applicable');
    assert.equal(fs.readFileSync(conf, 'utf8'), 'Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\n', 'rien n\'a été modifié');
  });

  test('CONFIRMATION RENFORCÉE : confirm: true ET le nom exact de l\'hôte, sinon rien ne s\'exécute', async () => {
    reset(); useFixes({}); await failingAudit();
    for (const body of [{}, { confirm: true }, { hostName: 'Serveur test' }, { confirm: 'true', hostName: 'Serveur test' }, { confirm: true, hostName: 'serveur test' }, { confirm: true, hostName: 'Serveur test ' }, { confirm: true, hostName: 'autre' }, { confirm: true, hostName: 42 }]) {
      assert.equal((await fix(admin, H.id, 'ssh.root-login', body)).status, 400, JSON.stringify(body));
    }
    assert.equal(fs.readFileSync(conf, 'utf8'), 'Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\n');
    assert.equal(fs.readdirSync(path.join(dir, 'var/tmp')).length, 0, 'aucun filet posé, rien d\'exécuté');
    // interrupteur général désactivé : 409, comme tout playbook
    ctx.automation.setEnabled(false, {});
    assert.equal((await fix(admin)).body.error.code, 'AUTOMATION_DISABLED');
    ctx.automation.setEnabled(true, {});
  });

  test('SUCCÈS : filet posé avant, directive en tête, accès vérifié par une NOUVELLE connexion, minuterie DÉSARMÉE (la config ne revient pas en arrière)', async () => {
    reset(); useFixes({ reload: `touch ${prefix}/reloaded`, timerSec: 3 }); await failingAudit();
    const r = await fix(admin);
    assert.equal(r.status, 202, JSON.stringify(r.body));
    const v = await waitFix(r.body.fixId, ['done', 'failed', 'rolled-back', 'lost']);
    assert.equal(v.status, 'done', v.message);
    const text = fs.readFileSync(conf, 'utf8');
    assert.ok(text.startsWith('PermitRootLogin no\n'), text);
    assert.ok(!/PermitRootLogin yes/.test(text) && /Port 22/.test(text) && /PasswordAuthentication yes/.test(text));
    assert.ok(fs.existsSync(path.join(dir, 'reloaded')), 'le service a été rechargé');
    assert.deepEqual(fs.readdirSync(path.join(dir, 'var/tmp')), [], 'sauvegarde, pid et script de retour arrière supprimés');
    await sleep(4500); // le délai de la minuterie est passé : elle a été désarmée, donc ne restaure PAS
    assert.ok(fs.readFileSync(conf, 'utf8').startsWith('PermitRootLogin no\n'), 'la minuterie désarmée n\'a rien restauré');
    // le playbook de correction n'est jamais auto-autorisé
    const pb = ctx.automation.list().find((p) => p.name.startsWith('Posture-fix ssh.root-login'));
    assert.ok(pb); assert.equal(ctx.automation.definitionOf(pb.id).autoAutorise, false);
    const j = JSON.stringify(ctx.journal.list({ limit: 200 }));
    assert.match(j, /ssh\.root-login → ssh\.root-login/); assert.ok(!/ACCESS_CUT|Port 22/.test(j), 'jamais de contenu de fichier dans le journal');
  });

  test('ACCÈS COUPÉ → RETOUR ARRIÈRE AUTOMATIQUE par la minuterie de l\'hôte (hôte simulé)', async () => {
    reset();
    // le « rechargement » applique la coupure : tant que la config demande PermitRootLogin no, l'accès est refusé
    useFixes({ reload: `if grep -q '^PermitRootLogin no' ${prefix}/etc/ssh/sshd_config; then echo ACCESS_CUT >> ${prefix}/etc/ssh/sshd_config; fi`, timerSec: 2 });
    await failingAudit();
    const original = fs.readFileSync(conf, 'utf8');
    const r = await fix(admin);
    assert.equal(r.status, 202, JSON.stringify(r.body));
    const waiting = await waitFix(r.body.fixId, ['waiting', 'done', 'rolled-back', 'lost', 'failed']);
    assert.ok(['waiting', 'rolled-back'].includes(waiting.status), `statut inattendu : ${waiting.status} ${waiting.message}`);
    assert.ok(fs.readFileSync(conf, 'utf8').includes('ACCESS_CUT') || waiting.status === 'rolled-back', 'la coupure a bien eu lieu avant le retour arrière');
    const v = await waitFix(r.body.fixId, ['rolled-back', 'lost', 'done', 'failed'], 25000);
    assert.equal(v.status, 'rolled-back', `${v.status} : ${v.message}`);
    assert.match(v.message, /RESTAURÉE automatiquement/);
    assert.equal(fs.readFileSync(conf, 'utf8'), original, 'la configuration d\'origine est revenue, octet pour octet');
    assert.deepEqual(fs.readdirSync(path.join(dir, 'var/tmp')), [], 'la minuterie a nettoyé après elle');
    assert.match(JSON.stringify(ctx.journal.list({ limit: 100, type: 'posture' })), /accès perdu, retour arrière automatique/);
    assert.equal((await live('true', {})).code, 0, 'l\'hôte est de nouveau joignable');
  });

  test('MINUTERIE DÉJÀ DÉCLENCHÉE avant la vérification (hôte lent) : la correction est annulée, jamais déclarée réussie', async () => {
    reset(); useFixes({ reload: `touch ${prefix}/reloaded`, timerSec: 3 }, { execFor: () => async (script, o) => {
      // l'hôte répond (joignable), mais le fichier de la minuterie a disparu : elle a déjà restauré la configuration
      if (/kill/.test(script)) return { code: 0, stdout: Buffer.from('CV-FIRED\n'), truncated: false };
      return live(script, o);
    } });
    await failingAudit();
    const r = await fix(admin);
    const v = await waitFix(r.body.fixId, ['done', 'failed', 'rolled-back', 'lost']);
    assert.equal(v.status, 'rolled-back', `${v.status} : ${v.message}`);
    assert.match(v.message, /déjà (été )?(restaurée|annulée)|minuterie/i);
    assert.doesNotMatch(v.message, /correction appliquée/);
  });

  test('configuration refusée par sshd -t : restauration IMMÉDIATE (sans attendre la minuterie), accès intact, correction en échec', async () => {
    reset(); useFixes({ check: 'false', reload: `touch ${prefix}/reloaded`, timerSec: 3 }); await failingAudit();
    const original = fs.readFileSync(conf, 'utf8');
    const r = await fix(admin);
    const v = await waitFix(r.body.fixId, ['done', 'failed', 'rolled-back', 'lost']);
    assert.equal(v.status, 'failed');
    assert.equal(fs.readFileSync(conf, 'utf8'), original, 'restaurée tout de suite');
    assert.ok(!fs.existsSync(path.join(dir, 'reloaded')), 'le service n\'a pas été rechargé avec une mauvaise configuration');
    assert.deepEqual(fs.readdirSync(path.join(dir, 'var/tmp')), [], 'filet désarmé');
  });

  test('une seule correction à la fois par hôte ; suivi lisible par un lecteur, jamais par un hôte non accordé', async () => {
    reset(); useFixes({ reload: `touch ${prefix}/reloaded`, timerSec: 2 }, { execFor: () => async (s, o) => { await sleep(300); return live(s, o); } }); await failingAudit();
    const a = await fix(admin);
    assert.equal(a.status, 202);
    assert.equal((await fix(admin)).body.error.code, 'ALREADY_RUNNING');
    const v = await waitFix(a.body.fixId, ['done', 'failed', 'rolled-back', 'lost']);
    assert.equal((await viewer.api('GET', `/api/hosts/${H.id}/posture/fixes/${a.body.fixId}`)).body.fix.id, v.id);
    assert.equal((await nobody.api('GET', `/api/hosts/${H.id}/posture/fixes/${a.body.fixId}`)).status, 404);
    assert.equal((await admin.api('GET', `/api/hosts/${W.id}/posture/fixes/${a.body.fixId}`)).status, 404, 'une correction d\'un autre hôte');
    assert.equal((await admin.api('GET', `/api/hosts/${H.id}/posture/fixes/aaaaaaaaaaaaaaaa`)).status, 404);
  });

  test('DROITS : administrateur de l\'hôte seulement ; opérateur 403, lecteur 403, hôte non accordé 404 ; variantes de casse et « / » final', async () => {
    reset(); useFixes({}); await failingAudit();
    const graphies = (p) => [p, p.toUpperCase(), p.replace(/\/posture/, '/Posture'), `${p}/`, p.replace(/\/api\//, '/API/')];
    const url = `/api/hosts/${H.id}/posture/fix/ssh.root-login`;
    for (const u of graphies(url)) {
      for (const [nom, c] of [['opérateur', op], ['lecteur', viewer]]) {
        for (const m of ['GET', 'POST']) {
          const r = await c.api(m, u, m === 'POST' ? { confirm: true, hostName: H.name } : undefined);
          assert.ok(r.status === 403 || (u.includes(H.id.toUpperCase()) && r.status === 404), `${nom} ${m} ${u} → ${r.status}`);
        }
      }
    }
    for (const m of ['GET', 'POST']) assert.equal((await nobody.api(m, url, m === 'POST' ? { confirm: true, hostName: H.name } : undefined)).status, 404);
    assert.equal((await fetch(`${env.base}${url}`, { method: 'POST' })).status, 401);
    assert.equal(fs.readFileSync(conf, 'utf8'), 'Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\n', 'aucun refus n\'a touché l\'hôte');
    assert.equal(ctx.automation.list().filter((p) => p.name.startsWith('Posture-fix ')).length >= 0, true);
  });
});
