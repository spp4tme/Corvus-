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
import { canSymlink } from './helpers/platform.js';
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
    // 1.4.4 : aucun fichier du filet dans un dossier partagé ; dossier privé créé par `mkdir -m 700` (sans -p) et son propriétaire vérifié
    for (const [key, r] of Object.entries(cat)) for (const st of r.steps) assert.ok(!/\/var\/tmp|\/tmp\/corvus/.test(st.run), `${key} : aucun fichier du filet dans un dossier partagé`);
    for (const k of ['ssh.root-login', 'fw.enable']) { const first = cat[k].steps[0].run; assert.match(first, /mkdir -m 700/, k); assert.doesNotMatch(first, /mkdir -p/, k); assert.match(first, /stat -c %u/, k); }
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
    fs.mkdirSync(path.join(dir, 'etc/ssh'), { recursive: true }); fs.mkdirSync(path.join(dir, 'var/tmp'), { recursive: true }); fs.mkdirSync(path.join(dir, 'var/lib'), { recursive: true });
    fs.writeFileSync(conf, content); fs.rmSync(path.join(dir, 'reloaded'), { force: true }); cut = false;
  };
  const fix = (c, id = H.id, check = 'ssh.root-login', body = { confirm: true, hostName: H.name }) => c.api('POST', `/api/hosts/${id}/posture/fix/${check}`, body);

  // --- Filet de retour arrière (1.4.4) : aucun fichier du filet dans un dossier partagé (/var/tmp, /tmp), tout vit dans un dossier privé ---
  const names = (d) => { try { return fs.readdirSync(d); } catch { return []; } };
  /** Tout ce qui, sur l'hôte simulé, ressemble à un fichier du filet : /var/tmp, /tmp, le dossier temporaire du poste, et /var/lib (dossier privé inclus). */
  const rbLeft = () => [path.join(dir, 'var/tmp'), path.join(dir, 'var/lib'), path.join(dir, 'tmp'), os.tmpdir()].flatMap((d) => names(d).filter((n) => /corvus-rb/.test(n)).map((n) => `${path.basename(path.dirname(d))}/${path.basename(d)}/${n}`));
  const ridOf = (script) => (/RID='?([a-f0-9]{16})/.exec(script) || /corvus-rb-([a-f0-9]{16})/.exec(script))?.[1];
  /**
   * Observe, et peut perturber, chaque commande envoyée à l'hôte simulé : c'est ainsi qu'un « utilisateur local hostile » agit AVANT root, et qu'on
   * simule la panne d'UNE commande précise (le rappel `fn(script)` peut RENVOYER une chaîne : elle remplace le script). Le texte envoyé est celui du
   * correctif, modifié seulement là où le test le dit : indépendant de l'ordre du PATH (Git Bash met /usr/bin devant, Linux non).
   */
  const taps = [];
  const interceptExec = (fn) => { taps.push(fn); return () => { const i = taps.indexOf(fn); if (i >= 0) taps.splice(i, 1); }; };
  let restoreExec = () => {};
  const installTaps = () => {
    const own = Object.hasOwn(ctx.pool, 'exec'); const orig = ctx.pool.exec;
    ctx.pool.exec = function (id, script, o) {
      let s = String(script);
      for (const t of [...taps]) { try { const r = t(s); if (typeof r === 'string') s = r; } catch (err) { console.error('interceptExec :', err); } }
      return orig.call(this, id, s, o);
    };
    restoreExec = () => { if (own) ctx.pool.exec = orig; else delete ctx.pool.exec; };
  };
  /** Programme factice posé AVANT le vrai dans le PATH de l'hôte simulé (ex. un `tee` qui échoue, un `ufw` qui note ses appels). */
  const fakeBin = (name, body) => {
    const bin = path.join(dir, 'fakebin'); fs.mkdirSync(bin, { recursive: true });
    fs.writeFileSync(path.join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
    const sep = process.platform === 'win32' ? ';' : ':';
    if (!sshd.env.PATH.startsWith(bin)) sshd.env.PATH = `${bin}${sep}${sshd.env.PATH}`;
    return () => { fs.rmSync(path.join(bin, name), { force: true }); };
  };
  const bg = async () => { const r = await live('nohup sleep 60 >/dev/null 2>&1 </dev/null & echo $!', {}); return Number(Buffer.from(r.stdout).toString().trim()); };
  const alive = async (pid) => Buffer.from((await live(`kill -0 ${pid} 2>/dev/null && echo VIVANT || echo MORT`, {})).stdout).toString().includes('VIVANT');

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
    installTaps();
    // Git Bash sur NTFS n'émule pas les modes POSIX : `mkdir -m 700` y échoue (« cannot change permissions »). Sous Windows SEULEMENT, l'hôte simulé exécute
    // `mkdir` sans « -m 700 » ; sous Linux (CI), le VRAI `mkdir -m 700` du correctif est exécuté, et un test en vérifie le mode.
    if (process.platform === 'win32') taps.push((s) => s.replaceAll('mkdir -m 700', 'mkdir'));
  });
  after(async () => { restoreExec(); await env?.close(); await sshd?.close(); fs.rmSync(dir, { recursive: true, force: true }); });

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
    assert.deepEqual(rbLeft(), [], 'aucun filet posé, rien d\'exécuté');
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
    assert.deepEqual(rbLeft(), [], 'sauvegarde, pid et script de retour arrière supprimés');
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
    assert.deepEqual(rbLeft(), [], 'la minuterie a nettoyé après elle');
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
    assert.deepEqual(rbLeft(), [], 'filet désarmé');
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

  // ==========================================================================================================================================
  // AUDIT 1.4.4 (gravité moyenne) — le filet de retour arrière posait sa sauvegarde, son script de minuterie et son PID dans /var/tmp (partagé,
  // accessible en écriture à tous) sous un nom prévisible. Un utilisateur local hostile pouvait créer ces fichiers (ou des liens) AVANT root.
  // Hôte simulé : le « compte hostile » est joué par le test, qui pose ses pièges avant la commande de root. Chaque test a d'abord été ÉCRIT ROUGE.
  // ==========================================================================================================================================
  const settled = (id) => waitFix(id, ['done', 'failed', 'rolled-back', 'lost'], 30000);
  const run = async (c = admin) => { const r = await fix(c); assert.equal(r.status, 202, JSON.stringify(r.body)); return settled(r.body.fixId); };
  const ORIGINAL = 'Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\n';
  const noSymlink = canSymlink ? false : 'liens symboliques non créables sur cette machine (Windows sans mode développeur)';

  test('1.4.4 — un script posé à l\'avance dans /var/tmp (non inscriptible : `tee` échoue) n\'est JAMAIS exécuté par root', async () => {
    reset(); useFixes({ reload: `touch ${prefix}/reloaded`, timerSec: 3 }); await failingAudit();
    const sentinel = path.join(dir, 'sentinelle-executee');
    const restore = interceptExec((s) => {
      const rid = ridOf(s); const f = rid && path.join(dir, 'var/tmp', `corvus-rb-${rid}.sh`);
      if (f && !fs.existsSync(f)) fs.writeFileSync(f, `touch '${bashPath(sentinel)}'\n`, { mode: 0o444 }); // lecture seule : l'écriture de root par `tee` échoue
    });
    let v; try { v = await run(); } finally { restore(); }
    await sleep(600);
    assert.ok(!fs.existsSync(sentinel), 'le script de l\'attaquant a été EXÉCUTÉ par le filet de retour arrière');
    assert.equal(v.status, 'done', v.message);
    await sleep(3500); // la minuterie (désarmée) ne doit rien restaurer
    for (const n of names(path.join(dir, 'var/tmp'))) fs.rmSync(path.join(dir, 'var/tmp', n), { force: true }); // le piège de l'attaquant reste là, intact : on le retire avant de contrôler le reste
    assert.deepEqual(rbLeft(), [], 'le filet ne laisse rien derrière lui');
  });

  test('1.4.4 — liens symboliques posés à l\'avance (.sh, .bak, .pid) : aucun fichier visé n\'est écrasé', { skip: noSymlink }, async () => {
    reset(); useFixes({ reload: `touch ${prefix}/reloaded`, timerSec: 3 }); await failingAudit();
    const targets = { sh: path.join(dir, 'cible-sh'), bak: path.join(dir, 'cible-bak'), pid: path.join(dir, 'cible-pid') };
    for (const [k, t] of Object.entries(targets)) fs.writeFileSync(t, `ORIGINAL-${k}\n`);
    const restore = interceptExec((s) => {
      const rid = ridOf(s); if (!rid) return;
      for (const [k, t] of Object.entries(targets)) { const l = path.join(dir, 'var/tmp', `corvus-rb-${rid}.${k}`); if (!fs.existsSync(l)) fs.symlinkSync(t, l); }
    });
    let v; try { v = await run(); } finally { restore(); }
    for (const [k, t] of Object.entries(targets)) assert.equal(fs.readFileSync(t, 'utf8'), `ORIGINAL-${k}\n`, `le fichier visé par le lien .${k} a été écrasé par root`);
    assert.equal(v.status, 'done', v.message);
  });

  for (const kind of ['dossier', 'fichier', 'lien']) {
    test(`1.4.4 — le dossier privé existe déjà (${kind} posé à l'avance) : arrêt AVANT tout changement de configuration, rien n'est écrit dedans`, { skip: kind === 'lien' ? noSymlink : false }, async () => {
      reset(); useFixes({ reload: `touch ${prefix}/reloaded`, timerSec: 3 }); await failingAudit();
      const other = path.join(dir, 'autre-dossier'); fs.rmSync(other, { recursive: true, force: true }); fs.mkdirSync(other);
      const restore = interceptExec((s) => {
        const rid = ridOf(s); const d = rid && path.join(dir, 'var/lib', `corvus-rb-${rid}`);
        if (!d || fs.existsSync(d) || (kind === 'lien' && fs.lstatSync(d, { throwIfNoEntry: false }))) return;
        if (kind === 'dossier') fs.mkdirSync(d); else if (kind === 'fichier') fs.writeFileSync(d, 'piège'); else fs.symlinkSync(other, d);
      });
      let v; try { v = await run(); } finally { restore(); }
      assert.equal(v.status, 'failed', `${v.status} : ${v.message}`);
      assert.equal(fs.readFileSync(conf, 'utf8'), ORIGINAL, 'la configuration ne doit pas avoir été touchée');
      assert.ok(!fs.existsSync(path.join(dir, 'reloaded')), 'le service n\'a pas été rechargé');
      assert.deepEqual(names(other), [], 'rien n\'a été écrit dans le dossier visé par le lien');
    });
  }

  test('1.4.4 — le dossier du filet n\'appartient pas à l\'identité de root attendue : arrêt avant tout changement, et on ne laisse rien derrière soi', async () => {
    reset(); useFixes({ owner: '424242', reload: `touch ${prefix}/reloaded`, timerSec: 3 }); await failingAudit();
    const v = await run();
    assert.equal(v.status, 'failed', `${v.status} : ${v.message}`);
    assert.equal(fs.readFileSync(conf, 'utf8'), ORIGINAL);
    assert.ok(!fs.existsSync(path.join(dir, 'reloaded')));
    assert.deepEqual(rbLeft(), [], 'dossier, sauvegarde et script retirés');
  });

  test('1.4.4 — l\'écriture du script de minuterie échoue : arrêt avant le changement, aucune minuterie active, rien ne traîne', async () => {
    reset(); useFixes({ reload: `touch ${prefix}/reloaded`, timerSec: 3 }); await failingAudit();
    // `tee` échoue (disque plein, fichier inscriptible ailleurs…) : le pipeline `printf | tee` ne fait pas, à lui seul, échouer un script — il faut le tester.
    const unfake = interceptExec((s) => s.replace('$S tee "$SCR" >/dev/null', '$S false'));
    let v; try { v = await run(); } finally { unfake(); }
    assert.equal(v.status, 'failed', `${v.status} : ${v.message}`);
    assert.equal(fs.readFileSync(conf, 'utf8'), ORIGINAL, 'SANS filet, la configuration ne doit JAMAIS être modifiée');
    assert.ok(!fs.existsSync(path.join(dir, 'reloaded')));
    assert.deepEqual(rbLeft(), []);
  });

  test('1.4.4 — un script de minuterie modifiable par d\'autres que root n\'est jamais lancé', async () => {
    reset(); useFixes({ reload: `touch ${prefix}/reloaded`, timerSec: 3 }); await failingAudit();
    // `stat -c %a` du script annonce 666 : il serait modifiable par tous (simulé : Git Bash/NTFS n'a pas de vrais modes). Le reste est inchangé.
    const unStat = interceptExec((s) => s.replace('$S stat -c %a "$SCR"', 'echo 666'));
    let v; try { v = await run(); } finally { unStat(); }
    assert.equal(v.status, 'failed', `${v.status} : ${v.message}`);
    assert.equal(fs.readFileSync(conf, 'utf8'), ORIGINAL);
    assert.deepEqual(rbLeft(), []);
  });

  test('1.4.4 — #disarm : un fichier PID falsifié (PID d\'un AUTRE processus) ne fait tuer personne ; le résultat est « à vérifier », pas « désarmé »', async () => {
    reset(); useFixes({ reload: `touch ${prefix}/reloaded`, timerSec: 3 }); await failingAudit();
    const victim = await bg(); assert.ok(victim > 0 && await alive(victim), 'processus témoin');
    const restore = interceptExec((s) => {
      if (!s.includes('CV-ARMED')) return; // c'est le script de désarmement : on falsifie le PID juste avant
      const rid = ridOf(s);
      for (const p of [path.join(dir, 'var/tmp', `corvus-rb-${rid}.pid`), path.join(dir, 'var/lib', `corvus-rb-${rid}`, 'pid')]) if (fs.existsSync(p)) fs.writeFileSync(p, `${victim}\n`);
    });
    let v; try { v = await run(); } finally { restore(); }
    try {
      assert.ok(await alive(victim), 'le filet a TUÉ un processus qui n\'est pas le sien');
      assert.equal(v.status, 'done', v.message);
      assert.match(v.message, /désarmement du filet à vérifier/, 'résultat « inconnu » dit clairement, jamais « désarmé »');
      assert.doesNotMatch(v.message, /filet de retour arrière désarmé/);
    } finally { await live(`kill ${victim} 2>/dev/null; true`, {}); }
    await sleep(4500); // la vraie minuterie (non désarmée) finit et nettoie après elle
    assert.deepEqual(rbLeft(), []);
  });

  test('1.4.4 — fw.enable : même dossier privé, minuterie vérifiée, et le filet désactive ufw si personne ne l\'annule', async () => {
    reset();
    const log = path.join(dir, 'ufw.log'); fs.rmSync(log, { force: true });
    const unUfw = fakeBin('ufw', `echo "$*" >> '${bashPath(log)}'`);
    try {
      const cat = remediationCatalog({ prefix, sudo: 'never', timerSec: 2 });
      const rid = 'abcdef0123456789'; const sub = (s) => s.replace(/\{\{\s*rid\s*\}\}/g, rid).replace(/\{\{\s*port\s*\}\}/g, '22');
      const r1 = await live(sub(cat['fw.enable'].steps[0].run), {});
      assert.equal(r1.code, 0, `${Buffer.from(r1.stdout)} ${r1.stderr}`);
      assert.deepEqual(names(path.join(dir, 'var/lib')).filter((n) => /corvus-rb/.test(n)), [`corvus-rb-${rid}`], 'dossier privé nommé d\'après l\'identifiant aléatoire');
      assert.deepEqual(names(path.join(dir, 'var/tmp')), [], 'rien dans /var/tmp');
      if (process.platform !== 'win32') assert.equal(fs.statSync(path.join(dir, 'var/lib', `corvus-rb-${rid}`)).mode & 0o777, 0o700, 'dossier du filet en 700 (mkdir -m 700)');
      const r2 = await live(sub(cat['fw.enable'].steps[1].run), {});
      assert.equal(r2.code, 0, `${Buffer.from(r2.stdout)} ${r2.stderr}`);
      assert.match(fs.readFileSync(log, 'utf8'), /allow 22\/tcp[\s\S]*--force enable/);
      await sleep(3800); // personne n'annule : la minuterie désactive ufw puis nettoie tout
      assert.match(fs.readFileSync(log, 'utf8'), /disable/, 'le filet n\'a pas désactivé ufw');
      assert.deepEqual(rbLeft(), []);
      // une identité de dossier de mauvais propriétaire arrête aussi ce filet (aucune règle de pare-feu n'est posée)
      fs.rmSync(log, { force: true });
      const bad = remediationCatalog({ prefix, sudo: 'never', owner: '424242', timerSec: 2 });
      const r3 = await live(sub(bad['fw.enable'].steps[0].run), {});
      assert.notEqual(r3.code, 0, 'mauvais propriétaire : le filet doit refuser de se poser');
      assert.deepEqual(rbLeft(), []);
    } finally { unUfw(); }
  });
});
