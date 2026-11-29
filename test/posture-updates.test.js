// Mises à jour (étapes 5-6) : analyse, application confirmée, verrou unique par hôte, annulation entre deux transactions, fenêtre de maintenance,
// verrous dpkg expliqués, coupure de connexion, droits (4 rôles + hôte non accordé), Windows / agent seul refusés, variantes de casse.
// Les sorties sont SIMULÉES : ce ne sont pas des relevés de vraies machines.
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startCorvus, CorvusClient, makeUser } from './helpers/corvus.js';
import { startFakeSshd } from './helpers/fake-sshd.js';
import { fakeHost, K } from './helpers/posture-host.js';
import { MANAGERS } from '../server/lib/posture/packages.js';
import { isStrictPath } from '../server/lib/ratelimit.js';

const APT_LIST = 'Reading package lists...\nInst libssl3 [3.0.11-1~deb12u1] (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64])\nInst curl [7.88.1-10] (7.88.1-10+deb12u5 Debian:12.5/stable [amd64])\n';
const aptFiles = ({ reboot = 1 } = {}) => ({
  [K(MANAGERS.apt.probe)]: ['', 0], [K(MANAGERS.apt.list)]: [APT_LIST, 0], [K(MANAGERS.apt.reboot)]: ['', reboot], [K(MANAGERS.apt.stamp)]: ['1735700000\n', 0],
});
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

describe('mises à jour : service et routes', () => {
  let env; let ctx; let admin; let op; let op2; let viewer; let nobody; let A; let B; let W; let AG;
  const scanExec = new Map(); const liveExec = new Map(); const scripts = [];
  const mk = async (username, role, grants) => {
    const u = makeUser(env.corvus, { username, password: `mot-de-passe-${username}-test`, role });
    if (grants) ctx.users.setGrants(u.id, grants);
    const c = new CorvusClient(env.base, { corvus: env.corvus, user: u });
    assert.equal((await c.login()).status, 200);
    return c;
  };
  const grant = (id, role) => ({ scope: 'host', target: id, role });
  const okLive = (text = 'Réception des paquets...\nTerminé.\n') => async (script, o) => { scripts.push(script); o?.onData?.(Buffer.from(text)); return { code: 0, stdout: Buffer.from(text), stderr: '', truncated: false }; };
  const wait = async (c, runId, ms = 8000) => {
    const t0 = Date.now();
    for (;;) {
      const r = await c.api('GET', `/api/updates/runs/${runId}`);
      if (r.status === 200 && r.body.run.status !== 'running') return r.body.run;
      if (Date.now() - t0 > ms) throw new Error(`exécution jamais terminée : ${JSON.stringify(r.body).slice(0, 200)}`);
      await sleep(20);
    }
  };
  const scan = async (h, files = aptFiles(), o = { sudo: true }) => { scanExec.set(h.id, fakeHost(files, o)); const r = await admin.api('POST', `/api/hosts/${h.id}/updates/scan`); assert.equal(r.status, 200, JSON.stringify(r.body)); return r.body.scan; };
  const apply = (c, h, body = { confirm: true }) => c.api('POST', `/api/hosts/${h.id}/updates/apply`, body);

  before(async () => {
    env = await startCorvus({ rateBackupPerMin: 1000 });
    ctx = env.corvus.ctx;
    const h = (name, extra = {}) => ctx.hosts.create({ name, hostname: '127.0.0.1', port: 22, username: 'u', authType: 'password', password: 'p', group: 'prod', ...extra });
    A = h('Hôte A'); B = h('Hôte B'); W = h('PC Windows', { os: 'windows' }); AG = ctx.hosts.create({ name: 'Agent seul', authType: 'none', group: 'prod' });
    ctx.updates.execFor = (id) => scanExec.get(id) || (async () => { throw Object.assign(new Error('hors scénario'), { code: 'NOPE' }); });
    ctx.updates.execLiveFor = (id) => liveExec.get(id) || okLive();
    admin = env.client; assert.equal((await admin.login()).status, 200);
    op = await mk('op-a', 'operator', [grant(A.id, 'operator')]);
    op2 = await mk('op-ab', 'operator', [grant(A.id, 'operator'), grant(B.id, 'operator'), grant(W.id, 'operator'), grant(AG.id, 'operator')]);
    viewer = await mk('lecteur', 'viewer', [grant(A.id, 'viewer')]);
    nobody = await mk('sans-droits', 'operator', []);
  });
  after(() => env?.close());

  test('analyse : gestionnaire, mises à jour, correctifs de sécurité, redémarrage, dernière mise à jour ; lisible par un lecteur', async () => {
    const s = await scan(A);
    assert.equal(s.manager, 'apt'); assert.equal(s.count, 2); assert.equal(s.securityCount, 1); assert.equal(s.rebootRequired, false); assert.equal(s.lastUpdate, 1735700000000);
    assert.equal(s.canApply, true);
    const g = (await viewer.api('GET', `/api/hosts/${A.id}/updates`)).body;
    assert.equal(g.last.count, 2); assert.equal(g.last.pending[0].name, 'libssl3');
    assert.match(JSON.stringify(ctx.journal.list({ limit: 50, type: 'updates' })), /apt : 2 en attente \(1 sécurité\)/);
  });

  test('analyse : sans root ni sudo = non applicable à appliquer ; hôte muet = non vérifiable (jamais « à jour »)', async () => {
    const s = await scan(B, aptFiles(), { sudo: false });
    assert.equal(s.status, 'ok'); assert.equal(s.canApply, false);
    scanExec.set(B.id, async () => { throw Object.assign(new Error('x'), { code: 'EXEC_TIMEOUT' }); });
    const r = await admin.api('POST', `/api/hosts/${B.id}/updates/scan`);
    assert.equal(r.body.scan.status, 'unverifiable'); assert.equal(r.body.scan.count, 0); assert.match(r.body.scan.detail, /EXEC_TIMEOUT/);
    const none = await scan(B, {}, { sudo: true }); // aucun gestionnaire installé
    assert.equal(none.manager, null); assert.equal(none.status, 'unverifiable'); assert.equal(none.reason, 'absent');
  });

  test('appliquer : confirmation obligatoire, analyse préalable, privilège, options non prises en charge', async () => {
    await scan(A);
    for (const body of [{}, { confirm: false }, { confirm: 'true' }, { confirm: 1 }]) assert.equal((await apply(op, A, body)).status, 400, JSON.stringify(body));
    assert.equal((await apply(op, A, { confirm: true, securityOnly: true })).body.error.code, 'UNSUPPORTED', 'apt ne sait pas limiter à la sécurité');
    assert.equal((await apply(op, A, { confirm: true, snapshotBefore: true })).body.error.code, 'SNAPSHOT_UNAVAILABLE');
    for (const bad of [{ confirm: true, securityOnly: 'oui' }, { confirm: true, overrideWindow: 1 }]) assert.equal((await apply(op, A, bad)).status, 400);
    assert.equal(scripts.length, 0, 'rien n\'est parti vers un hôte');
    await scan(B, aptFiles(), { sudo: false });
    const r = await apply(op2, B);
    assert.equal(r.status, 409); assert.equal(r.body.error.code, 'NO_PRIVILEGE');
    ctx.db.run('DELETE FROM host_updates WHERE host_id = ?', B.id);
    assert.equal((await apply(op2, B)).body.error.code, 'SCAN_REQUIRED');
  });

  test('APPLIQUER : étapes dans l\'ordre, sudo -n, HUP ignoré, sortie en direct, redémarrage SIGNALÉ jamais lancé, journal sans sortie', async () => {
    await scan(A, aptFiles({ reboot: 0 }));
    scripts.length = 0;
    liveExec.set(A.id, okLive('Réception : paquet secret-xyz\nTerminé.\n'));
    const r = await apply(op, A);
    assert.equal(r.status, 202, JSON.stringify(r.body));
    const run = await wait(op, r.body.runs[0].runId);
    assert.equal(run.status, 'done'); assert.equal(run.rebootRequired, true); assert.match(run.message, /redémarrage est nécessaire/);
    assert.equal(run.steps.length, 2); assert.ok(run.steps.every((s) => s.kind === 'ok' && s.rc === 0));
    assert.equal(scripts.length, 2);
    assert.match(scripts[0], /^trap '' HUP PIPE; 'sudo' '-n' 'env' 'DEBIAN_FRONTEND=noninteractive' 'apt-get' 'update'/);
    assert.match(scripts[1], /'apt-get' '-y' '-o' 'Dpkg::Options::=--force-confold' 'upgrade'/);
    assert.ok(!scripts.some((s) => /reboot|shutdown|halt|poweroff|systemctl/.test(s)), 'JAMAIS de redémarrage automatique');
    assert.match(run.output, /Étape 1\/2/); assert.match(run.output, /secret-xyz/);
    // la sortie reste en mémoire : ni dans le journal ni dans la base
    assert.ok(!JSON.stringify(ctx.journal.list({ limit: 200, type: 'updates' })).includes('secret-xyz'));
    assert.ok(!JSON.stringify(ctx.db.all('SELECT * FROM update_runs')).includes('secret-xyz'));
    // lecture progressive par curseur
    const part = (await op.api('GET', `/api/updates/runs/${run.id}?since=10`)).body.run;
    assert.equal(part.output, run.output.slice(10)); assert.equal(part.next, run.next);
    assert.equal((await op.api('GET', `/api/hosts/${A.id}/updates`)).body.history[0].status, 'done');
  });

  test('UN SEUL verrou par hôte : une seconde application simultanée est refusée ; le verrou est libéré ensuite', async () => {
    await scan(A);
    let release; const gate = new Promise((r) => { release = r; });
    liveExec.set(A.id, async (s, o) => { await gate; return okLive()(s, o); });
    const first = await apply(op, A);
    assert.equal(first.status, 202);
    const second = await apply(op2, A);
    assert.equal(second.status, 409); assert.equal(second.body.error.code, 'ALREADY_RUNNING');
    assert.equal((await op2.api('POST', '/api/updates/apply', { hostIds: [A.id], confirm: true })).body.error.code, 'ALREADY_RUNNING');
    release();
    assert.equal((await wait(op, first.body.runs[0].runId)).status, 'done');
    liveExec.set(A.id, okLive());
    assert.equal((await apply(op, A)).status, 202, 'verrou libéré');
    await wait(op, (await ctx.updates.history(A.id))[0].id);
  });

  test('ANNULATION SÛRE : prend effet ENTRE deux transactions, jamais au milieu', async () => {
    await scan(A);
    scripts.length = 0;
    let release; const gate = new Promise((r) => { release = r; });
    let n = 0;
    liveExec.set(A.id, async (s, o) => { n += 1; scripts.push(s); if (n === 1) await gate; o?.onData?.(Buffer.from('ok\n')); return { code: 0, stdout: Buffer.from('ok\n'), truncated: false }; });
    const r = await apply(op, A);
    const id = r.body.runs[0].runId;
    await sleep(60);
    assert.equal((await viewer.api('POST', `/api/updates/runs/${id}/cancel`, {})).status, 403);
    const c = await op.api('POST', `/api/updates/runs/${id}/cancel`, {});
    assert.equal(c.status, 200); assert.match(c.body.note, /se termine/);
    assert.equal((await ctx.updates.view(id)).status, 'running', 'la transaction en cours n\'est PAS coupée');
    release();
    const run = await wait(op, id);
    assert.equal(run.status, 'cancelled'); assert.match(run.message, /aucune transaction coupée/);
    assert.equal(scripts.length, 1, 'la deuxième transaction n\'a pas démarré');
    assert.equal((await op.api('POST', `/api/updates/runs/${id}/cancel`, {})).status, 409, 'déjà terminée');
  });

  test('ÉCHECS expliqués : verrou dpkg tenu par un autre processus, dpkg interrompu, réseau ; l\'hôte reste joignable ; rien n\'est forcé ni réparé', async () => {
    await scan(A);
    const cases = [
      ['E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 812 (unattended-upgr)', /ne force jamais un verrou/],
      ['E: dpkg was interrupted, you must manually run \'sudo dpkg --configure -a\'', /À LA MAIN/],
      ['Temporary failure resolving \'deb.debian.org\'', /dépôts de paquets sont injoignables/],
    ];
    for (const [text, expected] of cases) {
      scripts.length = 0;
      liveExec.set(A.id, async (s) => { scripts.push(s); return s === 'true' ? { code: 0, stdout: Buffer.from('') } : { code: 100, stdout: Buffer.from(text) }; });
      const run = await wait(op, (await apply(op, A)).body.runs[0].runId);
      assert.equal(run.status, 'failed'); assert.match(run.message, expected); assert.equal(run.reachable, true); assert.match(run.output, /reste joignable/);
      assert.ok(!scripts.some((s) => /--configure|fix-broken|rm |kill/.test(s)), 'aucune réparation automatique');
      assert.equal(run.steps.length, 1, 'la suite n\'est pas lancée après un échec');
    }
  });

  test('CONNEXION PERDUE en pleine transaction : dit clairement, verrou libéré, rien de deviné', async () => {
    await scan(A);
    liveExec.set(A.id, async () => { throw Object.assign(new Error('Connection lost'), { code: 'EXEC_TIMEOUT' }); });
    const run = await wait(op, (await apply(op, A)).body.runs[0].runId);
    assert.equal(run.status, 'failed'); assert.match(run.message, /connexion perdue.*a pu se poursuivre/);
    liveExec.set(A.id, okLive());
    assert.equal((await apply(op, A)).status, 202, 'verrou libéré après la coupure');
    await wait(op, (await ctx.updates.history(A.id))[0].id);
  });

  test('FENÊTRE de maintenance : hors fenêtre refusé ; dérogation réservée aux administrateurs ; réglage admin et validé', async () => {
    await scan(A);
    for (const c of [op2, viewer, nobody]) assert.equal((await c.api('PUT', '/api/updates/window', { window: { from: '02:00', to: '04:00' } })).status, 403);
    for (const bad of [{ from: '25:00', to: '04:00' }, { from: '02:00', to: '02:00' }, { from: '02:00', to: '04:00', tz: 'Mars/Olympus' }, { from: '02:00', to: '04:00', days: [9] }, 'nuit', [], { from: '02:00', to: '04:00', extra: 1 }]) {
      assert.equal((await admin.api('PUT', '/api/updates/window', { window: bad })).status, 400, JSON.stringify(bad));
    }
    // une fenêtre d'une minute, dans 12 h : on est forcément dehors
    const h = (new Date().getUTCHours() + 12) % 24; const hh = String(h).padStart(2, '0');
    assert.equal((await admin.api('PUT', '/api/updates/window', { window: { from: `${hh}:00`, to: `${hh}:01`, tz: 'UTC' } })).status, 200);
    const out = await apply(op, A);
    assert.equal(out.status, 409); assert.equal(out.body.error.code, 'OUTSIDE_WINDOW');
    assert.equal((await apply(op, A, { confirm: true, overrideWindow: true })).status, 403, 'un opérateur ne passe pas outre');
    liveExec.set(A.id, okLive());
    const ok = await apply(admin, A, { confirm: true, overrideWindow: true });
    assert.equal(ok.status, 202); await wait(admin, ok.body.runs[0].runId);
    assert.match(JSON.stringify(ctx.journal.list({ limit: 60, type: 'updates' })), /hors fenêtre \(dérogation\)/);
    assert.equal((await viewer.api('GET', '/api/updates/window')).body.inWindow, false);
    assert.equal((await admin.api('PUT', '/api/updates/window', { window: null })).status, 200);
    assert.equal((await viewer.api('GET', '/api/updates/window')).body.inWindow, true);
  });

  test('DROITS : lecteur lit, n\'analyse ni n\'applique ; hôte non accordé = 404 ; aucun compte = 401 ; run d\'un autre hôte = 404', async () => {
    await scan(A);
    assert.equal((await viewer.api('GET', `/api/hosts/${A.id}/updates`)).status, 200);
    assert.equal((await viewer.api('GET', '/api/updates/fleet')).status, 200);
    assert.equal((await viewer.api('POST', `/api/hosts/${A.id}/updates/scan`)).status, 403);
    assert.equal((await apply(viewer, A)).status, 403);
    assert.equal((await viewer.api('POST', '/api/updates/apply', { hostIds: [A.id], confirm: true })).status, 403);
    for (const [m, u] of [['GET', `/api/hosts/${B.id}/updates`], ['POST', `/api/hosts/${B.id}/updates/scan`], ['POST', `/api/hosts/${B.id}/updates/apply`]]) {
      assert.equal((await op.api(m, u, m === 'POST' ? { confirm: true } : undefined)).status, 404, `${m} ${u}`);
      assert.equal((await nobody.api(m, u, m === 'POST' ? { confirm: true } : undefined)).status, 404);
    }
    assert.equal((await fetch(`${env.base}/api/hosts/${A.id}/updates`)).status, 401);
    assert.deepEqual((await nobody.api('GET', '/api/updates/fleet')).body.hosts, []);
    assert.deepEqual((await op.api('GET', '/api/updates/fleet')).body.hosts.map((x) => x.name), ['Hôte A']);
    liveExec.set(A.id, okLive());
    const run = (await apply(op, A)).body.runs[0].runId;
    assert.equal((await nobody.api('GET', `/api/updates/runs/${run}`)).status, 404);
    assert.equal((await nobody.api('POST', `/api/updates/runs/${run}/cancel`, {})).status, 404);
    assert.equal((await op.api('GET', '/api/updates/runs/aaaaaaaaaaaaaaaa')).status, 404);
    await wait(op, run);
  });

  test('GROUPE : operator sur TOUS les hôtes sinon 404 et rien ne part ; Windows et agent seul refusés (409)', async () => {
    await scan(A); await scan(B);
    scripts.length = 0;
    assert.equal((await op.api('POST', '/api/updates/apply', { group: 'prod', confirm: true })).status, 404);
    assert.equal((await op.api('POST', '/api/updates/apply', { hostIds: [A.id, B.id], confirm: true })).status, 404);
    assert.equal(scripts.length, 0);
    const mixed = await op2.api('POST', '/api/updates/apply', { group: 'prod', confirm: true });
    assert.equal(mixed.status, 409); assert.equal(mixed.body.error.code, 'NOT_APPLICABLE');
    assert.equal(scripts.length, 0, 'un seul hôte inadapté : AUCUN hôte du groupe n\'est touché');
    for (const h of [W, AG]) {
      assert.equal((await apply(op2, h)).body.error.code, 'NOT_APPLICABLE');
      assert.equal((await op2.api('POST', `/api/hosts/${h.id}/updates/scan`)).status, 409);
    }
    const f = (await op2.api('GET', '/api/updates/fleet')).body.hosts;
    assert.equal(f.find((x) => x.name === 'PC Windows').applicable, false);
    for (const bad of [{}, { hostIds: [] }, { hostIds: 'x' }, { hostIds: ['pas un id'] }, { group: '' }, { group: 'inconnu' }, { hostIds: Array.from({ length: 51 }, () => A.id) }]) {
      const s = (await op2.api('POST', '/api/updates/apply', { ...bad, confirm: true })).status; assert.ok([400, 404].includes(s), `${JSON.stringify(bad).slice(0, 40)} → ${s}`);
    }
    liveExec.set(A.id, okLive()); liveExec.set(B.id, okLive());
    const both = await op2.api('POST', '/api/updates/apply', { hostIds: [A.id, B.id], confirm: true });
    assert.equal(both.status, 202); assert.equal(both.body.runs.length, 2);
    for (const x of both.body.runs) assert.equal((await wait(op2, x.runId)).status, 'done');
  });

  test('VARIANTES de casse et « / » final : le rôle exigé ne change jamais', async () => {
    const graphies = (p) => [p, p.toUpperCase(), p.replace(/\/updates/, '/Updates'), `${p}/`, p.replace(/\/api\//, '/API/')];
    const refused = (u, s) => (u.includes(A.id.toUpperCase()) || u.includes('//') ? [403, 404].includes(s) : s === 403);
    for (const [m, p, b] of [['POST', `/api/hosts/${A.id}/updates/apply`, { confirm: true }], ['POST', `/api/hosts/${A.id}/updates/scan`, {}], ['POST', '/api/updates/apply', { hostIds: [A.id], confirm: true }], ['POST', '/api/updates/runs/aaaaaaaaaaaaaaaa/cancel', {}]]) {
      for (const u of graphies(p)) { const r = await viewer.api(m, u, b); assert.ok(refused(u, r.status) || (u.includes('runs') && r.status === 404), `lecteur ${m} ${u} → ${r.status}`); }
    }
    for (const u of graphies('/api/updates/window')) { const r = await op2.api('PUT', u, { window: null }); assert.ok(refused(u, r.status), `opérateur PUT ${u} → ${r.status}`); }
    assert.equal(ctx.updates.busy.size, 0, 'rien n\'a été lancé par un compte trop faible');
  });

  test('limiteur STRICT : appliquer (hôte ou groupe)', () => {
    for (const p of ['/hosts/aabbccdd11223344/updates/apply', '/updates/apply', '/Updates/Apply/', '//updates//apply']) assert.ok(isStrictPath(p), p);
    assert.ok(!isStrictPath('/hosts/aabbccdd11223344/updates'));
  });
});

describe('contre un vrai OpenSSH simulé (faux sshd, vrai shell)', () => {
  let env; let sshd; let host;
  before(async () => {
    sshd = await startFakeSshd();
    env = await startCorvus();
    host = env.corvus.ctx.hosts.create({ name: 'H', hostname: '127.0.0.1', port: sshd.port, username: sshd.user, authType: 'password', password: sshd.password });
  });
  after(async () => { await env?.close(); await sshd?.close(); });

  test('diffusion en direct : onData reçoit la sortie AU FIL DE L\'EAU et le résultat final est complet', async () => {
    const chunks = [];
    const r = await env.corvus.ctx.pool.exec(host.id, "printf 'un\\n'; sleep 0.3; printf 'deux\\n'", { onData: (c) => chunks.push({ t: Date.now(), s: c.toString('utf8') }) });
    assert.equal(r.stdout.toString('utf8'), 'un\ndeux\n');
    assert.ok(chunks.length >= 2 && chunks[chunks.length - 1].t - chunks[0].t >= 150, 'les morceaux arrivent séparément, pas d\'un bloc à la fin');
    // un rappel qui plante ne casse pas la commande
    const r2 = await env.corvus.ctx.pool.exec(host.id, 'echo ok', { onData: () => { throw new Error('boum'); } });
    assert.equal(r2.stdout.toString('utf8').trim(), 'ok');
  });

  test('l\'analyse passe par le vrai shell sans planter (gestionnaire absent ou présent selon la machine de test)', async () => {
    // Sous Windows (Git Bash, « MINGW64 »), le système n'est pas Linux : refus 409, comme pour un vrai hôte non Linux. Sous Linux : analyse réelle.
    const s = await env.corvus.ctx.updates.scan(host, {}).catch((err) => { assert.equal(err.status, 409); return null; });
    if (s) { assert.ok(['ok', 'unverifiable'].includes(s.status)); assert.ok(Array.isArray(s.pending) && s.count >= 0); }
  });
});
