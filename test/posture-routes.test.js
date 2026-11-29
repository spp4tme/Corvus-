// Posture, étapes 3-4 : score, historique, différences, comparaison de parc, profils, exceptions justifiées — et les ROUTES (droits, N/A, verrou).
// Serveur COMPLET (avec accessGuard). Les sorties d'hôte sont simulées (test/helpers/posture-host.js) : ce ne sont pas des relevés de machines réelles.
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startCorvus, CorvusClient, makeUser } from './helpers/corvus.js';
import { fakeHost, debianGood, K, INACTIVE } from './helpers/posture-host.js';
import { computeScore, applyExceptions, diffAudits, compareFleet, grade, EXCEPTED } from '../server/lib/posture/score.js';
import { isStrictPath } from '../server/lib/ratelimit.js';

const sev = { a: 'critical', b: 'high', c: 'medium', d: 'low' };
const sevOf = (r) => sev[r.id];

describe('score (module pur)', () => {
  test('pondéré par gravité ; non applicable, non vérifiable et exception ne pénalisent PAS mais sont comptés', () => {
    const s = computeScore([{ id: 'a', status: 'pass' }, { id: 'b', status: 'fail' }, { id: 'c', status: 'pass' }, { id: 'd', status: 'unverifiable' }, { id: 'x', status: 'na' }], sevOf);
    assert.equal(s.score, Math.round(((10 + 3) / (10 + 6 + 3)) * 100)); // 68
    assert.deepEqual(s.counts, { pass: 2, fail: 1, unverifiable: 1, na: 1, excepted: 0 });
    assert.equal(s.coverage, 75, 'couverture : 3 mesurés sur 4 applicables');
    assert.equal(computeScore([{ id: 'd', status: 'unverifiable' }, { id: 'x', status: 'na' }], sevOf).score, null, 'rien de mesuré : pas de score (jamais 100)');
    assert.equal(computeScore([], sevOf).score, null);
    assert.equal(computeScore([{ id: 'a', status: 'pass' }], sevOf).score, 100);
    assert.equal(computeScore([{ id: 'a', status: 'fail' }], sevOf).score, 0);
    assert.equal(computeScore([{ id: 'a', status: 'bizarre' }], sevOf).score, null, 'statut inconnu ignoré');
  });

  test('exceptions : seul un ÉCHEC est écarté (le contrôle d\'origine est conservé), un contrôle conforme reste conforme', () => {
    const r = applyExceptions([{ id: 'a', status: 'fail' }, { id: 'b', status: 'pass' }, { id: 'c', status: 'unverifiable' }], new Map([['a', 'justifié ici'], ['b', 'inutile'], ['c', 'inutile']]));
    assert.equal(r[0].status, EXCEPTED); assert.equal(r[0].was, 'fail'); assert.equal(r[0].justification, 'justifié ici');
    assert.equal(r[1].status, 'pass'); assert.equal(r[2].status, 'unverifiable');
    assert.equal(computeScore(r, sevOf).score, 100, 'l\'échec écarté ne compte plus');
    assert.equal(computeScore(r, sevOf).counts.excepted, 1);
  });

  test('différence entre deux audits et notes', () => {
    const d = diffAudits([{ id: 'a', status: 'pass' }, { id: 'b', status: 'fail' }, { id: 'c', status: 'pass' }, { id: 'd', status: 'na' }], [{ id: 'a', status: 'fail' }, { id: 'b', status: 'pass' }, { id: 'c', status: 'pass' }, { id: 'd', status: 'unverifiable' }, { id: 'e', status: 'pass' }]);
    assert.deepEqual(d.regressed.map((x) => x.id), ['a']); assert.deepEqual(d.fixed.map((x) => x.id), ['b']);
    assert.deepEqual(d.changed.map((x) => x.id), ['d']); assert.deepEqual(d.added.map((x) => x.id), ['e']);
    assert.deepEqual([grade(95), grade(80), grade(65), grade(45), grade(10), grade(null)], ['A', 'B', 'C', 'D', 'E', '—']);
  });

  test('parc : un hôte sans score n\'entre JAMAIS dans la moyenne', () => {
    const f = compareFleet([{ hostId: '1', score: 80, results: [{ id: 'x', status: 'fail' }] }, { hostId: '2', score: 60, results: [{ id: 'x', status: 'fail' }, { id: 'y', status: 'fail' }] }, { hostId: '3', score: null, results: [] }]);
    assert.equal(f.average, 70); assert.equal(f.scoredHosts, 2); assert.equal(f.excludedHosts, 1);
    assert.deepEqual(f.worstChecks[0], { id: 'x', hostIds: ['1', '2'] });
    assert.equal(compareFleet([{ hostId: '1', score: null, results: [] }]).average, null);
  });
});

describe('posture : service et routes', () => {
  let env; let ctx; let admin; let op; let op2; let viewer; let nobody; let A; let B; let W; let AG;
  const mk = async (username, role, grants) => {
    const u = makeUser(env.corvus, { username, password: `mot-de-passe-${username}-test`, role });
    if (grants) ctx.users.setGrants(u.id, grants);
    const c = new CorvusClient(env.base, { corvus: env.corvus, user: u });
    assert.equal((await c.login()).status, 200);
    return c;
  };
  const setHost = (host, files, o) => { hostExec.set(host.id, fakeHost(files, o)); };
  const hostExec = new Map();
  const grant = (id, role) => ({ scope: 'host', target: id, role });
  const bad = () => { const f = debianGood(); f[K(['systemctl', 'is-active', 'ufw'])] = INACTIVE; f[K(['sudo', '-n', 'ufw', 'status'])] = ['Status: inactive\n', 0]; f[K(['sudo', '-n', 'nft', 'list', 'ruleset'])] = ['', 0]; f[K(['sudo', '-n', 'iptables', '-S'])] = ['-P INPUT ACCEPT\n', 0]; f[K(['cat', '/proc/sys/kernel/randomize_va_space'])] = ['0\n', 0]; return f; };

  before(async () => {
    env = await startCorvus({ rateBackupPerMin: 1000 });
    ctx = env.corvus.ctx;
    const h = (name, extra = {}) => ctx.hosts.create({ name, hostname: '127.0.0.1', port: 22, username: 'u', authType: 'password', password: 'p', group: 'prod', ...extra });
    A = h('Hôte A'); B = h('Hôte B'); W = h('PC Windows', { os: 'windows' }); AG = ctx.hosts.create({ name: 'Agent seul', authType: 'none', group: 'prod' });
    ctx.posture.execFor = (hostId) => hostExec.get(hostId) || (async () => { throw Object.assign(new Error('hors scénario'), { code: 'NOPE' }); });
    setHost(A, debianGood(), { sudo: true });
    setHost(B, bad(), { sudo: true });
    admin = env.client; assert.equal((await admin.login()).status, 200);
    op = await mk('op-a', 'operator', [grant(A.id, 'operator')]);
    op2 = await mk('op-ab', 'operator', [grant(A.id, 'operator'), grant(B.id, 'operator'), grant(W.id, 'operator'), grant(AG.id, 'operator')]);
    viewer = await mk('lecteur', 'viewer', [grant(A.id, 'viewer')]);
    nobody = await mk('sans-droits', 'operator', []);
  });
  after(() => env?.close());

  test('audit d\'un hôte : verdicts, score, historique, journal sans sortie brute ni secret', async () => {
    const r = await op.api('POST', `/api/hosts/${A.id}/posture/audit`);
    assert.equal(r.status, 200, JSON.stringify(r.body));
    const a = r.body.audit;
    assert.equal(a.score, 100); assert.equal(a.counts.fail, 0); assert.equal(a.profile, 'server');
    assert.ok(a.results.length >= 25 && a.results.every((x) => x.title && x.status));
    const rb = await admin.api('POST', `/api/hosts/${B.id}/posture/audit`);
    assert.equal(rb.status, 200);
    assert.ok(rb.body.audit.score < 100 && rb.body.audit.counts.fail >= 2, JSON.stringify(rb.body.audit.counts));
    assert.ok(rb.body.audit.results.find((x) => x.id === 'fw.active').status === 'fail');
    const h = await viewer.api('GET', `/api/hosts/${A.id}/posture/history`);
    assert.equal(h.body.history.length >= 1, true);
    const j = JSON.stringify(ctx.journal.list({ limit: 200, type: 'posture' }));
    assert.match(j, /score 100/);
    assert.ok(!/PermitRootLogin|\/etc\/shadow|\$6\$/.test(j), 'le journal ne contient ni sortie ni contenu de fichier');
  });

  test('DROITS : lecteur lit mais n\'audite pas ; opérateur audite ses hôtes ; hôte non accordé = 404 ; aucun compte = 401', async () => {
    assert.equal((await viewer.api('GET', `/api/hosts/${A.id}/posture`)).status, 200);
    assert.equal((await viewer.api('GET', '/api/posture/fleet')).status, 200);
    assert.equal((await viewer.api('POST', `/api/hosts/${A.id}/posture/audit`)).status, 403);
    assert.equal((await viewer.api('POST', '/api/posture/fleet/audit', { hostIds: [A.id] })).status, 403);
    for (const [m, u] of [['GET', `/api/hosts/${B.id}/posture`], ['GET', `/api/hosts/${B.id}/posture/history`], ['GET', `/api/hosts/${B.id}/posture/diff`], ['POST', `/api/hosts/${B.id}/posture/audit`]]) {
      assert.equal((await op.api(m, u)).status, 404, `opérateur sans B : ${m} ${u}`);
      assert.equal((await nobody.api(m, u)).status, 404, `sans droits : ${m} ${u}`);
    }
    const anon = await fetch(`${env.base}/api/hosts/${A.id}/posture`);
    assert.equal(anon.status, 401);
    // le parc ne montre que les hôtes accordés
    const f = (await op.api('GET', '/api/posture/fleet')).body;
    assert.deepEqual(f.hosts.map((x) => x.name), ['Hôte A']);
    assert.deepEqual((await nobody.api('GET', '/api/posture/fleet')).body.hosts, []);
  });

  test('WINDOWS et AGENT SEUL : non applicables (409), rapportés dans le parc, jamais dans la moyenne', async () => {
    for (const h of [W, AG]) {
      const r = await op2.api('POST', `/api/hosts/${h.id}/posture/audit`);
      assert.equal(r.status, 409); assert.equal(r.body.error.code, 'NOT_APPLICABLE');
      const g = (await op2.api('GET', `/api/hosts/${h.id}/posture`)).body;
      assert.equal(g.applicable, false); assert.ok(g.reason);
    }
    const f = (await op2.api('GET', '/api/posture/fleet')).body;
    const byName = Object.fromEntries(f.hosts.map((x) => [x.name, x]));
    assert.equal(byName['PC Windows'].applicable, false); assert.equal(byName['PC Windows'].score, null);
    assert.equal(byName['Agent seul'].applicable, false);
    assert.equal(f.summary.excludedHosts, 2);
    const scored = f.hosts.filter((x) => Number.isInteger(x.score)).map((x) => x.score);
    assert.equal(f.summary.average, Math.round(scored.reduce((a, b) => a + b, 0) / scored.length));
    // audit de groupe : les non auditables sont « skipped », les autres auditent
    const g = await op2.api('POST', '/api/posture/fleet/audit', { group: 'prod' });
    assert.equal(g.status, 200, JSON.stringify(g.body));
    const sk = Object.fromEntries(g.body.results.map((x) => [x.name, x]));
    assert.equal(sk['PC Windows'].skipped.code, 'NOT_APPLICABLE'); assert.equal(sk['Agent seul'].skipped.code, 'NOT_APPLICABLE');
    assert.ok(sk['Hôte A'].audit && sk['Hôte B'].audit);
  });

  test('audit de groupe : operator sur TOUS les hôtes, sinon 404 et RIEN ne part', async () => {
    const before = ctx.posture.history(A.id, 60).length;
    const r = await op.api('POST', '/api/posture/fleet/audit', { group: 'prod' }); // op n'a que A
    assert.equal(r.status, 404);
    assert.equal((await op.api('POST', '/api/posture/fleet/audit', { hostIds: [A.id, B.id] })).status, 404);
    assert.equal(ctx.posture.history(A.id, 60).length, before, 'aucun audit lancé');
    for (const bad2 of [{}, { hostIds: [] }, { hostIds: 'x' }, { hostIds: ['pas un id'] }, { group: '' }, { group: 'inconnu' }, { hostIds: Array.from({ length: 201 }, () => A.id) }]) {
      const s = (await op2.api('POST', '/api/posture/fleet/audit', bad2)).status;
      assert.ok([400, 404].includes(s), `${JSON.stringify(bad2).slice(0, 40)} → ${s}`);
    }
  });

  test('UN SEUL audit à la fois par hôte (verrou) ; le verrou est libéré même après erreur', async () => {
    let release; const gate = new Promise((r) => { release = r; });
    const inner = fakeHost(debianGood(), { sudo: true });
    hostExec.set(A.id, async (s, o) => { await gate; return inner(s, o); });
    const first = op.api('POST', `/api/hosts/${A.id}/posture/audit`);
    await new Promise((r) => setTimeout(r, 150));
    const second = await op.api('POST', `/api/hosts/${A.id}/posture/audit`);
    assert.equal(second.status, 409); assert.equal(second.body.error.code, 'ALREADY_RUNNING');
    release();
    assert.equal((await first).status, 200);
    hostExec.set(A.id, async () => { throw Object.assign(new Error('coupé'), { code: 'EXEC_TIMEOUT' }); });
    const r = await op.api('POST', `/api/hosts/${A.id}/posture/audit`);
    assert.equal(r.status, 200, 'hôte muet : tout « non vérifiable », pas une erreur serveur');
    assert.ok(r.body.audit.results.every((x) => x.status === 'unverifiable'));
    assert.equal(r.body.audit.score, null, 'rien de mesuré : pas de score');
    setHost(A, debianGood(), { sudo: true });
    assert.equal((await op.api('POST', `/api/hosts/${A.id}/posture/audit`)).status, 200, 'verrou libéré');
  });

  test('profils : administrateur seulement ; un contrôle hors profil devient non applicable', async () => {
    const f = bad(); f[K(['systemctl', 'is-active', 'auditd'])] = INACTIVE; setHost(B, f, { sudo: true });
    for (const c of [op2, viewer, nobody]) assert.ok([403, 404].includes((await c.api('PUT', `/api/hosts/${B.id}/posture/profile`, { profile: 'pi' })).status));
    assert.equal(ctx.posture.profileOf(B.id), 'server');
    assert.equal((await admin.api('PUT', `/api/hosts/${B.id}/posture/profile`, { profile: 'ordinateur' })).status, 400);
    assert.equal((await admin.api('POST', `/api/hosts/${B.id}/posture/audit`)).body.audit.results.find((x) => x.id === 'log.auditd').status, 'fail');
    assert.equal((await admin.api('PUT', `/api/hosts/${B.id}/posture/profile`, { profile: 'workstation' })).status, 200);
    const a = (await admin.api('POST', `/api/hosts/${B.id}/posture/audit`)).body.audit;
    assert.equal(a.profile, 'workstation');
    assert.equal(a.results.find((x) => x.id === 'log.auditd').status, 'na');
    assert.match(JSON.stringify(ctx.journal.list({ limit: 50, type: 'posture' })), /profil server → workstation/);
    await admin.api('PUT', `/api/hosts/${B.id}/posture/profile`, { profile: 'server' });
  });

  test('EXCEPTIONS : justification obligatoire et journalisée, administrateur seulement, visible dans l\'audit, retirable', async () => {
    const url = `/api/hosts/${B.id}/posture/exceptions`;
    for (const c of [op2, viewer, nobody]) assert.ok([403, 404].includes((await c.api('PUT', url, { checkId: 'fw.active', justification: 'je veux ignorer ce contrôle' })).status));
    for (const j of [undefined, '', 'court', '         ', 'x'.repeat(501), 42]) assert.equal((await admin.api('PUT', url, { checkId: 'fw.active', justification: j })).status, 400, String(j).slice(0, 10));
    assert.equal((await admin.api('PUT', url, { checkId: 'inconnu.x', justification: 'justification suffisante' })).status, 400);
    assert.equal((await admin.api('PUT', url, { checkId: 'fw.active', justification: 'Le pare-feu est géré par la box du réseau.\u0000' })).status, 200);
    const a = (await admin.api('POST', `/api/hosts/${B.id}/posture/audit`)).body.audit;
    const fw = a.results.find((x) => x.id === 'fw.active');
    assert.equal(fw.status, 'excepted'); assert.match(fw.justification, /géré par la box/); assert.ok(!fw.justification.includes('\u0000'));
    assert.ok(a.counts.excepted >= 1); assert.equal(a.exceptions[0].checkId, 'fw.active');
    assert.match(JSON.stringify(ctx.journal.list({ limit: 80, type: 'posture' })), /fw\.active : Le pare-feu est géré/);
    assert.equal((await admin.api('DELETE', `${url}/fw.active`)).status, 200);
    assert.equal((await admin.api('DELETE', `${url}/fw.active`)).status, 404);
    // exception globale : administrateur global seulement
    assert.equal((await op2.api('PUT', '/api/posture/exceptions', { checkId: 'kern.aslr', justification: 'justification suffisante' })).status, 403);
    assert.equal((await admin.api('PUT', '/api/posture/exceptions', { checkId: 'kern.aslr', justification: 'conteneurs : réglage hérité de l\'hôte' })).status, 200);
    assert.ok(ctx.posture.exceptionsOf(A.id).some((e) => e.checkId === 'kern.aslr' && e.scope === 'all'));
    assert.equal((await admin.api('DELETE', '/api/posture/exceptions/kern.aslr')).status, 200);
  });

  test('historique, différence entre deux audits, audit précis ; un audit d\'un autre hôte est 404', async () => {
    setHost(B, bad(), { sudo: true });
    await admin.api('POST', `/api/hosts/${B.id}/posture/audit`);
    const g = bad(); g[K(['cat', '/proc/sys/kernel/randomize_va_space'])] = ['2\n', 0]; setHost(B, g, { sudo: true });
    const second = (await admin.api('POST', `/api/hosts/${B.id}/posture/audit`)).body.audit;
    const d = (await viewer.api('GET', `/api/hosts/${A.id}/posture/diff`)).body;
    assert.ok(d.current);
    await admin.api('PUT', `/api/hosts/${B.id}/posture/profile`, { profile: 'server' });
    const dd = (await admin.api('GET', `/api/hosts/${B.id}/posture/diff`)).body;
    assert.ok(dd.changes.fixed.some((x) => x.id === 'kern.aslr'), JSON.stringify(dd.changes));
    assert.ok(dd.scoreDelta > 0);
    assert.equal((await admin.api('GET', `/api/hosts/${B.id}/posture/audits/${second.id}`)).status, 200);
    assert.equal((await admin.api('GET', `/api/hosts/${A.id}/posture/audits/${second.id}`)).status, 404, 'audit d\'un autre hôte');
    assert.equal((await admin.api('GET', `/api/hosts/${B.id}/posture/audits/zzzzzzzzzz`)).status, 404);
    assert.equal((await admin.api('GET', `/api/hosts/${B.id}/posture/diff?audit=aaaaaaaaaaaa`)).status, 404);
    assert.ok((await admin.api('GET', `/api/hosts/${B.id}/posture/history?limit=2`)).body.history.length <= 2);
  });

  test('l\'historique est borné ; le catalogue est lisible par un lecteur', async () => {
    for (let i = 0; i < 3; i += 1) await ctx.posture.audit(A, {});
    assert.ok(ctx.posture.history(A.id, 9999).length <= 60);
    const c = (await viewer.api('GET', '/api/posture/checks')).body;
    assert.ok(c.checks.length >= 25 && c.checks.every((x) => x.why && x.how && x.title));
    assert.deepEqual(c.profiles, ['workstation', 'server', 'pi']);
  });

  test('VARIANTES de casse et « / » final : le rôle exigé ne change jamais', async () => {
    const graphies = (p) => [p, p.toUpperCase(), p.replace(/\/posture/, '/Posture'), `${p}/`, p.replace(/\/api\//, '/API/')];
    const refused = (s) => s === 403 || s === 404;
    for (const [m, p, b] of [['POST', `/api/hosts/${A.id}/posture/audit`], ['POST', '/api/posture/fleet/audit', { hostIds: [A.id] }]]) {
      for (const u of graphies(p)) { const r = await viewer.api(m, u, b); assert.ok(refused(r.status), `lecteur ${m} ${u} → ${r.status}`); }
    }
    for (const [m, p, b] of [['PUT', `/api/hosts/${A.id}/posture/profile`, { profile: 'pi' }], ['PUT', `/api/hosts/${A.id}/posture/exceptions`, { checkId: 'fw.active', justification: 'justification suffisante' }], ['PUT', '/api/posture/exceptions', { checkId: 'fw.active', justification: 'justification suffisante' }], ['DELETE', '/api/posture/exceptions/fw.active']]) {
      for (const u of graphies(p)) { const r = await op2.api(m, u, b); assert.ok(refused(r.status), `opérateur ${m} ${u} → ${r.status}`); }
    }
    assert.equal(ctx.posture.profileOf(A.id), 'server');
    assert.equal(ctx.posture.exceptionsOf(A.id).length, 0);
    // un hôte non accordé reste 404 sous toutes les graphies
    for (const u of graphies(`/api/hosts/${B.id}/posture`)) assert.equal((await op.api('GET', u)).status, 404, u);
  });

  test('RAPPORTS : HTML autonome et JSON, lecture seule, hôte non accordé 404, rien d\'injecté, aucun secret', async () => {
    const f = debianGood();
    f[K(['ss', '-tulnH'])] = ['<img> LISTEN 0 128 0.0.0.0:6379 0.0.0.0:*\n', 0];
    setHost(A, f, { sudo: true });
    assert.equal((await op.api('POST', `/api/hosts/${A.id}/posture/audit`)).status, 200);
    const h = await viewer.api('GET', `/api/hosts/${A.id}/posture/report?format=html`);
    assert.equal(h.status, 200);
    assert.match(h.headers.get('content-type'), /text\/html/);
    assert.match(h.headers.get('content-security-policy'), /default-src 'none'/);
    assert.equal(h.headers.get('x-content-type-options'), 'nosniff');
    assert.match(h.headers.get('content-disposition'), /attachment/);
    assert.equal(typeof h.body, 'string'); 
    assert.ok(!h.body.includes('<img>') && h.body.includes('&lt;img&gt;/6379'), 'le contenu hostile de l\'hôte est échappé');
    assert.ok(!/<script|<link|<iframe/i.test(h.body));
    const j = await viewer.api('GET', `/api/hosts/${A.id}/posture/report?format=json`);
    assert.equal(j.status, 200); assert.equal(j.body.kind, 'host'); assert.equal(j.body.host.name, 'Hôte A');
    assert.ok(j.body.audit.results.length >= 25);
    const dump = JSON.stringify(j.body);
    for (const secret of ['hostname', 'username', '"u"', '"p"']) assert.ok(!dump.includes(secret), `fuite : ${secret}`);
    assert.equal((await viewer.api('GET', `/api/hosts/${A.id}/posture/report?format=pdf`)).status, 400);
    for (const c of [op, nobody]) assert.equal((await c.api('GET', `/api/hosts/${B.id}/posture/report`)).status, 404);
    assert.equal((await fetch(`${env.base}/api/hosts/${A.id}/posture/report`)).status, 401);
    const fl = await op.api('GET', '/api/posture/report?format=json');
    assert.deepEqual(fl.body.hosts.map((x) => x.name), ['Hôte A'], 'le rapport du parc ne contient que les hôtes accordés');
    assert.deepEqual((await nobody.api('GET', '/api/posture/report?format=json')).body.hosts, []);
    assert.match(JSON.stringify(ctx.journal.list({ limit: 100, type: 'posture' })), /export json/);
  });

  test('limiteur STRICT : audit d\'un hôte ou d\'un groupe', () => {
    for (const p of ['/hosts/aabbccdd11223344/posture/audit', '/posture/fleet/audit', '/Hosts/aabbccdd11223344/Posture/Audit/', '//posture//fleet/audit']) assert.ok(isStrictPath(p), p);
    assert.ok(!isStrictPath('/hosts/aabbccdd11223344/posture'));
  });
});
