// Centre de notifications (1.4.2) : catalogue, destinataires (même règle que le journal), préférences par compte,
// alertes critiques toujours envoyées, hôtes coupés, débit borné, file par appareil, routes et droits.
import { test, describe, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { startCorvus, CorvusClient, makeUser } from './helpers/corvus.js';
import { CATALOG, PREF_KEYS, entryKey, alertKey } from '../server/lib/notifications.js';
import { HostStatus } from '../server/lib/hoststatus.js';

describe('catalogue', () => {
  test('clés uniques ; chaque type du journal utilisé par le serveur a sa catégorie', () => {
    const keys = CATALOG.flatMap((c) => [c.type, ...c.events.map((e) => `${c.type}.${e[0]}`)]);
    assert.equal(new Set(keys).size, keys.length);
    const types = new Set(CATALOG.map((c) => c.type));
    const src = [];
    const walk = (d) => { for (const f of fs.readdirSync(d)) { const p = path.join(d, f); if (fs.statSync(p).isDirectory()) walk(p); else if (p.endsWith('.js')) src.push(fs.readFileSync(p, 'utf8')); } };
    walk(fileURLToPath(new URL('../server', import.meta.url))); // « .pathname » donne « /C:/… » sous Windows
    const used = new Set();
    for (const s of src) for (const m of s.matchAll(/(?:journal|this\.journal|ctx\.journal)\??\.add\(\{[^}]*?type: '([a-z-]+)'/g)) used.add(m[1]);
    used.delete('sftp'); // vérifié ci-dessous : présent
    for (const t of used) assert.ok(types.has(t), `type de journal sans catégorie de notification : ${t}`);
    assert.ok(types.has('sftp') && types.has('other'));
  });

  test('correspondances : alertes, connexions, événements inconnus', () => {
    assert.equal(alertKey('ransom:canary:/srv/x'), 'alert.ransom');
    assert.equal(alertKey('canary:test'), 'alert.ransom');
    assert.equal(alertKey('anomaly:port:22'), 'alert.anomaly');
    assert.equal(alertKey('host-down'), 'alert.host-down');
    assert.equal(alertKey('n\'importe quoi'), 'alert.other');
    assert.equal(entryKey({ type: 'auth', event: 'login', ok: false }), 'auth.login-failed');
    assert.equal(entryKey({ type: 'auth', event: 'login', ok: true }), 'auth.login');
    assert.equal(entryKey({ type: 'alert', event: 'host-down' }), null, 'les alertes passent par alert()');
    assert.equal(entryKey({ type: 'terminal', event: 'notify' }), null, 'OSC 777 : au seul propriétaire, par terminal()');
    assert.equal(entryKey({ type: 'git', event: 'pull' }), 'git');
    assert.equal(entryKey({ type: 'inconnu', event: 'x' }), 'other');
    assert.ok(PREF_KEYS.has('self') && PREF_KEYS.has('alert.ransom') && !PREF_KEYS.has('__proto__'));
  });
});

describe('centre de notifications', () => {
  let env; let ctx; const ids = {}; const u = {}; let clock;
  const sub = (user, n) => ctx.db.run('INSERT INTO push_subscriptions (endpoint, user_id, label, created_at) VALUES (?, ?, ?, ?)', `https://fcm.googleapis.com/fcm/send/${n}`, user.id, n, Date.now());
  /** Tout ce qui attend dans la file de l'appareil `n` (vidée). */
  const drain = (user, n) => { const out = []; for (;;) { try { out.push(ctx.notifier.next(user, `https://fcm.googleapis.com/fcm/send/${n}`)); } catch { return out; } } };
  const settle = () => new Promise((r) => setImmediate(r));

  before(async () => {
    env = await startCorvus();
    ctx = env.corvus.ctx;
    ctx.push.sendOne = async () => 201;
    for (const n of ['maison', 'labo']) ids[n] = ctx.hosts.create({ name: n, hostname: `${n}.example`, username: 'pi', authType: 'password', password: 'x' }).id;
    u.admin = env.admin;
    u.op = makeUser(env.corvus, { username: 'ops-n', password: 'mot-de-passe-operateur', role: 'operator' });
    ctx.users.setGrants(u.op.id, [{ scope: 'host', target: ids.maison, role: 'operator' }]);
    u.ro = makeUser(env.corvus, { username: 'lecteur-n', password: 'mot-de-passe-lecteur', role: 'viewer' });
    ctx.users.setGrants(u.ro.id, [{ scope: 'host', target: ids.maison, role: 'viewer' }]);
    sub(u.admin, 'admin-tel'); sub(u.admin, 'admin-pc'); sub(u.op, 'ops'); sub(u.ro, 'ro');
    clock = { t: Date.now() };
    ctx.notifier.now = () => clock.t;
  });
  after(() => env.close());
  beforeEach(() => {
    clock.t += 10 * 60_000; // nouvelle minute, dédoublonnage expiré
    for (const x of Object.values(u)) ctx.notifier.resetPrefs(x.id);
    ctx.db.run('UPDATE hosts SET extra = \'{}\'');
    for (const [x, n] of [[u.admin, 'admin-tel'], [u.admin, 'admin-pc'], [u.op, 'ops'], [u.ro, 'ro']]) drain(x, n);
  });

  test('destinataires : comme le journal — admin tout ; les autres, leurs hôtes ; jamais un hôte non accordé', async () => {
    ctx.journal.add({ type: 'admin', event: 'host-create', host: ctx.hosts.find(ids.maison), user: null });
    ctx.journal.add({ type: 'admin', event: 'host-create', host: ctx.hosts.find(ids.labo), user: null });
    await settle();
    assert.deepEqual(drain(u.admin, 'admin-tel').map((n) => n.hostId).sort(), [ids.maison, ids.labo].sort());
    assert.equal(drain(u.admin, 'admin-pc').length, 2, 'chaque appareil a sa propre file');
    assert.deepEqual(drain(u.op, 'ops').map((n) => n.hostId), [ids.maison]);
    assert.deepEqual(drain(u.ro, 'ro').map((n) => n.hostId), [ids.maison]);
    // Événement sans hôte d'un autre compte (ex. création de compte) : administrateurs seulement
    ctx.journal.add({ type: 'account', event: 'create', user: { id: 'autre', username: 'autre' }, detail: 'x' });
    await settle();
    assert.equal(drain(u.admin, 'admin-tel').length, 1);
    assert.equal(drain(u.op, 'ops').length, 0);
  });

  test('contenu : titre du catalogue, hôte, détail, auteur ; aucune donnée dans le push lui-même', async () => {
    const calls = [];
    ctx.push.sendOne = async (...a) => { calls.push(a); return 201; };
    ctx.journal.add({ type: 'agent', event: 'auth-failed', host: ctx.hosts.find(ids.maison), user: null, ok: false, detail: 'signature invalide pour l\'agent x' });
    await settle();
    const [n] = drain(u.admin, 'admin-tel');
    assert.equal(n.title, 'Signature d\'agent invalide');
    assert.match(n.body, /^maison \(pi@maison\.example\) — signature invalide/);
    assert.ok(calls.length >= 1 && calls.every((c) => c.length === 1 && typeof c[0] === 'string'));
    ctx.push.sendOne = async () => 201;
  });

  test('préférences : défauts, catégorie, événement prioritaire, retour au défaut (null)', async () => {
    const { notifier } = ctx;
    const fire = async (type, event) => { ctx.journal.add({ type, event, host: ctx.hosts.find(ids.maison), user: null }); await settle(); return drain(u.op, 'ops').length; };
    assert.equal(await fire('terminal', 'open'), 0, 'action courante : coupée par défaut');
    assert.equal(await fire('admin', 'host-delete'), 1, 'événement notable : activé par défaut');
    assert.equal(await fire('git', 'pull'), 0, 'catégorie coupée par défaut');
    notifier.setPrefs(u.op.id, { git: true });
    clock.t += 120_000;
    assert.equal(await fire('git', 'pull'), 1, 'catégorie activée : tous ses événements');
    notifier.setPrefs(u.op.id, { admin: false });
    clock.t += 120_000;
    assert.equal(await fire('admin', 'host-delete'), 0, 'catégorie coupée');
    notifier.setPrefs(u.op.id, { 'admin.host-delete': true });
    clock.t += 120_000;
    assert.equal(await fire('admin', 'host-delete'), 1, 'l\'événement l\'emporte sur sa catégorie');
    notifier.setPrefs(u.op.id, { 'admin.host-delete': null, admin: null });
    assert.deepEqual({ ...notifier.prefsOf(u.op.id) }, { git: true });
    assert.equal(notifier.enabled(notifier.prefsOf(u.op.id), 'constructor'), false, 'aucune clé héritée du prototype');
  });

  test('mes propres actions : coupées par défaut, sauf les résultats d\'opérations longues ; réglables', async () => {
    const me = { id: u.op.id, username: 'ops-n' };
    ctx.journal.add({ type: 'admin', event: 'host-delete', host: ctx.hosts.find(ids.maison), user: me });
    ctx.journal.add({ type: 'sftp', event: 'copy-done', host: ctx.hosts.find(ids.maison), user: me, detail: 'copie' });
    await settle();
    assert.deepEqual(drain(u.op, 'ops').map((n) => n.key), ['sftp.copy-done']);
    assert.deepEqual(drain(u.admin, 'admin-tel').map((n) => n.key).sort(), ['admin.host-delete', 'sftp.copy-done'], 'les autres comptes sont prévenus');
    ctx.notifier.setPrefs(u.op.id, { self: true });
    clock.t += 120_000;
    ctx.journal.add({ type: 'admin', event: 'host-delete', host: ctx.hosts.find(ids.maison), user: me });
    await settle();
    assert.equal(drain(u.op, 'ops').length, 1);
  });

  test('alertes : par type ; une alerte CRITIQUE passe toujours (catégorie coupée, hôte coupé)', async () => {
    ctx.notifier.setPrefs(u.op.id, { alert: false, 'alert.host-down': false, 'alert.ransom': false });
    ctx.alerts.raise({ kind: 'host-down', severity: 'warn', message: 'maison injoignable', hostId: ids.maison });
    await settle();
    assert.equal(drain(u.op, 'ops').length, 0);
    assert.equal(drain(u.ro, 'ro').length, 1, 'un autre compte la reçoit');
    ctx.db.run('UPDATE hosts SET extra = ? WHERE id = ?', JSON.stringify({ alertsMuted: true }), ids.maison);
    const id = ctx.alerts.raise({ kind: 'ransom:canary:/srv/x', severity: 'critical', message: 'RANSOMWARE POSSIBLE', hostId: ids.maison });
    await settle();
    const [n] = drain(u.op, 'ops');
    assert.equal(n.alertId, id);
    assert.equal(n.severity, 'critical');
    assert.equal(ctx.notifier.view(u.op.id).categories.find((c) => c.key === 'alert').events.find((e) => e.key === 'alert.ransom').enabled, true, 'verrouillée');
  });

  test('hôte aux alertes coupées : aucun événement de cet hôte, sauf la séquence OSC 777 de son propre terminal', async () => {
    ctx.db.run('UPDATE hosts SET extra = ? WHERE id = ?', JSON.stringify({ alertsMuted: true }), ids.maison);
    ctx.journal.add({ type: 'admin', event: 'host-delete', host: ctx.hosts.find(ids.maison), user: null });
    await ctx.notifier.terminal({ owner: { id: u.op.id }, hostId: ids.maison, sessionId: 's1', title: 'build', body: 'terminé ✔' });
    await settle();
    assert.deepEqual(drain(u.op, 'ops').map((n) => n.key), ['terminal.notify']);
    assert.deepEqual(drain(u.admin, 'admin-tel').map((n) => n.key), [], 'OSC 777 : au seul propriétaire');
  });

  test('débit borné : dédoublonnage sur une minute ; au plus 20 par minute, puis un résumé', async () => {
    const h = ctx.hosts.find(ids.maison);
    ctx.journal.add({ type: 'admin', event: 'host-delete', host: h, user: null });
    ctx.journal.add({ type: 'admin', event: 'host-delete', host: h, user: null });
    await settle();
    assert.equal(drain(u.ro, 'ro').length, 1, 'doublon dans la minute : ignoré');
    ctx.notifier.setPrefs(u.ro.id, { git: true });
    clock.t = Math.ceil(clock.t / 60_000) * 60_000 + 1000;
    ctx.notifier.dedupMs = 0; // seul le plafond par minute est mesuré ici
    try {
      for (let i = 0; i < 30; i++) await ctx.notifier.dispatch({ key: 'git', body: `p${i}`, hostId: ids.maison });
    } finally { ctx.notifier.dedupMs = 60_000; }
    assert.equal(drain(u.ro, 'ro').length, 20, 'plafond : 20 par minute');
    clock.t += 60_000;
    ctx.journal.add({ type: 'admin', event: 'host-create', host: h, user: null });
    await settle();
    const after = drain(u.ro, 'ro');
    assert.ok(after.some((n) => /notification\(s\) de plus/.test(n.body)), 'résumé de ce qui a été retenu');
  });

  test('file par appareil : FIFO, bornée, expirée ; l\'appareil d\'un autre compte ne se lit pas', async () => {
    const { notifier } = ctx;
    notifier.setPrefs(u.op.id, { other: true });
    Object.assign(notifier, { dedupMs: 0, perMinute: 1000 });
    try {
      for (let i = 0; i < 60; i++) await notifier.dispatch({ key: 'other', body: `n${i}`, hostId: ids.maison });
    } finally { Object.assign(notifier, { dedupMs: 60_000, perMinute: 20 }); }
    const all = drain(u.op, 'ops');
    assert.equal(all.length, 50, 'au plus 50 en attente');
    assert.equal(all[0].body, 'n10');
    assert.equal(all.at(-1).body, 'n59');
    await notifier.dispatch({ key: 'other', body: 'secret-ops', hostId: ids.maison });
    assert.throws(() => notifier.next(u.ro, 'https://fcm.googleapis.com/fcm/send/ops'), /Aucune/, 'l\'appareil d\'un autre compte : rien');
    clock.t += 16 * 60_000;
    assert.throws(() => notifier.next(u.op, 'https://fcm.googleapis.com/fcm/send/ops'), /Aucune/, 'expirée après 15 min');
  });

  test('audit 1.4.2 : droit retiré (ou compte désactivé) APRÈS la mise en file → la notification n\'est plus livrée', async () => {
    ctx.journal.add({ type: 'admin', event: 'host-delete', host: ctx.hosts.find(ids.maison), user: null, detail: 'contenu de maison' });
    await settle();
    ctx.users.setGrants(u.op.id, []); // l'accès à « maison » est retiré pendant que la notification attend
    try {
      assert.throws(() => ctx.notifier.next(u.op, 'https://fcm.googleapis.com/fcm/send/ops'), /Aucune/);
      assert.throws(() => ctx.notifier.next(u.op, ''), /Aucune/, 'ni par la lecture sans appareil');
    } finally { ctx.users.setGrants(u.op.id, [{ scope: 'host', target: ids.maison, role: 'operator' }]); }
    ctx.journal.add({ type: 'admin', event: 'host-create', host: ctx.hosts.find(ids.maison), user: null });
    await settle();
    ctx.db.run('UPDATE users SET disabled = 1 WHERE id = ?', u.ro.id);
    try { assert.throws(() => ctx.notifier.next(u.ro, 'https://fcm.googleapis.com/fcm/send/ro'), /Aucune/); } finally { ctx.db.run('UPDATE users SET disabled = 0 WHERE id = ?', u.ro.id); }
  });

  test('une notification restée en file ne décale plus les suivantes : chaque push livre tout ce qui attend', async () => {
    const { notifier } = ctx;
    const ep = 'https://fcm.googleapis.com/fcm/send/admin-tel';
    await notifier.test(u.admin.id); // affichée par un ancien service worker sans être retirée de la file
    ctx.journal.add({ type: 'auth', event: 'login', ok: false, user: null, detail: 'BAD_CREDENTIALS (x)' });
    await settle();
    const got = notifier.pending(u.admin, ep);
    assert.deepEqual(got.map((n) => n.title), ['Corvus', 'Échec de connexion à Corvus'], 'le test ET la connexion échouée, dans l\'ordre');
    assert.ok(!got.some((n) => 'actorId' in n), 'champ interne jamais livré');
    // Push sans nouveauté : la dernière est réaffichée (même étiquette côté appareil), jamais le texte générique
    assert.deepEqual(notifier.pending(u.admin, ep).map((n) => n.title), ['Échec de connexion à Corvus']);
    // Adresse écrite autrement (normalisation d'URL) : c'est bien le même appareil
    await notifier.dispatch({ key: 'other', body: 'x', critical: true });
    assert.equal(notifier.pending(u.admin, 'HTTPS://FCM.GOOGLEAPIS.COM/fcm/send/admin-tel').length, 1);
    drain(u.admin, 'admin-pc');
  });

  test('compte désactivé : plus rien', async () => {
    ctx.db.run('UPDATE users SET disabled = 1 WHERE id = ?', u.ro.id);
    ctx.journal.add({ type: 'admin', event: 'host-delete', host: ctx.hosts.find(ids.maison), user: null });
    await settle();
    assert.equal(drain(u.ro, 'ro').length, 0);
    ctx.db.run('UPDATE users SET disabled = 0 WHERE id = ?', u.ro.id);
  });
});

describe('retour d\'un hôte', () => {
  test('journalisé (et donc notifié) après une interruption assez longue ; pas après une micro-coupure', () => {
    const rows = [];
    const db = { state: null, get() { return this.state; }, run(sql, hostId, state, since, now, lat, err) { this.state = { state, since, checked_at: now, latency_ms: lat, error: err }; } };
    const hs = new HostStatus({ db, hosts: { find: () => ({ id: 'h', name: 'msi', hostname: 'msi' }) }, pool: {}, journal: { add: (e) => rows.push(e) }, downAlertMin: 5 });
    db.state = { state: 'down', since: Date.now() - 30_000 };
    hs.record('h', { ok: true });
    assert.equal(rows.length, 0, 'micro-coupure');
    db.state = { state: 'down', since: Date.now() - 3 * 3600_000 };
    hs.record('h', { ok: true });
    assert.equal(rows.length, 1);
    assert.equal(rows[0].type, 'host');
    assert.equal(rows[0].event, 'up');
    assert.match(rows[0].detail, /après 3 h/);
  });
});

describe('routes des préférences', () => {
  let env; let a; let b;
  before(async () => {
    env = await startCorvus();
    const mk = async (username, role) => { const x = makeUser(env.corvus, { username, password: `mot-de-passe-${username}-x`, role }); const c = new CorvusClient(env.base, { corvus: env.corvus, user: x }); assert.equal((await c.login()).status, 200); return [c, x]; };
    [a] = await mk('lecteur-a', 'viewer');
    [b] = await mk('lecteur-b', 'viewer');
  });
  after(() => env.close());

  test('lire, modifier, revenir par défaut (confirmé) ; journalisé ; ses préférences seulement', async () => {
    const v0 = await a.api('GET', '/api/notifications/prefs');
    assert.equal(v0.status, 200);
    assert.ok(v0.body.categories.length > 20);
    const r = await a.api('PUT', '/api/notifications/prefs', { prefs: { git: true, 'terminal.open': true, self: true } });
    assert.equal(r.status, 200);
    assert.equal(r.body.self, true);
    assert.equal(r.body.categories.find((c) => c.key === 'git').enabled, true);
    assert.equal((await b.api('GET', '/api/notifications/prefs')).body.categories.find((c) => c.key === 'git').enabled, false, 'l\'autre compte n\'est pas touché');
    assert.equal((await a.api('DELETE', '/api/notifications/prefs', {})).status, 400, 'confirmation exigée');
    const d = await a.api('DELETE', '/api/notifications/prefs', { confirm: true });
    assert.equal(d.status, 200);
    assert.equal(d.body.categories.find((c) => c.key === 'git').enabled, false);
    const j = env.corvus.ctx.db.all("SELECT event, username FROM audit WHERE type = 'account' AND event LIKE 'notify-%'");
    assert.deepEqual(j.map((x) => x.event), ['notify-prefs', 'notify-reset']);
    assert.ok(j.every((x) => x.username === 'lecteur-a'));
  });

  test('entrées hostiles refusées', async () => {
    for (const prefs of [undefined, null, [], 'git', {}, { inconnu: true }, { __proto__: true }, { 'constructor': true }, { git: 'oui' }, { git: 1 },
      { ['x'.repeat(5000)]: true }, Object.fromEntries(Array.from({ length: 500 }, (_, i) => [`k${i}`, true]))]) {
      assert.equal((await a.api('PUT', '/api/notifications/prefs', { prefs })).status, 400, JSON.stringify(prefs)?.slice(0, 40));
    }
    assert.equal((await a.api('PUT', '/api/notifications/prefs', { prefs: { userId: true } })).status, 400);
    assert.equal((await a.api('GET', `/api/push/latest?endpoint=${'x'.repeat(2000)}`)).status, 400);
    assert.deepEqual({ ...env.corvus.ctx.notifier.prefsOf('lecteur-a') }, {});
  });

  test('/api/push/latest : toutes les notifications en attente de l\'appareil, avec leurs boutons', async () => {
    const { ctx } = { ctx: env.corvus.ctx };
    const me = ctx.users.byName('lecteur-a');
    const ep = 'https://fcm.googleapis.com/fcm/send/route-a';
    ctx.push.sendOne = async () => 201;
    ctx.db.run('INSERT INTO push_subscriptions (endpoint, user_id, label, created_at) VALUES (?, ?, ?, ?)', ep, me.id, 'a', Date.now());
    await ctx.notifier.test(me.id);
    await ctx.notifier.test(me.id);
    const r = await a.api('GET', `/api/push/latest?endpoint=${encodeURIComponent(ep)}`);
    assert.equal(r.status, 200);
    assert.equal(r.body.notifications.length, 2);
    assert.deepEqual(r.body.notification, r.body.notifications[0], 'compatibilité : la première');
    assert.ok(r.body.notifications.every((n) => Array.isArray(n.actions) && n.actions[0].action === 'open'));
  });

  test('variantes de casse et « / » final ; sans compte : 401 ; sans en-tête anti-CSRF : 403', async () => {
    for (const p of ['/api/Notifications/Prefs', '/api/notifications/prefs/', '/API/NOTIFICATIONS/PREFS']) {
      assert.equal((await a.api('PUT', p, { prefs: { git: true } })).status, 200, p);
    }
    const anon = await fetch(`${env.base}/api/notifications/prefs`, { method: 'PUT', headers: { 'content-type': 'application/json', 'x-corvus': '1' }, body: '{"prefs":{"git":true}}' });
    assert.equal(anon.status, 401);
    assert.equal((await a.api('PUT', '/api/notifications/prefs', { prefs: { git: false } }, { csrf: false })).status, 403);
  });
});
