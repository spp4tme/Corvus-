// Alertes coupées par hôte : réglage d'un administrateur de l'hôte ; l'alerte reste dans l'historique et le journal,
// acquittée d'office et sans notification ; une alerte CRITIQUE passe toujours.
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startCorvus, CorvusClient, makeUser } from './helpers/corvus.js';
import { MUTED_BY } from '../server/lib/alerts.js';

describe('alertes coupées par hôte', () => {
  let env; let admin; const ids = {}; const sent = [];
  const asUser = async (u) => { const c = new CorvusClient(env.base, { corvus: env.corvus, user: u }); assert.equal((await c.login()).status, 200); return c; };
  before(async () => {
    env = await startCorvus();
    admin = env.client; await admin.login();
    for (const n of ['msi', 'labo']) ids[n] = (await admin.api('POST', '/api/hosts', { name: n, hostname: `${n}.example`, username: 'pi', password: 'x' })).body.host.id;
    env.corvus.ctx.alerts.notify = (n) => sent.push(n);
  });
  after(() => env.close());

  test('administrateur : coupe puis rétablit ; valeur invalide refusée', async () => {
    for (const bad of ['oui', 2, null, {}]) {
      assert.equal((await admin.api('PATCH', `/api/hosts/${ids.msi}`, { alertsMuted: bad })).status, 400, JSON.stringify(bad));
    }
    let r = await admin.api('PATCH', `/api/hosts/${ids.msi}`, { alertsMuted: true });
    assert.equal(r.status, 200);
    assert.equal(r.body.host.alertsMuted, true);
    assert.equal((await admin.api('GET', '/api/hosts')).body.hosts.find((h) => h.id === ids.msi).alertsMuted, true);
    assert.equal((await admin.api('GET', '/api/hosts')).body.hosts.find((h) => h.id === ids.labo).alertsMuted, undefined);
    r = await admin.api('PATCH', `/api/hosts/${ids.msi}`, { alertsMuted: false });
    assert.equal(r.body.host.alertsMuted, undefined, 'désactivé : le champ disparaît');
    const j = (await admin.api('GET', '/api/journal?type=admin')).body.entries.filter((e) => e.event === 'host-update' && /alertsMuted/.test(e.detail));
    assert.equal(j.length, 2, 'chaque changement est journalisé');
  });

  test('alerte d\'un hôte coupé : conservée, journalisée, acquittée d\'office, sans notification ; une seule par heure', async () => {
    const { alerts, db } = env.corvus.ctx;
    await admin.api('PATCH', `/api/hosts/${ids.msi}`, { alertsMuted: true });
    sent.length = 0;
    const id = alerts.raise({ kind: 'host-down', severity: 'warn', message: 'msi est injoignable', hostId: ids.msi });
    assert.ok(id);
    assert.equal(sent.length, 0, 'aucune notification');
    const row = db.get('SELECT ack_at, ack_by FROM alerts WHERE id = ?', id);
    assert.ok(row.ack_at);
    assert.equal(row.ack_by, MUTED_BY);
    assert.equal(alerts.open(id), null, 'pas dans la bannière');
    assert.equal(alerts.raise({ kind: 'host-down', severity: 'warn', message: 'msi est injoignable', hostId: ids.msi }), null, 'dédoublonnée même acquittée');
    const st = (await admin.api('GET', '/api/system/status')).body;
    assert.equal(st.alerts.open, 0);
    const j = (await admin.api('GET', '/api/journal?type=alert')).body.entries.filter((e) => e.event === 'host-down');
    assert.equal(j.length, 1);
    assert.match(j[0].detail, /alertes de l'hôte coupées/);
    // Un autre hôte n'est pas concerné
    const other = alerts.raise({ kind: 'host-down', severity: 'warn', message: 'labo est injoignable', hostId: ids.labo });
    assert.ok(alerts.open(other));
    assert.equal(sent.length, 1);
  });

  test('une alerte CRITIQUE d\'un hôte coupé passe toujours', () => {
    const { alerts } = env.corvus.ctx;
    sent.length = 0;
    const id = alerts.raise({ kind: 'ransom:suspect', severity: 'critical', message: 'RANSOMWARE POSSIBLE', hostId: ids.msi });
    assert.ok(alerts.open(id));
    assert.equal(sent.length, 1);
    assert.equal(sent[0].severity, 'critical');
  });

  test('rétabli : les alertes reviennent normalement', async () => {
    const { alerts } = env.corvus.ctx;
    await admin.api('PATCH', `/api/hosts/${ids.msi}`, { alertsMuted: false });
    sent.length = 0;
    const id = alerts.raise({ kind: 'agent.offline', severity: 'warn', message: 'agent hors ligne', hostId: ids.msi });
    assert.ok(alerts.open(id));
    assert.equal(sent.length, 1);
  });

  test('droits : opérateur et lecteur de l\'hôte refusés (variantes comprises) ; hôte non accordé : 404', async () => {
    const { users, hosts } = env.corvus.ctx;
    const op = makeUser(env.corvus, { username: 'ops-muet', password: 'mot-de-passe-operateur', role: 'operator' });
    users.setGrants(op.id, [{ scope: 'host', target: ids.msi, role: 'operator' }]);
    const ro = makeUser(env.corvus, { username: 'lecteur-muet', password: 'mot-de-passe-lecteur', role: 'viewer' });
    users.setGrants(ro.id, [{ scope: 'host', target: ids.msi, role: 'viewer' }]);
    const cop = await asUser(op); const cro = await asUser(ro);
    const variants = [`/api/hosts/${ids.msi}`, `/api/Hosts/${ids.msi}`, `/api/hosts/${ids.msi}/`, `/API/HOSTS/${ids.msi}`];
    for (const c of [cop, cro]) {
      for (const u of variants) assert.equal((await c.api('PATCH', u, { alertsMuted: true })).status, 403, u);
      assert.equal((await c.api('PATCH', `/api/hosts/${ids.labo}`, { alertsMuted: true })).status, 404, 'hôte non accordé');
    }
    assert.equal(hosts.get(ids.msi).alertsMuted, undefined);
    assert.equal(hosts.get(ids.labo).alertsMuted, undefined);
    // Sans compte : 401
    const anon = await fetch(`${env.base}/api/hosts/${ids.msi}`, { method: 'PATCH', headers: { 'content-type': 'application/json', 'x-corvus': '1' }, body: '{"alertsMuted":true}' });
    assert.equal(anon.status, 401);
  });
});
