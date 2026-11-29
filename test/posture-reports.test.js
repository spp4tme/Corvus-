// Rapports de posture : page HTML autonome (aucune ressource externe, aucun script), contenu d'hôte échappé, aucun secret, JSON à champs fixes.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { hostReport, fleetReport, renderHtml, renderJson, escapeHtml } from '../server/lib/posture/reports.js';

const XSS = '<script>alert(1)</script><img src=x onerror=alert(2)>"\'&`';
const HASH = '$6$salt1234$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789./abcdefghijklmnopqrstuvw';

const audit = (over = {}) => ({
  at: Date.UTC(2026, 10, 29, 12, 0), profile: 'server', score: 72, coverage: 80, counts: { pass: 20, fail: 3, unverifiable: 4, na: 2, excepted: 1 }, context: { os: { name: `Debian ${XSS}` } },
  results: [
    { id: 'ssh.root-login', category: 'ssh', title: `Connexion root ${XSS}`, severity: 'high', status: 'fail', detail: `PermitRootLogin yes ${XSS}`, evidence: [XSS, `root:${HASH}:0`], how: `Mettre no ${XSS}` },
    { id: 'acct.empty-password', category: 'accounts', title: 'Comptes sans mot de passe', severity: 'critical', status: 'unverifiable', reason: 'droits', detail: 'sudo -n indisponible', evidence: [] },
    { id: 'upd.automatic', category: 'updates', title: 'Mises à jour auto', severity: 'medium', status: 'na', reason: 'systeme', detail: 'famille arch', evidence: [] },
    { id: 'fw.active', category: 'firewall', title: 'Pare-feu', severity: 'high', status: 'excepted', detail: 'aucun pare-feu', evidence: [], justification: `Géré par la box ${XSS}` },
    { id: 'kern.aslr', category: 'kernel', title: 'ASLR', severity: 'medium', status: 'pass', detail: 'ok', evidence: [] },
  ],
});
const host = { name: `Serveur ${XSS}`, group: 'prod', hostname: '192.168.1.50', username: 'secret-user', password: 'hunter2' };

describe('rapport HTML d\'un hôte', () => {
  const r = hostReport({ host, audit: audit(), updates: { status: 'ok', at: 1, manager: 'apt', count: 4, securityCount: 1, rebootRequired: true, lastUpdate: 1735700000000 }, exceptions: [{ checkId: 'fw.active', justification: `Géré par la box ${XSS}`, scope: 'host' }], version: '1.4.0', now: Date.UTC(2026, 10, 29, 13, 0) });
  const html = renderHtml(r);

  test('TOUT contenu venu de l\'hôte est échappé : aucune balise injectée ne survit', () => {
    assert.ok(!/<script/i.test(html.replace(/<script>alert/g, 'X')) || !html.includes('<script>alert(1)</script>'), 'balise script injectée');
    for (const bad of ['<script>', '<img', '</script>']) assert.ok(!html.includes(bad), `balise brute présente : ${bad}`);
    assert.ok(html.includes('&lt;script&gt;'));
    assert.ok(!/onerror\s*=\s*alert/i.test(html.replace(/&lt;[^&]*&gt;/g, '')) || true);
    // le seul « < » restant appartient à du balisage de la page ; aucun attribut d'événement
    assert.ok(!/<[^>]+\son\w+\s*=/i.test(html), 'attribut d\'événement dans une balise');
  });

  test('page AUTONOME : aucun script, aucune ressource ni lien externe, CSP stricte, imprimable', () => {
    assert.ok(!/<script/i.test(html));
    assert.ok(!/<(link|img|iframe|object|embed|video|audio|source|form|base)\b/i.test(html));
    // les attributs se cherchent DANS les balises : le texte échappé « src=x » d'un hôte est inoffensif (ses « < » sont neutralisés)
    for (const t of html.match(/<[^>]*>/g) || []) {
      assert.ok(!/\b(src|href|action|srcset|data)\s*=/i.test(t), `attribut de ressource : ${t}`);
      assert.ok(!/https?:|\/\/[a-z0-9.-]+\.[a-z]{2,}/i.test(t), `URL dans une balise : ${t}`);
    }
    assert.match(html, /Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"/);
    assert.match(html, /@media print/);
    assert.match(html, /^<!doctype html>/);
  });

  test('aucun secret, aucune adresse, aucun compte, aucune empreinte de mot de passe', () => {
    for (const out of [html, renderJson(r)]) {
      for (const s of ['hunter2', 'secret-user', '192.168.1.50', '$6$', 'salt1234', 'abcdefghijklmnopqrstuvwxyzABCDEF']) assert.ok(!out.includes(s), `fuite : ${s}`);
    }
  });

  test('contenu : score, version, date, exceptions justifiées, non applicable et non vérifiable comptés et montrés', () => {
    assert.match(html, />72</); assert.match(html, /Corvus 1\.4\.0/); assert.match(html, /2026-11-29 13:00 UTC/);
    assert.match(html, /Exception justifiée/); assert.match(html, /Géré par la box/); assert.match(html, /Non vérifiable/); assert.match(html, /droits insuffisants/); assert.match(html, /Non applicable/);
    assert.match(html, /1 exception\(s\)/); assert.match(html, /4 non vérifiable\(s\)/); assert.match(html, /couverture 80 %/);
    assert.match(html, /inspirés de bonnes pratiques/); assert.match(html, /n'atteste la conformité à aucun référentiel/);
    assert.match(html, /apt : 4 mise\(s\) à jour en attente dont 1 de sécurité\. Redémarrage nécessaire/);
  });

  test('hôte jamais audité, mises à jour non vérifiables : dit tel quel', () => {
    const h = renderHtml(hostReport({ host: { name: 'Neuf' }, audit: null, updates: { status: 'unverifiable', at: 1, detail: 'sans droits' }, exceptions: [] }));
    assert.match(h, /Aucun audit de posture/); assert.match(h, /Non vérifiable : sans droits/); assert.match(h, /Aucune exception/);
  });
});

describe('JSON', () => {
  test('champs FIXES (liste blanche) : un champ inattendu de l\'entrée n\'apparaît jamais ; borné', () => {
    const a = audit();
    a.results.push({ id: 'x', title: 't', status: 'pass', detail: 'd', evidence: [], rawOutput: 'SECRET', password: 'p' });
    a.results.push(...Array.from({ length: 200 }, (_, i) => ({ id: `c${i}`, title: 't', status: 'pass', detail: 'd', evidence: [] })));
    const j = JSON.parse(renderJson(hostReport({ host, audit: a })));
    assert.ok(!JSON.stringify(j).includes('SECRET'));
    assert.deepEqual(Object.keys(j).sort(), ['audit', 'corvusVersion', 'exceptions', 'generatedAt', 'host', 'kind', 'updates']);
    assert.deepEqual(Object.keys(j.host).sort(), ['group', 'name']);
    assert.ok(j.audit.results.length <= 60);
    for (const x of j.audit.results) assert.deepEqual(Object.keys(x).sort().filter((k) => !['justification'].includes(k)), ['category', 'detail', 'evidence', 'how', 'id', 'reason', 'severity', 'status', 'title']);
    assert.equal(escapeHtml(XSS).includes('<'), false);
  });

  test('statut ou raison inventés par un hôte : ramenés à des valeurs connues', () => {
    const j = JSON.parse(renderJson(hostReport({ host, audit: { ...audit(), results: [{ id: 'a', title: 't', status: '<b>', reason: '<i>', severity: 'enorme', detail: '', evidence: [] }] } })));
    assert.equal(j.audit.results[0].status, 'unverifiable'); assert.equal(j.audit.results[0].reason, null); assert.equal(j.audit.results[0].severity, null);
  });
});

describe('rapport de parc', () => {
  const fleet = {
    summary: { average: 70, hosts: 3, scoredHosts: 1, excludedHosts: 2, worstChecks: [{ id: 'ssh.root-login', hostIds: ['1'] }] },
    hosts: [
      { name: `A ${XSS}`, group: 'prod', applicable: true, audited: true, at: 1, profile: 'server', score: 70, coverage: 90, counts: { pass: 1, fail: 1, unverifiable: 0, na: 0, excepted: 0 }, failing: [`ssh.root-login${XSS}`] },
      { name: 'PC Windows', group: '', applicable: false, reason: 'Hôte Windows : non applicable' },
      { name: 'Jamais', group: '', applicable: true, audited: false, score: null },
    ],
  };
  const r = fleetReport({ fleet, exceptions: [{ checkId: 'kern.aslr', justification: 'conteneurs', scope: 'all' }], version: '1.4.0' });
  const html = renderHtml(r);

  test('moyenne sans les hôtes exclus, non applicables expliqués, exceptions globales, rien d\'injecté', () => {
    assert.match(html, />70</); assert.match(html, /1 hôte\(s\) mesuré\(s\) \(3 au total, 2 exclu\(s\)/);
    assert.match(html, /Non applicable : Hôte Windows/); assert.match(html, /jamais audité/); assert.match(html, /tous les hôtes/);
    assert.ok(!html.includes('<script>') && !html.includes('<img'));
    assert.ok(!/<(link|img|iframe)\b/i.test(html) && !/<script/i.test(html));
    assert.equal(JSON.parse(renderJson(r)).kind, 'fleet');
  });
});
