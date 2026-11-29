// Posture de conformité : /api/posture/… et /api/hosts/:id/posture/…
//
// Liste de contrôle (CLAUDE.md, « Sécurité », §2) :
//  a. roleGuard dans CE routeur : viewer (lire scores, historique, catalogue), operator (lancer un audit : il ouvre des connexions SSH),
//     admin (profil d'un hôte, exceptions) ;
//  b. ctx.requireHost sur chaque hôte (non accordé = 404) ; un audit de groupe exige operator sur TOUS les hôtes visés ;
//  c. règles dans GLOBAL_RULES / hostLevel (access.js) et STRICT_PATHS (ratelimit.js : un audit coûte cher) ;
//  d. tests : test/second-barrier.test.js, test/accounts.test.js (variantes), test/posture-routes.test.js ;
//  e. journal : compte, IP, hôte, résultat — jamais de sortie brute ni de secret.
import { Router } from 'express';
import * as v from '../lib/validate.js';
import { HttpError } from '../lib/validate.js';
import { roleGuard } from '../lib/access.js';
import { Users } from '../lib/users.js';
import { CHECKS } from '../lib/posture/checks.js';
import { PROFILES } from '../lib/posture/engine.js';
import { notApplicable } from '../lib/posture/service.js';
import { hostReport, fleetReport, renderHtml, renderJson } from '../lib/posture/reports.js';

export function postureRoutes(ctx) {
  const r = Router();
  const P = () => ctx.posture;
  const viewer = roleGuard(ctx, 'viewer');
  const operator = roleGuard(ctx, 'operator');
  const admin = roleGuard(ctx, 'admin');
  const who = (req) => ({ user: req.user, ip: req.ip });
  const hostOf = (req, level) => ctx.requireHost(req.user, v.id(req.params.id), level).host;

  /** Hôtes visibles (viewer) ou pilotables (operator) par ce compte. */
  const visible = (req, level = 'viewer') => ctx.hosts.hosts.filter((h) => Users.atLeast(ctx.users.hostRole(req.user, h), level));

  r.use('/posture', viewer);

  r.get('/posture/checks', (req, res) => res.json({
    profiles: PROFILES,
    checks: CHECKS.map((c) => ({ id: c.id, category: c.category, title: c.title, severity: c.severity, profiles: c.profiles || PROFILES, why: c.why, how: c.how, remediation: c.remediation || null })),
  }));

  // Parc : seulement les hôtes accordés ; non auditables (Windows, agent seul) listés à part, hors moyenne.
  r.get('/posture/fleet', (req, res) => res.json(P().fleet(visible(req))));

  r.get('/posture/report', (req, res) => {
    const format = fmt(req);
    const list = visible(req);
    const seen = new Set(); const ex = [];
    for (const h of list) for (const e of P().exceptionsOf(h.id)) { const k = `${e.hostId}:${e.checkId}`; if (!seen.has(k)) { seen.add(k); ex.push({ ...e, host: e.scope === 'all' ? null : h.name }); } }
    const report = fleetReport({ fleet: P().fleet(list), exceptions: ex, version: ctx.version });
    ctx.journal.add({ type: 'posture', event: 'report', user: req.user, ip: req.ip, ok: true, detail: `export ${format} du parc (${list.length} hôte(s))` });
    send(req, res, report, format, 'corvus-posture-parc');
  });

  // Audit de plusieurs hôtes : UN groupe ou une liste ; operator sur TOUS (sinon 404, comme pour les playbooks).
  r.post('/posture/fleet/audit', operator, async (req, res) => {
    const body = req.body || {};
    let list;
    if (body.group !== undefined) {
      const g = v.str(body.group, 'groupe', { min: 1, max: 100 });
      list = ctx.hosts.hosts.filter((h) => (h.group || '') === g);
      if (!list.length) throw new HttpError(404, 'NOT_FOUND', 'Groupe introuvable');
    } else {
      if (!Array.isArray(body.hostIds) || !body.hostIds.length || body.hostIds.length > 200) throw new HttpError(400, 'INVALID', 'hostIds : 1 à 200 identifiants (ou un groupe)');
      list = [...new Set(body.hostIds.map((id) => v.id(id, 'hôte')))].map((id) => ctx.requireHost(req.user, id, 'viewer').host);
    }
    for (const h of list) ctx.requireHost(req.user, h.id, 'operator'); // tous accordés, sinon rien ne part
    const ac = new AbortController();
    res.on('close', () => { if (!res.writableEnded) ac.abort(); });
    const results = await P().auditMany(list, { ...who(req), signal: ac.signal });
    res.json({ results, fleet: P().fleet(list) });
  });

  r.get('/hosts/:id/posture', viewer, (req, res) => {
    const host = hostOf(req, 'viewer');
    res.json({ applicable: !notApplicable(host), reason: notApplicable(host), profile: P().profileOf(host.id), audit: P().latest(host.id), exceptions: P().exceptionsOf(host.id) });
  });
  // Rapports (HTML autonome imprimable, ou JSON) : lecture seule, droits de lecture sur l'hôte ; l'export est journalisé.
  const send = (req, res, report, format, name) => {
    res.set({ 'Content-Disposition': `attachment; filename="${name}.${format}"`, 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'", 'Cache-Control': 'no-store' });
    if (format === 'json') res.type('application/json; charset=utf-8').send(renderJson(report));
    else res.type('text/html; charset=utf-8').send(renderHtml(report));
  };
  const fmt = (req) => { const f = req.query.format === undefined ? 'html' : String(req.query.format); if (!['html', 'json'].includes(f)) throw new HttpError(400, 'INVALID', 'format : html ou json'); return f; };
  r.get('/hosts/:id/posture/report', viewer, (req, res) => {
    const host = hostOf(req, 'viewer');
    const format = fmt(req);
    const report = hostReport({ host, audit: P().latest(host.id), updates: ctx.updates?.last(host.id) || null, exceptions: P().exceptionsOf(host.id), version: ctx.version });
    ctx.journal.add({ type: 'posture', event: 'report', host, user: req.user, ip: req.ip, ok: true, detail: `export ${format}` });
    send(req, res, report, format, 'corvus-posture-hote');
  });
  r.get('/hosts/:id/posture/history', viewer, (req, res) => { const host = hostOf(req, 'viewer'); res.json({ history: P().history(host.id, req.query.limit) }); });
  r.get('/hosts/:id/posture/diff', viewer, (req, res) => { const host = hostOf(req, 'viewer'); res.json(P().diff(host.id, req.query.audit ? v.id(String(req.query.audit), 'audit') : null)); });
  r.get('/hosts/:id/posture/audits/:auditId', viewer, (req, res) => { const host = hostOf(req, 'viewer'); res.json({ audit: P().get(host.id, v.id(req.params.auditId, 'audit')) }); });

  r.post('/hosts/:id/posture/audit', operator, async (req, res) => {
    const host = hostOf(req, 'operator');
    const ac = new AbortController();
    res.on('close', () => { if (!res.writableEnded) ac.abort(); });
    res.json({ audit: await P().audit(host, { ...who(req), signal: ac.signal }) });
  });

  // Profil et exceptions : administrateur (de l'hôte, donc du compte).
  r.put('/hosts/:id/posture/profile', admin, (req, res) => {
    const host = hostOf(req, 'admin');
    res.json({ profile: P().setProfile(host, req.body?.profile, who(req)) });
  });
  r.put('/hosts/:id/posture/exceptions', admin, (req, res) => {
    const host = hostOf(req, 'admin');
    res.json({ exceptions: P().addException(host, v.str(req.body?.checkId, 'contrôle', { min: 3, max: 60 }), req.body?.justification, who(req)) });
  });
  r.delete('/hosts/:id/posture/exceptions/:checkId', admin, (req, res) => {
    const host = hostOf(req, 'admin');
    P().removeException(host, v.str(req.params.checkId, 'contrôle', { min: 3, max: 60 }), who(req));
    res.json({ ok: true });
  });
  // Exception pour TOUS les hôtes : administrateur global.
  r.put('/posture/exceptions', admin, (req, res) => res.json({ exceptions: P().addException(null, v.str(req.body?.checkId, 'contrôle', { min: 3, max: 60 }), req.body?.justification, who(req)) }));
  r.delete('/posture/exceptions/:checkId', admin, (req, res) => { P().removeException(null, v.str(req.params.checkId, 'contrôle', { min: 3, max: 60 }), who(req)); res.json({ ok: true }); });

  return r;
}
