// Mises à jour des hôtes : /api/updates/… et /api/hosts/:id/updates/…
//
// Liste de contrôle (CLAUDE.md, « Sécurité », §2) :
//  a. roleGuard dans CE routeur : viewer (lire), operator (analyser, appliquer, annuler), admin (fenêtre de maintenance, dérogation à la fenêtre) ;
//  b. ctx.requireHost sur chaque hôte (non accordé = 404) ; appliquer à un groupe exige operator sur TOUS les hôtes (sinon 404 et rien ne part) ;
//  c. règles dans GLOBAL_RULES / hostLevel (access.js) et STRICT_PATHS (ratelimit.js : appliquer coûte cher et modifie les hôtes) ;
//  d. tests : test/second-barrier.test.js, test/accounts.test.js (variantes), test/posture-updates.test.js ;
//  e. journal : compte, IP, hôte, résultat — jamais la sortie des commandes.
import { Router } from 'express';
import * as v from '../lib/validate.js';
import { HttpError } from '../lib/validate.js';
import { roleGuard } from '../lib/access.js';
import { Users } from '../lib/users.js';

export function updateRoutes(ctx) {
  const r = Router();
  const U = () => ctx.updates;
  const viewer = roleGuard(ctx, 'viewer');
  const operator = roleGuard(ctx, 'operator');
  const admin = roleGuard(ctx, 'admin');
  const who = (req) => ({ user: req.user, ip: req.ip });
  const hostOf = (req, level) => ctx.requireHost(req.user, v.id(req.params.id), level).host;
  const visible = (req) => ctx.hosts.hosts.filter((h) => Users.atLeast(ctx.users.hostRole(req.user, h), 'viewer'));
  /** Hôte d'une exécution, avec le droit demandé (inconnu ou non accordé : 404). */
  const runHost = (req, level) => {
    const hostId = U().hostOfRun(v.id(req.params.runId, 'exécution'));
    if (!hostId) throw new HttpError(404, 'NOT_FOUND', 'Exécution introuvable');
    return ctx.requireHost(req.user, hostId, level).host;
  };

  r.use('/updates', viewer);

  r.get('/updates/fleet', (req, res) => res.json({ hosts: U().fleet(visible(req)), window: U().window(), inWindow: U().inWindow() }));
  r.get('/updates/window', (req, res) => res.json({ window: U().window(), inWindow: U().inWindow() }));
  r.put('/updates/window', admin, (req, res) => res.json({ window: U().setWindow(req.body?.window ?? null, who(req)) }));

  // Appliquer à plusieurs hôtes (un groupe ou une liste) : operator sur TOUS, confirmation obligatoire, dérogation à la fenêtre réservée aux administrateurs.
  r.post('/updates/apply', operator, (req, res) => {
    const b = req.body || {};
    let list;
    if (b.group !== undefined) {
      const g = v.str(b.group, 'groupe', { min: 1, max: 100 });
      list = ctx.hosts.hosts.filter((h) => (h.group || '') === g);
      if (!list.length) throw new HttpError(404, 'NOT_FOUND', 'Groupe introuvable');
    } else {
      if (!Array.isArray(b.hostIds) || !b.hostIds.length || b.hostIds.length > 50) throw new HttpError(400, 'INVALID', 'hostIds : 1 à 50 identifiants (ou un groupe)');
      list = [...new Set(b.hostIds.map((id) => v.id(id, 'hôte')))].map((id) => ctx.requireHost(req.user, id, 'viewer').host);
    }
    for (const h of list) ctx.requireHost(req.user, h.id, 'operator'); // tous accordés, sinon rien ne part
    if (b.overrideWindow === true && req.user.role !== 'admin') throw new HttpError(403, 'FORBIDDEN', 'Passer outre la fenêtre de maintenance est réservé aux administrateurs');
    res.status(202).json({ runs: U().start(list, { confirm: b.confirm, securityOnly: b.securityOnly ?? false, snapshotBefore: b.snapshotBefore ?? false, overrideWindow: b.overrideWindow ?? false, ...who(req) }) });
  });

  r.get('/updates/runs/:runId', (req, res) => { runHost(req, 'viewer'); res.json({ run: U().view(v.id(req.params.runId, 'exécution'), req.query.since) }); });
  r.post('/updates/runs/:runId/cancel', operator, (req, res) => { runHost(req, 'operator'); res.json(U().cancel(v.id(req.params.runId, 'exécution'), who(req))); });

  r.get('/hosts/:id/updates', viewer, (req, res) => {
    const host = hostOf(req, 'viewer');
    res.json({ last: U().last(host.id), history: U().history(host.id, req.query.limit), window: U().window(), inWindow: U().inWindow() });
  });
  r.post('/hosts/:id/updates/scan', operator, async (req, res) => {
    const host = hostOf(req, 'operator');
    res.json({ scan: await U().scan(host, who(req)) });
  });
  r.post('/hosts/:id/updates/apply', operator, (req, res) => {
    const host = hostOf(req, 'operator');
    const b = req.body || {};
    if (b.overrideWindow === true && req.user.role !== 'admin') throw new HttpError(403, 'FORBIDDEN', 'Passer outre la fenêtre de maintenance est réservé aux administrateurs');
    res.status(202).json({ runs: U().start([host], { confirm: b.confirm, securityOnly: b.securityOnly ?? false, snapshotBefore: b.snapshotBefore ?? false, overrideWindow: b.overrideWindow ?? false, ...who(req) }) });
  });

  return r;
}
