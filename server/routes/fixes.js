// Corrections guidées de posture : /api/hosts/:id/posture/fix/:checkId (plan, lancement) et /api/hosts/:id/posture/fixes/:fixId (suivi).
//
// Liste de contrôle (CLAUDE.md, « Sécurité », §2) :
//  a. roleGuard « admin » dans CE routeur pour le plan et le lancement (une correction modifie la configuration de l'hôte et peut couper l'accès) ;
//     « viewer » pour le suivi ;
//  b. ctx.requireHost(…, 'admin') : hôte non accordé = 404 ;
//  c. règle dans hostLevel (access.js) : tout /posture/fix* qui n'est pas une lecture exige « admin » (et le plan aussi, voir plus bas) ;
//  d. tests : test/second-barrier.test.js, test/accounts.test.js (variantes), test/posture-fixes.test.js ;
//  e. journal : compte, IP, hôte, résultat — jamais la sortie des commandes ; confirmation renforcée (nom de l'hôte retapé) côté serveur.
import { Router } from 'express';
import * as v from '../lib/validate.js';
import { roleGuard } from '../lib/access.js';

export function fixRoutes(ctx) {
  const r = Router();
  const F = () => ctx.fixes;
  const viewer = roleGuard(ctx, 'viewer');
  const admin = roleGuard(ctx, 'admin');
  const who = (req) => ({ user: req.user, ip: req.ip });
  const hostOf = (req, level) => ctx.requireHost(req.user, v.id(req.params.id), level).host;
  const checkId = (req) => v.str(req.params.checkId, 'contrôle', { min: 3, max: 60 });

  r.get('/hosts/:id/posture/fix/:checkId', admin, (req, res) => res.json({ plan: F().plan(hostOf(req, 'admin'), checkId(req)) }));

  r.post('/hosts/:id/posture/fix/:checkId', admin, async (req, res) => {
    const host = hostOf(req, 'admin');
    const b = req.body || {};
    res.status(202).json(await F().start(host, checkId(req), { confirm: b.confirm, typedName: b.hostName, ...who(req) }));
  });

  r.get('/hosts/:id/posture/fixes/:fixId', viewer, (req, res) => {
    const host = hostOf(req, 'viewer');
    res.json({ fix: F().view(v.id(req.params.fixId, 'correction'), host.id) });
  });

  return r;
}
