// Routes : services web (proxy) et notifications push.
import { Router } from 'express';
import * as v from '../lib/validate.js';
import { roleGuard } from '../lib/access.js';

export function serviceRoutes(ctx) {
  const { proxy, push, config } = ctx;
  const r = Router();
  const admin = roleGuard(ctx, 'admin');
  const operator = roleGuard(ctx, 'operator');

  r.get('/services', (req, res) => res.json({ enabled: config.webProxy, services: proxy.list() }));
  r.post('/services', admin, (req, res) => res.status(201).json({ service: proxy.create(req.body) }));
  r.delete('/services/:id', admin, (req, res) => { proxy.delete(v.str(req.params.id, 'id', { min: 12, max: 12 })); res.json({ ok: true }); });
  r.post('/services/:id/open', operator, async (req, res) => {
    if (!config.webProxy) throw new v.HttpError(403, 'DISABLED', 'Proxy web désactivé (CORVUS_WEB_PROXY=0)');
    res.json(await proxy.open(v.str(req.params.id, 'id', { min: 12, max: 12 })));
  });

  r.get('/push/key', (req, res) => res.json({ publicKey: push.publicKey, subscriptions: push.count() }));
  r.post('/push/subscribe', (req, res) => res.json(push.subscribe({ ...req.body, userId: req.user.id })));
  r.delete('/push/subscribe', (req, res) => { push.unsubscribe(String(req.body?.endpoint || ''), req.user.id); res.json({ ok: true }); });
  r.post('/push/test', async (req, res) => res.json(await ctx.notifier.test(req.user.id)));
  // Le service worker de CET appareil demande sa prochaine notification (son abonnement en paramètre).
  r.get('/push/latest', (req, res) => {
    const endpoint = req.query.endpoint === undefined ? '' : v.str(req.query.endpoint, 'endpoint', { max: 1000 });
    const withActions = (n) => ({ ...n, actions: push.actionsFor ? push.actionsFor(req.user, n) : [{ action: 'open', title: 'Ouvrir', url: '/' }] });
    const list = ctx.notifier.pending(req.user, endpoint).map(withActions);
    if (!list.length) throw new v.HttpError(404, 'NONE', 'Aucune notification');
    // `notification` : la première (anciens service workers) ; `notifications` : toutes celles qui attendaient.
    res.json({ notification: list[0], notifications: list });
  });

  // Préférences de notification du compte connecté (les siennes uniquement : aucun identifiant de compte accepté).
  const viewer = roleGuard(ctx, 'viewer');
  r.get('/notifications/prefs', viewer, (req, res) => res.json(ctx.notifier.view(req.user.id)));
  r.put('/notifications/prefs', viewer, (req, res) => {
    const prefs = req.body?.prefs;
    ctx.notifier.setPrefs(req.user.id, prefs);
    ctx.journal.add({ type: 'account', event: 'notify-prefs', user: req.user, ip: req.ip, detail: `préférences de notification : ${Object.keys(prefs).length} réglage(s)` });
    res.json(ctx.notifier.view(req.user.id));
  });
  r.delete('/notifications/prefs', viewer, (req, res) => {
    if (req.body?.confirm !== true) throw new v.HttpError(400, 'CONFIRM_REQUIRED', 'Confirmation explicite requise (confirm: true)');
    ctx.notifier.resetPrefs(req.user.id);
    ctx.journal.add({ type: 'account', event: 'notify-reset', user: req.user, ip: req.ip, detail: 'préférences de notification remises par défaut' });
    res.json(ctx.notifier.view(req.user.id));
  });
  return r;
}
