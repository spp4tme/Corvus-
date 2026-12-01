// Notifications push (Web Push + VAPID) : abonnement de cet appareil, test, et choix de ce que le compte reçoit.
import { get, post, put, del } from './api.js';
import { h, replace } from './ui/dom.js';
import { button, busy, toast, toastError, checkbox, confirmDialog } from './ui/components.js';

function keyToBytes(b64url) {
  const s = atob(b64url.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (b64url.length % 4)) % 4));
  return Uint8Array.from(s, (c) => c.charCodeAt(0));
}

export async function renderPushSettings(slot) {
  const box = h('div', { class: 'card card-pad stack' });
  const prefsBox = h('div', { class: 'card card-pad stack' });
  replace(slot, h('h2', { class: 'section-title' }, 'Notifications'), box, prefsBox);
  renderPrefs(prefsBox);
  const supported = 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
  if (!supported || !window.isSecureContext) {
    replace(box, h('p', { class: 'dim' }, window.isSecureContext
      ? 'Ce navigateur ne gère pas les notifications push. Sur iPhone/iPad : installez d\'abord Corvus sur l\'écran d\'accueil (iOS 16.4+).'
      : 'Les notifications exigent HTTPS : accédez à Corvus via https://<machine>.<tailnet>.ts.net (tailscale serve).'));
    return;
  }
  const reg = await navigator.serviceWorker.ready;
  const render = async () => {
    const sub = await reg.pushManager.getSubscription();
    const status = h('p', { class: 'dim' }, sub
      ? 'Cet appareil reçoit les notifications que vous avez choisies ci-dessous.'
      : Notification.permission === 'denied' ? 'Notifications bloquées dans les réglages du navigateur.' : 'Recevez sur cet appareil les alertes et les événements que vous choisissez ci-dessous.');
    const actions = h('div', { class: 'row wrap' });
    if (sub) {
      const test = button({ label: 'Envoyer un test', icon: 'bell' });
      test.addEventListener('click', () => busy(test, () => post('/api/push/test')).then((r) => toast(r.sent ? 'Test envoyé' : 'Aucun appareil joignable', r.sent ? 'ok' : 'warn')).catch(toastError));
      const off = button({ label: 'Désactiver', variant: 'ghost' });
      off.addEventListener('click', async () => {
        try { await del('/api/push/subscribe', { endpoint: sub.endpoint }); await sub.unsubscribe(); render(); } catch (err) { toastError(err); }
      });
      actions.append(test, off);
    } else if (Notification.permission !== 'denied') {
      const on = button({ label: 'Activer sur cet appareil', icon: 'bell', variant: 'primary' });
      on.addEventListener('click', () => busy(on, async () => {
        if (await Notification.requestPermission() !== 'granted') { toast('Permission refusée', 'warn'); return; }
        const { publicKey } = await get('/api/push/key');
        const s = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: keyToBytes(publicKey) });
        await post('/api/push/subscribe', { endpoint: s.endpoint, label: navigator.userAgent.slice(0, 80) });
        toast('Notifications activées', 'ok');
        render();
      }).catch(toastError));
      actions.append(on);
    }
    replace(box, status, actions);
  };
  render();
}

/** « Que recevoir ? » : une case par catégorie (toute la catégorie) et par événement notable. Les réglages suivent le compte. */
async function renderPrefs(box) {
  let view;
  try { view = await get('/api/notifications/prefs'); } catch (err) { replace(box, h('p', { class: 'dim' }, err.message)); return; }
  const save = async (prefs) => {
    try { view = await put('/api/notifications/prefs', { prefs }); draw(); } catch (err) { toastError(err); draw(); }
  };
  const draw = () => {
    const self = checkbox('Me notifier aussi de mes propres actions', { checked: view.self });
    self.input.addEventListener('change', () => save({ self: self.input.checked }));
    const cats = view.categories.map((c) => {
      const all = checkbox(c.label, { checked: c.enabled });
      const on = c.events.filter((e) => e.enabled).length;
      all.input.indeterminate = c.events.length > 0 && on > 0 && on < c.events.length;
      // La case de catégorie règle la catégorie ET tous ses événements (sauf ceux qui ne se coupent pas).
      all.input.addEventListener('change', () => {
        const prefs = { [c.key]: all.input.checked };
        for (const e of c.events) if (!e.locked) prefs[e.key] = all.input.checked;
        save(prefs);
      });
      const events = c.events.map((e) => {
        const box1 = checkbox(e.label, { checked: e.enabled, disabled: e.locked });
        box1.input.addEventListener('change', () => save({ [e.key]: box1.input.checked }));
        return box1;
      });
      const summary = h('summary', null, all, h('span', { class: 'dim' }, c.events.length ? ` ${on}/${c.events.length}` : ''));
      return c.events.length
        ? h('details', { class: 'notif-cat' }, summary, h('div', { class: 'stack notif-events' }, ...events))
        : h('div', { class: 'notif-cat' }, all);
    });
    const reset = button({ label: 'Réglages par défaut', variant: 'ghost', onClick: async () => {
      if (!(await confirmDialog({ title: 'Revenir aux réglages par défaut ?', message: 'Tous vos choix de notifications seront oubliés.', confirmLabel: 'Revenir par défaut' }))) return;
      try { view = await del('/api/notifications/prefs', { confirm: true }); draw(); toast('Réglages par défaut rétablis', 'ok'); } catch (err) { toastError(err); }
    } });
    replace(box,
      h('h3', null, 'Que recevoir ?'),
      h('p', { class: 'dim' }, 'Vous ne recevez que ce que le journal vous montrerait : vos hôtes et vos propres actions (tout, pour un administrateur). Les alertes critiques arrivent toujours. Un hôte dont les alertes sont coupées n\'envoie rien d\'autre.'),
      self, ...cats, h('div', { class: 'row wrap' }, reset));
  };
  draw();
}
