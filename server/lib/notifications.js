// Centre de notifications : chaque événement du journal (et chaque alerte) peut devenir une notification push.
//
// Principes :
//   - un compte ne reçoit JAMAIS ce que le journal ne lui montrerait pas : administrateur → tout ; sinon les
//     événements des hôtes qui lui sont accordés, et ses propres actions sans hôte (même règle que Journal.list) ;
//   - chaque compte choisit ce qu'il reçoit (catégorie entière ou événement par événement) ; des valeurs par défaut
//     raisonnables évitent l'avalanche (les actions courantes sont coupées, les résultats et la sécurité activés) ;
//   - une alerte CRITIQUE (rançongiciel, fichier piège…) est toujours envoyée : aucun réglage ne la fait taire ;
//   - le push ne contient rien : chaque APPAREIL a sa file, que son service worker vide avec le cookie de session ;
//   - tout est borné : files, débit par compte, dédoublonnage.
import { HttpError } from './validate.js';
import * as v from './validate.js';

// Catégories = types du journal. `def` : défaut des événements non listés. `events` : [événement, libellé, défaut, options].
// Options : `self` → le compte qui a lancé l'action la reçoit aussi (résultat d'une opération longue) ;
//           `ok: true|false` → ne correspond qu'à une réussite / un échec (clé suffixée : « login-failed »).
export const CATALOG = [
  { type: 'alert', label: 'Alertes', def: true, events: [
    ['ransom', 'Rançongiciel ou fichier piège (critique, toujours envoyée)', true, { locked: true }],
    ['anomaly', 'Comportement inhabituel (empreinte du normal)', true],
    ['host-down', 'Hôte injoignable', true],
    ['agent.offline', 'Agent hors ligne', true],
    ['disk-space', 'Espace disque faible sur le serveur Corvus', true],
    ['playbook-failed', 'Échec d\'un playbook', true],
    ['automation-circuit-breaker', 'Coupe-circuit des automatisations', true],
    ['other', 'Autres alertes', true],
    ['ack', 'Alerte acquittée', false],
    ['ack-all', 'Alertes acquittées en bloc', false],
  ] },
  { type: 'host', label: 'État des hôtes', def: true, events: [
    ['up', 'Hôte de nouveau joignable', true],
  ] },
  { type: 'auth', label: 'Connexions à Corvus', def: false, events: [
    ['login-failed', 'Échec de connexion à Corvus', true, { event: 'login', ok: false }],
    ['login', 'Connexion réussie à Corvus', false, { ok: true }],
  ] },
  { type: 'account', label: 'Comptes', def: true, events: [
    ['create', 'Compte créé', true], ['delete', 'Compte supprimé', true], ['grants', 'Droits modifiés', true],
    ['update', 'Compte modifié', true], ['password', 'Mot de passe changé', true], ['totp-reset', 'Double authentification réinitialisée', true],
    ['totp-enabled', 'Double authentification activée', true], ['passkey-add', 'Clé d\'accès ajoutée', true], ['passkey-remove', 'Clé d\'accès retirée', true],
    ['api-token', 'Jeton d\'API créé ou révoqué', true], ['setup', 'Premier administrateur créé', true],
    ['notify-prefs', 'Préférences de notification modifiées', false], ['notify-reset', 'Préférences de notification remises par défaut', false],
  ] },
  { type: 'ratelimit', label: 'Limitation de débit', def: true, events: [['exceeded', 'Trop de requêtes (limite atteinte)', true]] },
  { type: 'system', label: 'Serveur Corvus', def: true, events: [['restart', 'Redémarrage de Corvus', true]] },
  { type: 'backup', label: 'Sauvegardes', def: true, events: [
    ['create', 'Sauvegarde créée', true, { self: true }], ['download', 'Sauvegarde téléchargée', true], ['delete', 'Sauvegarde supprimée', true],
    ['restore-staged', 'Restauration préparée (au prochain démarrage)', true],
  ] },
  { type: 'admin', label: 'Hôtes (ajout, modification, suppression)', def: true, events: [
    ['host-create', 'Hôte ajouté', true], ['host-update', 'Hôte modifié', false], ['host-delete', 'Hôte supprimé', true],
  ] },
  { type: 'test', label: 'Tests de connexion', def: false, events: [
    ['hostkey-reset', 'Empreinte SSH d\'un hôte réinitialisée', true], ['test', 'Test de connexion', false],
  ] },
  { type: 'agent', label: 'Agents', def: false, events: [
    ['enrolled', 'Agent enrôlé', true], ['revoked', 'Agent révoqué', true], ['auth-failed', 'Signature d\'agent invalide', true],
    ['auth-orphan', 'Agent orphelin refusé', true], ['enroll-token', 'Jeton d\'enrôlement créé', false],
    ['connected', 'Agent connecté', false], ['disconnected', 'Agent déconnecté', false],
  ] },
  { type: 'ransom', label: 'Anti-rançongiciel (réactions)', def: true, events: [] },
  { type: 'behavior', label: 'Empreinte du normal (réactions)', def: true, events: [
    ['autoisolate', 'Hôte isolé automatiquement', true], ['autofreeze', 'Processus gelé automatiquement', true],
    ['allow', 'Comportement autorisé', false], ['restart', 'Apprentissage relancé', false],
  ] },
  { type: 'terminal', label: 'Terminal', def: false, events: [
    ['notify', 'Commande terminée (séquence OSC 777)', true, { self: true }],
    ['claude-kill', 'Session Claude Code arrêtée', true], ['revoked', 'Session de terminal coupée', true],
    ['open', 'Terminal ouvert', false], ['close', 'Terminal fermé', false],
  ] },
  { type: 'share', label: 'Partage de terminal', def: false, events: [
    ['join', 'Quelqu\'un a rejoint un terminal partagé', true], ['invite', 'Invitation au partage', false], ['revoke', 'Partage révoqué', false],
  ] },
  { type: 'sftp', label: 'Fichiers', def: false, events: [
    ['copy-done', 'Copie d\'hôte à hôte terminée', true, { self: true }], ['copy-fail', 'Copie d\'hôte à hôte échouée', true, { self: true }],
    ['copy-cancel', 'Copie annulée', false, { self: true }],
  ] },
  { type: 'automation', label: 'Playbooks et automatisations', def: false, events: [
    ['run-end', 'Playbook terminé', true, { self: true }], ['run-error', 'Playbook en erreur', true, { self: true }],
    ['run-cancel', 'Playbook annulé', false, { self: true }], ['schedule-missed', 'Planification manquée', true],
    ['trigger-tripped', 'Déclencheur coupé (coupe-circuit)', true], ['outgoing-failed', 'Webhook sortant en échec', true],
    ['hook-denied', 'Webhook entrant refusé', true], ['stop-all', 'Arrêt d\'urgence des automatisations', true],
    ['run-start', 'Playbook lancé', false],
  ] },
  { type: 'updates', label: 'Mises à jour des hôtes', def: false, events: [
    ['apply-end', 'Mises à jour appliquées', true, { self: true }], ['apply-cancel', 'Mises à jour annulées', true, { self: true }],
    ['apply-start', 'Mises à jour lancées', false], ['scan', 'Analyse des mises à jour', false],
  ] },
  { type: 'posture', label: 'Conformité', def: false, events: [
    ['fix-end', 'Correction guidée terminée', true, { self: true }], ['fix-access-lost', 'Correction annulée : accès perdu', true, { self: true }],
    ['audit', 'Audit de conformité', false],
  ] },
  { type: 'rewind', label: 'Rembobiner', def: false, events: [] },
  { type: 'preview', label: 'Prévisualiser', def: false, events: [
    ['apply', 'Modification prévisualisée appliquée', true, { self: true }], ['apply-failed', 'Application d\'une prévisualisation échouée', true, { self: true }],
  ] },
  { type: 'monitor', label: 'Surveillance', def: false, events: [['kill', 'Processus arrêté', true]] },
  { type: 'xray', label: 'Radiographie', def: false, events: [] },
  { type: 'docker', label: 'Docker', def: false, events: [] },
  { type: 'git', label: 'Git', def: false, events: [] },
  { type: 'exec', label: 'Commandes sur plusieurs hôtes', def: false, events: [] },
  { type: 'proxy', label: 'Services web', def: false, events: [] },
  { type: 'undo', label: 'Annuler', def: false, events: [] },
  { type: 'other', label: 'Autres événements', def: false, events: [] },
];

export const SELF_KEY = 'self'; // « mes propres actions » (hors résultats d'opérations longues, toujours envoyés)
const TYPES = new Map(CATALOG.map((c) => [c.type, c]));
const EVENTS = new Map();
for (const c of CATALOG) {
  for (const [event, label, def, opt = {}] of c.events) EVENTS.set(`${c.type}.${event}`, { type: c.type, event, label, def, ...opt });
}
/** Toutes les clés de préférence valides (catégories, événements, « self »). */
export const PREF_KEYS = new Set([SELF_KEY, ...CATALOG.map((c) => c.type), ...EVENTS.keys()]);

const ALERT_KINDS = ['host-down', 'agent.offline', 'disk-space', 'playbook-failed', 'automation-circuit-breaker'];
/** Clé de catalogue d'une alerte (`kind` libre : « ransom:canary:/srv/x », « anomaly:… »). */
export function alertKey(kind) {
  const k = String(kind || '');
  if (k.startsWith('ransom:') || k.startsWith('canary')) return 'alert.ransom';
  if (k.startsWith('anomaly:')) return 'alert.anomaly';
  return ALERT_KINDS.includes(k) ? `alert.${k}` : 'alert.other';
}

/** Clé de catalogue d'une entrée du journal (null = jamais notifiée par ce chemin). */
export function entryKey(e) {
  if (e.type === 'alert') return e.event === 'ack' || e.event === 'ack-all' ? `alert.${e.event}` : null; // alertes : via `alert()`
  if (e.type === 'terminal' && e.event === 'notify') return null; // OSC 777 : via `terminal()` (au seul propriétaire)
  if (e.type === 'auth' && e.event === 'login') return e.ok ? 'auth.login' : 'auth.login-failed';
  const key = `${e.type}.${e.event}`;
  if (EVENTS.has(key)) return key;
  return TYPES.has(e.type) ? e.type : 'other';
}

/** Même forme que l'adresse enregistrée par PushService.validateEndpoint (URL normalisée). */
function normEndpoint(e) {
  if (typeof e !== 'string' || !e) return '';
  try { return new URL(e).toString(); } catch { return e; }
}

const titleOf = (key) => EVENTS.get(key)?.label || TYPES.get(key)?.label || 'Corvus';

export class Notifier {
  /**
   * @param {{db, push, users, hosts, alerts?, now?: () => number, perMinute?: number, dedupMs?: number, queueMax?: number, ttlMs?: number}} o
   */
  constructor({ db, push, users, hosts, alerts, now = Date.now, perMinute = 20, dedupMs = 60_000, queueMax = 50, ttlMs = 15 * 60_000 }) {
    Object.assign(this, { db, push, users, hosts, alerts, now, perMinute, dedupMs, queueMax, ttlMs });
    this.queues = new Map(); // endpoint → [{ id, n, at }]
    this.lastDelivered = new Map(); // endpoint → dernier élément livré (push sans nouveauté : on le réaffiche, même étiquette)
    this.recent = new Map(); // `${userId}|${key}|${hostId}` → ts (dédoublonnage)
    this.rate = new Map(); // userId → { minute, count, dropped }
    this.seq = 0;
  }

  // --- Préférences ----------------------------------------------------------
  prefsOf(userId) {
    const out = Object.create(null); // pas de prototype : « constructor in prefs » doit être faux
    for (const r of this.db.all('SELECT key, enabled FROM notification_prefs WHERE user_id = ?', userId)) if (PREF_KEYS.has(r.key)) out[r.key] = !!r.enabled;
    return out;
  }

  /** Remplace une partie des préférences du compte. Clés inconnues refusées ; au plus PREF_KEYS.size entrées. */
  setPrefs(userId, input) {
    if (!input || typeof input !== 'object' || Array.isArray(input)) throw v.bad('Préférences attendues : { "clé": true|false }');
    const entries = Object.entries(input);
    if (!entries.length || entries.length > PREF_KEYS.size) throw v.bad('Nombre de préférences invalide');
    for (const [k, val] of entries) {
      if (!PREF_KEYS.has(k)) throw v.bad(`Préférence inconnue : ${String(k).slice(0, 60)}`);
      if (typeof val !== 'boolean' && val !== null) throw v.bad('Valeur attendue : true, false ou null (valeur par défaut)');
    }
    this.db.tx(() => {
      for (const [k, val] of entries) {
        if (val === null) this.db.run('DELETE FROM notification_prefs WHERE user_id = ? AND key = ?', userId, k);
        else this.db.run(`INSERT INTO notification_prefs (user_id, key, enabled) VALUES (?, ?, ?)
          ON CONFLICT(user_id, key) DO UPDATE SET enabled = excluded.enabled`, userId, k, val ? 1 : 0);
      }
    });
    return this.prefsOf(userId);
  }

  resetPrefs(userId) { this.db.run('DELETE FROM notification_prefs WHERE user_id = ?', userId); }

  /** Préférence effective : événement → catégorie → défaut du catalogue. */
  enabled(prefs, key) {
    const ev = EVENTS.get(key);
    if (ev?.locked) return true;
    if (key in prefs) return prefs[key];
    const type = ev ? ev.type : key;
    if (type in prefs && ev) return prefs[type];
    if (ev) return ev.def;
    return TYPES.get(type)?.def ?? false;
  }

  /** Catalogue avec l'état effectif pour ce compte (pour l'écran Réglages). */
  view(userId) {
    const prefs = this.prefsOf(userId);
    return {
      self: prefs[SELF_KEY] === true,
      categories: CATALOG.map((c) => ({
        key: c.type, label: c.label, default: c.def, enabled: this.enabled(prefs, c.type), custom: c.type in prefs,
        events: c.events.map(([event, label, def, opt = {}]) => {
          const key = `${c.type}.${event}`;
          return { key, label, default: def, enabled: this.enabled(prefs, key), custom: key in prefs, locked: !!opt.locked, self: !!opt.self };
        }),
      })),
    };
  }

  // --- Destinataires ----------------------------------------------------------
  /** Le compte verrait-il cette entrée dans le journal ? (même règle que Journal.list) */
  #visible(u, hostId, actorId) {
    if (u.role === 'admin') return true;
    if (hostId) { const host = this.hosts.find(hostId); return !!host && !!this.users.hostRole(u, host); }
    return !!actorId && actorId === u.id;
  }

  #muted(hostId) { return !!hostId && !!this.alerts?.isMuted(hostId); }

  /**
   * Envoie une notification du catalogue aux comptes concernés.
   * @param {{key: string, title?: string, body: string, hostId?: string, actorId?: string, critical?: boolean,
   *          alertId?: number, severity?: string, sessionId?: string, url?: string, only?: string[]}} n
   */
  async dispatch(n) {
    const critical = n.critical === true;
    // Hôte aux alertes coupées : rien, sauf le critique et la séquence OSC 777 que le compte a lui-même demandée.
    if (!critical && n.key !== 'terminal.notify' && this.#muted(n.hostId)) return { sent: 0 };
    const ev = EVENTS.get(n.key);
    const userIds = [...new Set(this.push.subscriptions().map((s) => s.userId).filter(Boolean))];
    const recipients = [];
    for (const id of userIds) {
      if (n.only && !n.only.includes(id)) continue;
      const u = this.users.row(id);
      if (!u || u.disabled || !this.#visible(u, n.hostId, n.actorId)) continue;
      if (!critical) {
        const prefs = this.prefsOf(id);
        if (!this.enabled(prefs, n.key)) continue;
        // Mes propres actions : coupées par défaut, sauf les résultats d'opérations longues.
        if (n.actorId === id && !ev?.self && prefs[SELF_KEY] !== true) continue;
        if (!this.#allow(id, n.key, n.hostId)) continue;
      }
      recipients.push(id);
    }
    if (!recipients.length) return { sent: 0 };
    const payload = {
      title: String(n.title || titleOf(n.key)).slice(0, 120), body: String(n.body || '').slice(0, 400), key: n.key,
      hostId: n.hostId, sessionId: n.sessionId, alertId: Number.isInteger(n.alertId) ? n.alertId : undefined,
      severity: n.severity, url: n.url, ts: this.now(), actorId: n.actorId,
    };
    return this.#send(recipients, payload);
  }

  /** Débit par compte (dédoublonnage + plafond par minute ; au-delà, UN résumé). */
  #allow(userId, key, hostId) {
    const now = this.now();
    const dk = `${userId}|${key}|${hostId || ''}`;
    if (key !== 'terminal.notify' && now - (this.recent.get(dk) || 0) < this.dedupMs) return false;
    this.recent.set(dk, now);
    if (this.recent.size > 5000) for (const [k, t] of this.recent) if (now - t > this.dedupMs) this.recent.delete(k);
    const minute = Math.floor(now / 60_000);
    const r = this.rate.get(userId);
    if (!r || r.minute !== minute) {
      if (r?.dropped) this.#summary(userId, r.dropped);
      this.rate.set(userId, { minute, count: 1, dropped: 0 });
      return true;
    }
    if (r.count >= this.perMinute) { r.dropped++; return false; }
    r.count++;
    return true;
  }

  #summary(userId, dropped) {
    this.#send([userId], { title: 'Corvus', body: `${dropped} notification(s) de plus n'ont pas été envoyées (limite par minute) : voir le journal.`, key: 'summary', url: '/#/journal', ts: this.now() })
      .catch(() => {});
  }

  /** Met la notification dans la file de chaque appareil des destinataires, puis réveille ces appareils. */
  async #send(userIds, payload) {
    const subs = this.push.subscriptions().filter((s) => userIds.includes(s.userId));
    const now = this.now();
    for (const s of subs) {
      const q = (this.queues.get(s.endpoint) || []).filter((x) => now - x.at < this.ttlMs);
      q.push({ id: ++this.seq, at: now, userId: s.userId, n: payload });
      while (q.length > this.queueMax) q.shift();
      this.queues.set(s.endpoint, q);
    }
    if (this.queues.size > 200) for (const k of this.queues.keys()) if (!subs.some((s) => s.endpoint === k) && !this.queues.get(k).some((x) => now - x.at < this.ttlMs)) this.queues.delete(k);
    return this.push.wake(subs);
  }

  /**
   * Prochaine notification de CET appareil (le service worker la demande à chaque push reçu). `endpoint` doit être
   * un abonnement du compte ; sinon (ancien service worker), la plus récente destinée au compte, sans la retirer.
   */
  next(user, endpoint) {
    const [n] = this.pending(user, endpoint, 1);
    if (!n) throw new HttpError(404, 'NONE', 'Aucune notification');
    return n;
  }

  /**
   * TOUT ce qui attend dans la file de CET appareil (au plus `max`, les plus anciennes d'abord), retiré de la file.
   * Le service worker affiche chaque élément : une notification qui n'a pas été récupérée (push perdu, ancien service
   * worker…) ne décale plus toutes les suivantes. File vide : la dernière livrée (même étiquette : elle se remplace).
   */
  pending(user, endpoint, max = 10) {
    const now = this.now();
    endpoint = normEndpoint(endpoint);
    // Droits revérifiés À LA LIVRAISON (audit 1.4.2) : un accès retiré ou un compte désactivé pendant que la
    // notification attendait dans la file → elle n'est plus livrée.
    const row = user?.id && this.users.row(user.id);
    const ok = (x) => now - x.at < this.ttlMs && x.userId === user.id && (x.n.key === 'test' || x.n.key === 'summary' || this.#visible(row, x.n.hostId, x.n.actorId));
    const deliver = (x) => { const { actorId, ...n } = x.n; return n; };
    if (row && !row.disabled) {
      const mine = this.push.subscriptions().find((s) => s.endpoint === endpoint && s.userId === user.id);
      if (mine) {
        const q = (this.queues.get(endpoint) || []).filter(ok);
        const items = q.splice(0, max);
        this.queues.set(endpoint, q);
        if (items.length) {
          this.lastDelivered.set(endpoint, items[items.length - 1]);
          return items.map(deliver);
        }
        if (max > 1) { const last = this.lastDelivered.get(endpoint); if (last && ok(last)) return [deliver(last)]; }
      } else {
        // Ancien service worker (sans son abonnement) : la plus récente destinée au compte, sans la retirer.
        for (const s of this.push.subscriptions().filter((x) => x.userId === user.id)) {
          const q = (this.queues.get(s.endpoint) || []).filter(ok);
          if (q.length) return [deliver(q[q.length - 1])];
        }
      }
    }
    return [];
  }

  /** « Envoyer un test » : aux appareils du compte, sans préférence ni limite. */
  test(userId) {
    return this.#send([userId], { title: 'Corvus', body: 'Notification de test ✔', key: 'test', url: '/#/settings', ts: this.now() });
  }

  // --- Sources -----------------------------------------------------------------
  /** Entrée du journal (abonnement à Journal). */
  fromJournal(e) {
    const key = entryKey(e);
    if (!key) return;
    const body = [e.host, e.detail, e.user && e.userId ? `par ${e.user}` : null].filter(Boolean).join(' — ');
    const url = e.hostId && ['terminal', 'share'].includes(e.type) ? '/#/terminal' : '/#/journal';
    this.dispatch({ key, title: e.ok === false && !EVENTS.has(key) ? `Échec : ${titleOf(key)}` : titleOf(key), body, hostId: e.hostId, actorId: e.userId, url })
      .catch(() => {});
  }

  /** Alerte levée (Alerts.raise). */
  alert(a) {
    const critical = a.severity === 'critical';
    return this.dispatch({
      key: alertKey(a.kind), title: critical ? 'Corvus — alerte' : 'Corvus', body: a.body, hostId: a.hostId,
      critical, alertId: a.alertId, severity: a.severity, url: a.hostId ? `/#/xray?host=${a.hostId}` : '/#/journal',
    });
  }

  /** Séquence OSC 777 d'un terminal : à son seul propriétaire. */
  terminal(n) {
    if (!n.owner?.id) return Promise.resolve({ sent: 0 });
    return this.dispatch({ key: 'terminal.notify', title: n.title, body: n.body, hostId: n.hostId, sessionId: n.sessionId, actorId: n.owner.id, only: [n.owner.id], url: '/#/terminal' });
  }
}
