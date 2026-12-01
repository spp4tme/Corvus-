// Alertes : stockées en base, journalisées, et envoyées en notification push.
// Une même alerte (type + hôte) non acquittée n'est pas répétée avant `dedupMs`.
import { HttpError } from './validate.js';

/** `ack_by` d'une alerte acquittée d'office parce que les alertes de son hôte sont coupées. */
export const MUTED_BY = '(alertes coupées)';

export class Alerts {
  constructor({ db, journal, notify, dedupMs = 3600_000 }) {
    Object.assign(this, { db, journal, notify, dedupMs });
  }

  /** @param {{kind: string, severity: 'info'|'warn'|'critical', message: string, hostId?: string, data?: object}} a */
  raise(a) {
    // Hôte dont les alertes sont coupées (réglage d'un administrateur de l'hôte) : l'alerte est conservée et journalisée,
    // mais déjà acquittée et sans notification. Une alerte CRITIQUE (rançongiciel, fichier piège…) passe toujours.
    const muted = !!a.hostId && a.severity !== 'critical' && this.isMuted(a.hostId);
    // Dédoublonnage : une alerte coupée est acquittée d'office, on regarde donc aussi les alertes acquittées.
    const recent = this.db.get(`SELECT id FROM alerts WHERE kind = ? AND IFNULL(host_id, '') = ? ${muted ? '' : 'AND ack_at IS NULL '}AND ts > ?
      ORDER BY id DESC LIMIT 1`, a.kind, a.hostId || '', Date.now() - this.dedupMs);
    if (recent) return null;
    const now = Date.now();
    const r = this.db.run('INSERT INTO alerts (ts, host_id, kind, severity, message, data, ack_at, ack_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      now, a.hostId ?? null, a.kind, a.severity, String(a.message).slice(0, 500), a.data ? JSON.stringify(a.data) : null,
      muted ? now : null, muted ? MUTED_BY : null);
    const id = Number(r.lastInsertRowid);
    this.journal?.add({ type: 'alert', event: a.kind, ok: a.severity === 'info', detail: muted ? `${a.message} (alertes de l'hôte coupées)` : a.message });
    if (muted) {
      try { this.onRaised?.({ id, kind: a.kind, severity: a.severity, hostId: a.hostId, message: a.message }); } catch { /* ignoré */ }
      return id;
    }
    // `alertId` et `severity` servent à proposer « Acquitter » / « Isoler… » dans la notification (voir push.js).
    this.notify?.({ title: a.severity === 'critical' ? 'Corvus — alerte' : 'Corvus', body: a.message, hostId: a.hostId, alertId: id, severity: a.severity });
    // Déclencheurs d'automatisation (liste d'autorisations d'un administrateur) : n'interrompt JAMAIS la levée d'une alerte.
    try { this.onRaised?.({ id, kind: a.kind, severity: a.severity, hostId: a.hostId ?? null, message: a.message }); } catch { /* ignoré */ }
    return id;
  }

  list({ limit = 100, open = false, hostIds } = {}) {
    const where = [];
    const params = [];
    if (open) where.push('ack_at IS NULL');
    // Filtre des hôtes autorisés DANS la requête (après le LIMIT, les alertes d'autres hôtes pouvaient tout masquer).
    if (hostIds) { where.push('(host_id IS NULL OR host_id IN (SELECT value FROM json_each(?)))'); params.push(JSON.stringify(hostIds)); }
    const rows = this.db.all(`SELECT * FROM alerts ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY id DESC LIMIT ?`, ...params, limit);
    return rows.map((r) => ({
      id: r.id, ts: r.ts, hostId: r.host_id, kind: r.kind, severity: r.severity, message: r.message,
      data: r.data ? JSON.parse(r.data) : null, ackAt: r.ack_at, ackBy: r.ack_by,
    }));
  }

  /** `hostIds` (null = tous) : on n'acquitte que ce qu'on peut voir. */
  ack(id, user, hostIds = null) {
    const row = this.db.get('SELECT host_id, kind FROM alerts WHERE id = ?', id);
    if (!row || (hostIds && row.host_id && !hostIds.includes(row.host_id))) throw new HttpError(404, 'NOT_FOUND', 'Alerte introuvable ou déjà acquittée');
    const r = this.db.run('UPDATE alerts SET ack_at = ?, ack_by = ? WHERE id = ? AND ack_at IS NULL', Date.now(), user?.username ?? null, id);
    if (!r.changes) throw new HttpError(404, 'NOT_FOUND', 'Alerte introuvable ou déjà acquittée');
    this.journal?.add({ type: 'alert', event: 'ack', detail: `alerte ${id} acquittée (${String(row.kind).slice(0, 60)})` });
  }

  /**
   * Acquitte d'un coup toutes les alertes ouvertes VISIBLES par le compte (`hostIds`, null = tous), au plus `max`.
   * Une seule entrée de journal, avec le décompte par type. Retourne le nombre d'alertes acquittées.
   */
  ackAll(user, hostIds = null, { ip, max = 5000 } = {}) {
    const visible = hostIds ? ' AND (host_id IS NULL OR host_id IN (SELECT value FROM json_each(?)))' : '';
    const params = hostIds ? [JSON.stringify(hostIds)] : [];
    let rows;
    this.db.tx(() => {
      rows = this.db.all(`SELECT id, kind FROM alerts WHERE ack_at IS NULL${visible} ORDER BY id LIMIT ?`, ...params, max);
      const now = Date.now();
      for (const r of rows) this.db.run('UPDATE alerts SET ack_at = ?, ack_by = ? WHERE id = ? AND ack_at IS NULL', now, user?.username ?? null, r.id);
    });
    if (rows.length) {
      const byKind = new Map();
      for (const r of rows) byKind.set(r.kind, (byKind.get(r.kind) || 0) + 1);
      const summary = [...byKind].sort((a, b) => b[1] - a[1]).slice(0, 10).map(([k, n]) => `${String(k).slice(0, 40)} ×${n}`).join(', ');
      this.journal?.add({ type: 'alert', event: 'ack-all', ip, detail: `${rows.length} alerte(s) acquittée(s) en bloc : ${summary}` });
    }
    return rows.length;
  }

  /** Les alertes non critiques de cet hôte sont-elles coupées ? */
  isMuted(hostId) {
    const row = this.db.get('SELECT extra FROM hosts WHERE id = ?', hostId);
    try { return JSON.parse(row?.extra || '{}').alertsMuted === true; } catch { return false; }
  }

  /** Alerte non acquittée ? (pour décider des boutons d'une notification) */
  open(id) {
    const r = this.db.get('SELECT id, host_id, severity FROM alerts WHERE id = ? AND ack_at IS NULL', id);
    return r ? { id: r.id, hostId: r.host_id, severity: r.severity } : null;
  }
}
