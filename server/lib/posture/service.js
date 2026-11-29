// Service de posture : lance un audit (lecture seule) sur un hôte, mémorise des verdicts COURTS, calcule le score, tient l'historique,
// les profils et les exceptions justifiées. Les DROITS sont décidés par les routes (routes/posture.js) ; ce service ne reçoit que des
// hôtes déjà autorisés. Il journalise (qui, quoi, où, résultat) sans jamais écrire une sortie brute ni un secret.
import crypto from 'node:crypto';
import { HttpError } from '../validate.js';
import { effectiveOs } from '../hostos.js';
import { CHECKS, checkById } from './checks.js';
import { runAudit, PROFILES, STATUS } from './engine.js';
import { applyExceptions, computeScore, diffAudits, compareFleet } from './score.js';

const KEEP_PER_HOST = 60;
const KEEP_DAYS = 365;
const MAX_FLEET = 200;
const MAX_JUSTIFICATION = 500;
export const ALL_HOSTS = '*';

const newId = () => crypto.randomBytes(8).toString('hex');
const safeJson = (t, def) => { try { return JSON.parse(t); } catch { return def; } };

/** Pourquoi cet hôte n'est pas auditable (null = auditable). Réévalué à CHAQUE audit : l'OS d'un hôte peut changer. */
export function notApplicable(host) {
  if (effectiveOs(host) === 'windows') return 'Hôte Windows : les contrôles de posture ne couvrent que Linux (commandes POSIX).';
  if (host.authType === 'none') return 'Hôte « agent seul » : aucun accès SSH, donc aucune commande de lecture possible.';
  return null;
}

export class PostureService {
  constructor({ db, hosts, pool, journal, version = '0', maxConcurrent = 3, now = Date.now, execFor = null }) {
    Object.assign(this, { db, hosts, pool, journal, version, maxConcurrent, now });
    this.execFor = execFor || ((hostId, signal) => (script, o) => this.pool.exec(hostId, script, { ...o, signal }));
    this.busy = new Set(); // hôtes en cours d'audit : UN audit à la fois par hôte
    this.running = 0;
    this.waiting = [];
  }

  // --- profils et exceptions ----------------------------------------------------------------------------------------------------

  profileOf(hostId) { return this.db.get('SELECT profile FROM posture_profiles WHERE host_id = ?', hostId)?.profile || 'server'; }

  setProfile(host, profile, { user, ip } = {}) {
    if (!PROFILES.includes(profile)) throw new HttpError(400, 'INVALID', `Profil inconnu (${PROFILES.join(', ')})`);
    const before = this.profileOf(host.id);
    this.db.run('INSERT INTO posture_profiles (host_id, profile) VALUES (?, ?) ON CONFLICT(host_id) DO UPDATE SET profile = excluded.profile', host.id, profile);
    this.journal.add({ type: 'posture', event: 'profile', host, user, ip, ok: true, detail: `profil ${before} → ${profile}` });
    return profile;
  }

  exceptionsOf(hostId) {
    const rows = this.db.all('SELECT host_id, check_id, justification, by_user, at FROM posture_exceptions WHERE host_id IN (?, ?) ORDER BY check_id', hostId, ALL_HOSTS);
    return rows.map((r) => ({ hostId: r.host_id, checkId: r.check_id, justification: r.justification, by: r.by_user, at: r.at, scope: r.host_id === ALL_HOSTS ? 'all' : 'host' }));
  }

  /** Exception : justification OBLIGATOIRE (10-500 caractères), journalisée avec son texte. `host` null = tous les hôtes. */
  addException(host, checkId, justification, { user, ip } = {}) {
    if (!checkById(checkId)) throw new HttpError(400, 'INVALID', 'Contrôle inconnu');
    const text = typeof justification === 'string' ? justification.replace(/[\u0000-\u001f\u007f]/g, ' ').trim() : '';
    if (text.length < 10) throw new HttpError(400, 'JUSTIFICATION_REQUIRED', 'Une justification d\'au moins 10 caractères est obligatoire pour écarter un contrôle');
    if (text.length > MAX_JUSTIFICATION) throw new HttpError(400, 'INVALID', `Justification trop longue (${MAX_JUSTIFICATION} caractères au plus)`);
    this.db.run('INSERT INTO posture_exceptions (host_id, check_id, justification, by_user, at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(host_id, check_id) DO UPDATE SET justification = excluded.justification, by_user = excluded.by_user, at = excluded.at',
      host ? host.id : ALL_HOSTS, checkId, text, user?.username || null, this.now());
    this.journal.add({ type: 'posture', event: 'exception-add', host: host || undefined, user, ip, ok: true, detail: `${checkId}${host ? '' : ' (tous les hôtes)'} : ${text}` });
    return this.exceptionsOf(host ? host.id : ALL_HOSTS);
  }

  removeException(host, checkId, { user, ip } = {}) {
    const id = host ? host.id : ALL_HOSTS;
    const n = this.db.run('DELETE FROM posture_exceptions WHERE host_id = ? AND check_id = ?', id, checkId).changes;
    if (!n) throw new HttpError(404, 'NOT_FOUND', 'Exception introuvable');
    this.journal.add({ type: 'posture', event: 'exception-remove', host: host || undefined, user, ip, ok: true, detail: checkId });
    return true;
  }

  // --- audit --------------------------------------------------------------------------------------------------------------------

  async #slot() {
    if (this.running < this.maxConcurrent) { this.running += 1; return; }
    await new Promise((resolve) => this.waiting.push(resolve));
  }

  #release() {
    const next = this.waiting.shift();
    if (next) next(); else this.running -= 1;
  }

  /** Lance l'audit d'UN hôte. 409 si non auditable ou déjà en cours. */
  async audit(host, { user = null, ip = null, signal } = {}) {
    const why = notApplicable(host);
    if (why) throw new HttpError(409, 'NOT_APPLICABLE', why);
    if (this.busy.has(host.id)) throw new HttpError(409, 'ALREADY_RUNNING', 'Un audit de cet hôte est déjà en cours');
    this.busy.add(host.id);
    try {
      await this.#slot();
      try {
        const profile = this.profileOf(host.id);
        const raw = await runAudit({ exec: this.execFor(host.id, signal), checks: CHECKS, profile });
        return this.#store(host, raw, { user, ip });
      } finally { this.#release(); }
    } catch (err) {
      this.journal.add({ type: 'posture', event: 'audit', host, user, ip, ok: false, detail: String(err?.code || err?.message || 'erreur').slice(0, 120) });
      throw err;
    } finally { this.busy.delete(host.id); }
  }

  #store(host, raw, { user, ip }) {
    const view = this.#view({ id: newId(), host_id: host.id, at: raw.finishedAt || this.now(), profile: raw.profile, context: JSON.stringify(raw.context), by_user: user?.username || null, corvus_version: this.version }, raw.results, this.exceptionsOf(host.id));
    this.db.tx(() => {
      this.db.run('INSERT INTO posture_audits (id, host_id, at, profile, score, coverage, counts, context, results, by_user, corvus_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
        view.id, host.id, view.at, view.profile, view.score, view.coverage, JSON.stringify(view.counts), JSON.stringify(view.context), JSON.stringify(raw.results), view.by, this.version);
      this.db.run('DELETE FROM posture_audits WHERE host_id = ? AND id NOT IN (SELECT id FROM posture_audits WHERE host_id = ? ORDER BY at DESC LIMIT ?)', host.id, host.id, KEEP_PER_HOST);
      this.db.run('DELETE FROM posture_audits WHERE at < ?', this.now() - KEEP_DAYS * 86_400_000);
    });
    this.journal.add({ type: 'posture', event: 'audit', host, user, ip, ok: true, detail: `profil ${view.profile}, score ${view.score ?? 'n/a'} (${view.counts.fail} échec(s), ${view.counts.unverifiable} non vérifiable(s))` });
    return view;
  }

  /** Audit d'un ensemble d'hôtes (groupe, parc) : au plus MAX_FLEET, concurrence bornée ; un hôte non auditable est rapporté, pas fatal. */
  async auditMany(hostList, { user = null, ip = null, signal } = {}) {
    if (hostList.length > MAX_FLEET) throw new HttpError(400, 'TOO_MANY', `Trop d'hôtes (maximum ${MAX_FLEET})`);
    const out = [];
    await Promise.all(hostList.map(async (h) => {
      try { out.push({ hostId: h.id, name: h.name, audit: await this.audit(h, { user, ip, signal }) }); } catch (err) {
        out.push({ hostId: h.id, name: h.name, skipped: { code: err.code || 'ERROR', message: String(err.message || 'erreur').slice(0, 200) } });
      }
    }));
    return out.sort((a, b) => a.name.localeCompare(b.name, 'fr'));
  }

  // --- lecture ------------------------------------------------------------------------------------------------------------------

  /** Vue d'un audit : verdicts + métadonnées du contrôle, exceptions APPLIQUÉES AU MOMENT de la lecture (une exception posée après coup compte). */
  #view(row, results, exceptions) {
    const ex = new Map(exceptions.map((e) => [e.checkId, e.justification]));
    const applied = applyExceptions(results, ex);
    const meta = (id) => checkById(id);
    const { score, counts, coverage } = computeScore(applied, (r) => meta(r.id)?.severity);
    return {
      id: row.id, hostId: row.host_id, at: row.at, profile: row.profile, by: row.by_user, corvusVersion: row.corvus_version, context: safeJson(row.context, {}),
      score, coverage, counts,
      results: applied.map((r) => {
        const c = meta(r.id);
        return { id: r.id, category: c?.category, title: c?.title || r.id, severity: c?.severity, status: r.status, reason: r.reason, detail: r.detail, evidence: r.evidence || [], why: c?.why, how: c?.how, remediation: c?.remediation || null, ...(r.justification ? { justification: r.justification } : {}) };
      }),
      exceptions: exceptions.map((e) => ({ checkId: e.checkId, justification: e.justification, scope: e.scope })),
    };
  }

  #row(id) { return this.db.get('SELECT * FROM posture_audits WHERE id = ?', id); }
  #open(row) { return row ? this.#view(row, safeJson(row.results, []), this.exceptionsOf(row.host_id)) : null; }

  latest(hostId) { return this.#open(this.db.get('SELECT * FROM posture_audits WHERE host_id = ? ORDER BY at DESC, rowid DESC LIMIT 1', hostId)); }

  get(hostId, auditId) {
    const row = this.#row(auditId);
    if (!row || row.host_id !== hostId) throw new HttpError(404, 'NOT_FOUND', 'Audit introuvable');
    return this.#open(row);
  }

  /** Historique : scores seulement (léger), du plus récent au plus ancien. */
  history(hostId, limit = 30) {
    const n = Math.min(Math.max(Number.parseInt(limit, 10) || 30, 1), KEEP_PER_HOST);
    return this.db.all('SELECT id, at, profile, score, coverage, counts FROM posture_audits WHERE host_id = ? ORDER BY at DESC, rowid DESC LIMIT ?', hostId, n)
      .map((r) => ({ id: r.id, at: r.at, profile: r.profile, score: r.score, coverage: r.coverage, counts: safeJson(r.counts, {}) }));
  }

  /** Différence entre l'audit demandé (par défaut le dernier) et celui qui le précède. */
  diff(hostId, auditId = null) {
    const rows = this.db.all('SELECT * FROM posture_audits WHERE host_id = ? ORDER BY at DESC, rowid DESC LIMIT ?', hostId, KEEP_PER_HOST);
    const i = auditId ? rows.findIndex((r) => r.id === auditId) : 0;
    if (i < 0) throw new HttpError(404, 'NOT_FOUND', 'Audit introuvable');
    const cur = rows[i]; const prev = rows[i + 1];
    if (!cur) return { current: null, previous: null, changes: null };
    const ex = this.exceptionsOf(hostId);
    const a = this.#view(cur, safeJson(cur.results, []), ex);
    if (!prev) return { current: { id: a.id, at: a.at, score: a.score }, previous: null, changes: null };
    const b = this.#view(prev, safeJson(prev.results, []), ex);
    return { current: { id: a.id, at: a.at, score: a.score }, previous: { id: b.id, at: b.at, score: b.score }, scoreDelta: Number.isInteger(a.score) && Number.isInteger(b.score) ? a.score - b.score : null, changes: diffAudits(b.results, a.results) };
  }

  /** Tableau de parc pour des hôtes DÉJÀ filtrés par droits : dernier score de chacun, non auditables à part, moyenne sans eux. */
  fleet(hostList) {
    const entries = hostList.map((h) => {
      const why = notApplicable(h);
      if (why) return { hostId: h.id, name: h.name, group: h.group || '', applicable: false, reason: why, score: null, counts: null, results: [] };
      const a = this.latest(h.id);
      return { hostId: h.id, name: h.name, group: h.group || '', applicable: true, audited: !!a, at: a?.at || null, profile: a?.profile || this.profileOf(h.id), score: a?.score ?? null, coverage: a?.coverage ?? null, counts: a?.counts || null, results: a?.results || [] };
    });
    const summary = compareFleet(entries);
    return { summary, hosts: entries.map(({ results, ...e }) => ({ ...e, failing: results.filter((r) => r.status === STATUS.FAIL).map((r) => r.id) })) };
  }
}
