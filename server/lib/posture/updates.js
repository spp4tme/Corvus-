// Mises à jour des hôtes : analyse (lecture seule) et application confirmée. Les DROITS sont décidés par les routes (routes/updates.js) ; ce service
// reçoit des hôtes déjà autorisés.
//
// Règles (chaque ligne a son test, test/posture-updates.test.js) :
//  - appliquer exige `confirm: true`, un hôte auditable (ni Windows, ni « agent seul »), root ou `sudo -n` (jamais de mot de passe) ;
//  - UN SEUL verrou par hôte (deux applications simultanées sur le même hôte : la seconde est refusée) ; concurrence globale bornée ;
//  - fenêtre de maintenance facultative (réglage global) : hors fenêtre = refusé, sauf dérogation explicite d'un administrateur ;
//  - annulation SÛRE : demandée pendant une transaction du gestionnaire de paquets, elle prend effet ENTRE deux transactions, jamais au milieu
//    (tuer apt/dpkg/rpm à moitié laisse l'hôte dans un état incohérent) ;
//  - JAMAIS de redémarrage automatique : on indique seulement qu'il est nécessaire ;
//  - chaque étape ignore HUP (voir packages.stepScript) : une coupure SSH ne tue pas la transaction ; l'hôte reste joignable, on le vérifie après un échec ;
//  - un verrou dpkg/rpm tenu par un autre processus est expliqué, jamais forcé ; un dpkg interrompu est expliqué, jamais réparé automatiquement ;
//  - le journal reçoit qui / quoi / où / résultat, jamais la sortie des commandes ; la sortie en direct reste en MÉMOIRE (bornée, nettoyée).
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import { HttpError } from '../validate.js';
import { parseWindow, inWindow } from '../automation/cron.js';
import { runCommands, buildContext, PROBE_COMMANDS, clean } from './engine.js';
import { validateArgv } from './readonly.js';
import { notApplicable } from './service.js';
import { MANAGERS, probeCommands, listingCommands, isListing, pickManager, parseUpdates, applyPlan, stepScript, classifyApply } from './packages.js';

const newId = () => crypto.randomBytes(8).toString('hex');
const MAX_OUTPUT = 256 * 1024;
const MAX_FLEET = 50;
const KEEP_RUNS = 200;
const STEP_TIMEOUT_MS = 30 * 60_000;
const DEFAULT_TZ = 'UTC';

/** Validateur de la lecture : commandes de posture OU commandes de lecture des gestionnaires de paquets, rien d'autre. */
const validate = (argv) => {
  if (!isListing(argv) && !validateArgv(argv).ok) throw new Error(`Commande de lecture refusée : ${JSON.stringify(argv).slice(0, 120)}`);
};

export class UpdateService extends EventEmitter {
  constructor({ db, hosts, pool, journal, maxConcurrent = 3, now = Date.now, execFor = null, execLiveFor = null }) {
    super();
    Object.assign(this, { db, hosts, pool, journal, maxConcurrent, now });
    this.execFor = execFor || ((hostId) => (script, o) => this.pool.exec(hostId, script, o));
    this.execLiveFor = execLiveFor || ((hostId) => (script, o) => this.pool.exec(hostId, script, o));
    this.busy = new Map(); // hostId → runId : le verrou unique par hôte
    this.runs = new Map(); // runId → exécution en mémoire (sortie bornée)
    this.running = 0;
    this.waiting = [];
  }

  /** Au démarrage : une exécution restée « running » (arrêt brutal du serveur) est marquée interrompue. */
  recover() { this.db.run("UPDATE update_runs SET status = 'interrupted', ended_at = ? WHERE status = 'running'", this.now()); }

  // --- fenêtre de maintenance (réglage global) ----------------------------------------------------------------------------------

  window() { return this.db.getMeta('updates.window', null); }

  setWindow(input, { user, ip } = {}) {
    let value = null;
    if (input !== null && input !== undefined) {
      if (typeof input !== 'object' || Array.isArray(input)) throw new HttpError(400, 'INVALID', 'Fenêtre : objet { from, to, days?, tz } ou null');
      for (const k of Object.keys(input)) if (!['from', 'to', 'days', 'tz'].includes(k)) throw new HttpError(400, 'INVALID', `Fenêtre : champ inconnu « ${String(k).slice(0, 20)} »`);
      const tz = input.tz === undefined ? DEFAULT_TZ : input.tz;
      try { new Intl.DateTimeFormat('fr-FR', { timeZone: tz }); } catch { throw new HttpError(400, 'INVALID', 'Fuseau horaire inconnu'); }
      let w;
      try { w = parseWindow({ from: input.from, to: input.to, ...(input.days !== undefined ? { days: input.days } : {}) }); } catch (err) { throw new HttpError(400, 'INVALID', err.message); }
      value = { from: w.from, to: w.to, ...(w.days ? { days: w.days } : {}), tz };
    }
    this.db.setMeta('updates.window', value);
    this.journal.add({ type: 'updates', event: 'window', user, ip, ok: true, detail: value ? `${value.from}-${value.to} (${value.tz})${value.days ? ` jours ${value.days.join(',')}` : ''}` : 'aucune fenêtre' });
    return value;
  }

  inWindow(at = this.now()) {
    const w = this.window();
    if (!w) return true;
    return inWindow(parseWindow({ from: w.from, to: w.to, ...(w.days ? { days: w.days } : {}) }), at, w.tz);
  }

  // --- analyse (lecture seule) --------------------------------------------------------------------------------------------------

  #read(exec, commands, ctx, timeoutMs = 90_000) { return runCommands({ exec, commands, ctx, validate, timeoutMs }); }

  /** Analyse d'UN hôte : gestionnaire, mises à jour en attente, correctifs de sécurité, redémarrage nécessaire, dernière mise à jour. */
  async scan(host, { user = null, ip = null } = {}) {
    const why = notApplicable(host);
    if (why) throw new HttpError(409, 'NOT_APPLICABLE', why);
    const exec = this.execFor(host.id);
    let result;
    try {
      const probe = await this.#read(exec, PROBE_COMMANDS, { sudo: true }, 30_000);
      const ctx = buildContext(new Map(PROBE_COMMANDS.map((a) => [JSON.stringify(a), probe(...a)])));
      if (ctx.uid === null) throw Object.assign(new Error('contexte illisible'), { code: 'ILLISIBLE' });
      if (ctx.system !== 'Linux') throw new HttpError(409, 'NOT_APPLICABLE', `Système « ${ctx.system || '?'} » : seuls les hôtes Linux sont pris en charge`);
      const family = ctx.os.family;
      const r1 = await this.#read(exec, probeCommands(family), ctx);
      const manager = pickManager(family, (argv) => r1(...argv).rc === 0);
      if (!manager) {
        result = { manager: null, status: 'unverifiable', reason: 'absent', detail: `aucun gestionnaire de paquets pris en charge détecté (famille « ${family} »)`, count: 0, securityCount: null, rebootRequired: null, lastUpdate: null, pending: [], truncated: false };
      } else {
        const r2 = await this.#read(exec, listingCommands(manager), ctx);
        result = parseUpdates(manager, r2);
      }
      result.canApply = !!manager && (ctx.root || ctx.sudo);
      result.root = ctx.root; result.sudo = ctx.sudo; result.family = family;
    } catch (err) {
      if (err instanceof HttpError) throw err;
      result = { manager: null, status: 'unverifiable', reason: 'erreur', detail: `hôte injoignable ou commande refusée (${String(err?.code || err?.message || 'erreur').slice(0, 60)})`, count: 0, securityCount: null, rebootRequired: null, lastUpdate: null, pending: [], truncated: false, canApply: false };
    }
    for (const p of result.pending) { p.name = clean(p.name, 100); p.to = clean(p.to || '', 100); p.from = p.from ? clean(p.from, 100) : null; }
    this.db.run('INSERT INTO host_updates (host_id, at, data) VALUES (?, ?, ?) ON CONFLICT(host_id) DO UPDATE SET at = excluded.at, data = excluded.data', host.id, this.now(), JSON.stringify(result));
    this.journal.add({ type: 'updates', event: 'scan', host, user, ip, ok: result.status === 'ok', detail: result.status === 'ok' ? `${result.manager} : ${result.count} en attente (${result.securityCount ?? '?'} sécurité), redémarrage ${result.rebootRequired === null ? 'non détecté' : result.rebootRequired ? 'nécessaire' : 'inutile'}` : `non vérifiable : ${result.detail}` });
    return { hostId: host.id, at: this.now(), ...result };
  }

  /** Dernière analyse mémorisée (ou null). */
  last(hostId) {
    const row = this.db.get('SELECT at, data FROM host_updates WHERE host_id = ?', hostId);
    if (!row) return null;
    try { return { hostId, at: row.at, ...JSON.parse(row.data) }; } catch { return null; }
  }

  fleet(hostList) {
    return hostList.map((h) => {
      const why = notApplicable(h);
      if (why) return { hostId: h.id, name: h.name, applicable: false, reason: why };
      const l = this.last(h.id);
      return { hostId: h.id, name: h.name, applicable: true, scanned: !!l, at: l?.at ?? null, manager: l?.manager ?? null, status: l?.status ?? null, count: l?.count ?? null, securityCount: l?.securityCount ?? null, rebootRequired: l?.rebootRequired ?? null, lastUpdate: l?.lastUpdate ?? null, running: this.busy.has(h.id) };
    });
  }

  // --- application --------------------------------------------------------------------------------------------------------------

  async #slot() {
    if (this.running < this.maxConcurrent) { this.running += 1; return; }
    await new Promise((resolve) => this.waiting.push(resolve));
  }

  #release() {
    const next = this.waiting.shift();
    if (next) next(); else this.running -= 1;
  }

  /**
   * Lance l'application sur un ou plusieurs hôtes (déjà autorisés). Rend tout de suite les `runId` : la suite se suit par `output(runId)`.
   * Refus (aucun hôte touché) si UN des hôtes ne convient pas : confirmation, applicabilité, verrou, fenêtre.
   */
  start(hostList, { confirm, securityOnly = false, snapshotBefore = false, overrideWindow = false, user = null, ip = null } = {}) {
    if (confirm !== true) throw new HttpError(400, 'CONFIRM_REQUIRED', 'Confirmation explicite requise (confirm: true) : appliquer des mises à jour modifie les hôtes');
    if (!Array.isArray(hostList) || !hostList.length) throw new HttpError(400, 'INVALID', 'Aucun hôte');
    if (hostList.length > MAX_FLEET) throw new HttpError(400, 'TOO_MANY', `Trop d'hôtes (maximum ${MAX_FLEET})`);
    if (typeof securityOnly !== 'boolean' || typeof snapshotBefore !== 'boolean' || typeof overrideWindow !== 'boolean') throw new HttpError(400, 'INVALID', 'securityOnly, snapshotBefore et overrideWindow doivent être des booléens');
    if (snapshotBefore) throw new HttpError(409, 'SNAPSHOT_UNAVAILABLE', 'Aucun instantané n\'est pris en charge par cette version de Corvus (ni Proxmox, ni Rembobiner) : décochez cette option, ou faites votre instantané vous-même avant de lancer.');
    if (!this.inWindow() && !overrideWindow) throw new HttpError(409, 'OUTSIDE_WINDOW', 'Hors de la fenêtre de maintenance : relancez pendant la fenêtre (ou demandez à un administrateur de passer outre).');
    const seen = new Set();
    for (const h of hostList) {
      if (seen.has(h.id)) throw new HttpError(400, 'INVALID', 'Hôte en double');
      seen.add(h.id);
      const why = notApplicable(h);
      if (why) throw new HttpError(409, 'NOT_APPLICABLE', `« ${h.name} » : ${why}`);
      if (this.busy.has(h.id)) throw new HttpError(409, 'ALREADY_RUNNING', `« ${h.name} » : une mise à jour est déjà en cours sur cet hôte`);
      const l = this.last(h.id);
      if (!l || l.status !== 'ok' || !l.manager) throw new HttpError(409, 'SCAN_REQUIRED', `« ${h.name} » : analysez d'abord l'hôte (gestionnaire de paquets inconnu ou illisible)`);
      if (!l.canApply) throw new HttpError(409, 'NO_PRIVILEGE', `« ${h.name} » : ni root ni « sudo -n » : Corvus ne demande ni ne mémorise jamais de mot de passe sudo`);
      try { applyPlan(l.manager, { securityOnly }); } catch (err) { throw new HttpError(409, 'UNSUPPORTED', `« ${h.name} » : ${err.message}`); }
    }
    const started = [];
    for (const h of hostList) {
      const l = this.last(h.id);
      const run = { id: newId(), hostId: h.id, hostName: h.name, manager: l.manager, root: !!l.root, securityOnly, startedAt: this.now(), status: 'running', steps: [], output: '', cursor: 0, cancelRequested: false, cancelled: false, rebootRequired: null, ac: null };
      this.busy.set(h.id, run.id);
      this.runs.set(run.id, run);
      this.db.run('INSERT INTO update_runs (id, host_id, host_name, manager, security_only, status, started_at, by_user) VALUES (?, ?, ?, ?, ?, ?, ?, ?)', run.id, h.id, h.name, l.manager, securityOnly ? 1 : 0, 'running', run.startedAt, user?.username || null);
      this.journal.add({ type: 'updates', event: 'apply-start', host: h, user, ip, ok: true, detail: `${l.manager}${securityOnly ? ' (sécurité seulement)' : ''}${overrideWindow && !this.inWindow() ? ', hors fenêtre (dérogation)' : ''}` });
      started.push({ runId: run.id, hostId: h.id });
      this.#execute(run, h, { user, ip }).catch(() => {});
    }
    this.#prune();
    return started;
  }

  #append(run, text) {
    const t = clean(text, MAX_OUTPUT, { keepNewlines: true });
    if (!t) return;
    run.output += t;
    if (run.output.length > MAX_OUTPUT) { const cut = run.output.length - MAX_OUTPUT; run.output = run.output.slice(cut); run.cursor += cut; }
    this.emit('output', { runId: run.id });
  }

  async #execute(run, host, { user, ip }) {
    const finish = (status, extra = {}) => {
      Object.assign(run, { status, endedAt: this.now(), ...extra });
      this.busy.delete(host.id);
      this.db.run('UPDATE update_runs SET status = ?, ended_at = ?, steps = ?, reboot_required = ?, message = ? WHERE id = ?', status, run.endedAt, JSON.stringify(run.steps), run.rebootRequired === null ? null : (run.rebootRequired ? 1 : 0), run.message || null, run.id);
      this.journal.add({ type: 'updates', event: 'apply-end', host, user, ip, ok: status === 'done', detail: `${status}${run.message ? ` : ${run.message}` : ''}${run.rebootRequired ? ' — redémarrage nécessaire (jamais automatique)' : ''}` });
      this.emit('end', { runId: run.id, status });
    };
    try {
      await this.#slot();
      try {
        const plan = applyPlan(run.manager, { securityOnly: run.securityOnly });
        const exec = this.execLiveFor(host.id);
        for (let i = 0; i < plan.length; i += 1) {
          // Annulation : seulement ENTRE deux transactions, jamais au milieu d'une.
          if (run.cancelRequested) { run.cancelled = true; run.message = `annulée avant l'étape ${i + 1}/${plan.length} (aucune transaction coupée)`; return finish('cancelled'); }
          const step = plan[i];
          this.#append(run, `\n=== Étape ${i + 1}/${plan.length} : ${step.label} ===\n`);
          const st = { label: step.label, startedAt: this.now() };
          run.steps.push(st);
          let res;
          try {
            res = await exec(stepScript(step, { root: run.root }), { timeoutMs: STEP_TIMEOUT_MS, maxBytes: 8 * 1024 * 1024, onData: (chunk) => this.#append(run, chunk.toString('utf8')) });
          } catch (err) {
            // Connexion perdue ou délai : la transaction a pu continuer sur l'hôte (HUP ignoré) ; on le dit, on ne devine pas.
            Object.assign(st, { rc: null, kind: 'lost', endedAt: this.now() });
            run.message = `connexion perdue pendant l'étape ${i + 1} (${String(err?.code || err?.message || 'erreur').slice(0, 60)}) : la transaction a pu se poursuivre sur l'hôte ; analysez-le de nouveau avant de relancer`;
            return finish('failed');
          }
          const out = Buffer.isBuffer(res.stdout) ? res.stdout.toString('utf8') : String(res.stdout ?? '');
          if (!run.output.includes(out.slice(0, 200))) this.#append(run, out); // exec sans diffusion (tests) : la sortie arrive d'un bloc
          const verdict = classifyApply(out, res.code);
          Object.assign(st, { rc: res.code, kind: verdict.kind, endedAt: this.now() });
          if (verdict.kind !== 'ok') {
            this.#append(run, `\n${verdict.message}\n`);
            run.message = verdict.message;
            // L'hôte reste-t-il joignable ? (on ne répare rien : on le vérifie et on le dit)
            const alive = await exec('true', { timeoutMs: 15_000, maxBytes: 1024 }).then((r) => r.code === 0, () => false);
            run.reachable = alive;
            this.#append(run, alive ? '\nL\'hôte reste joignable en SSH.\n' : '\nAttention : l\'hôte ne répond plus en SSH.\n');
            return finish('failed');
          }
        }
        // Redémarrage nécessaire ? (lecture seule ; jamais de redémarrage automatique)
        try {
          const ctx = { root: run.root, sudo: true };
          const d = MANAGERS[run.manager];
          if (d.reboot) {
            const r = await this.#read(this.execFor(host.id), [d.reboot], ctx);
            const x = r(...d.reboot);
            if (x.ran) run.rebootRequired = run.manager === 'apt' ? x.rc === 0 : run.manager === 'dnf' ? x.rc === 1 : null;
          }
        } catch { /* indication facultative */ }
        run.message = run.rebootRequired ? 'mises à jour appliquées ; un redémarrage est nécessaire (à faire vous-même, Corvus ne redémarre jamais seul)' : 'mises à jour appliquées';
        finish('done');
      } finally { this.#release(); }
    } catch (err) {
      run.message = `erreur interne : ${String(err?.message || 'erreur').slice(0, 100)}`;
      finish('failed');
    }
  }

  #prune() {
    this.db.run('DELETE FROM update_runs WHERE id NOT IN (SELECT id FROM update_runs ORDER BY started_at DESC LIMIT ?)', KEEP_RUNS);
    for (const [id, r] of this.runs) if (r.status !== 'running' && this.now() - (r.endedAt || 0) > 3_600_000) this.runs.delete(id);
  }

  /** Annulation demandée : prend effet à la fin de la transaction en cours, avant l'étape suivante. */
  cancel(runId, { user, ip } = {}) {
    const run = this.runs.get(runId);
    if (!run) throw new HttpError(404, 'NOT_FOUND', 'Exécution introuvable');
    if (run.status !== 'running') throw new HttpError(409, 'NOT_RUNNING', 'Cette exécution est terminée');
    run.cancelRequested = true;
    this.journal.add({ type: 'updates', event: 'apply-cancel', host: this.hosts.find(run.hostId) || undefined, user, ip, ok: true, detail: 'demandée (effective entre deux transactions, aucune n\'est coupée)' });
    return { cancelRequested: true, note: 'L\'étape en cours se termine ; l\'annulation joue avant la suivante.' };
  }

  /** Vue d'une exécution (sortie en direct par curseur : `since` = position déjà lue). */
  view(runId, since = 0) {
    const run = this.runs.get(runId);
    if (run) {
      const from = Math.max(Number(since) || 0, run.cursor);
      return { id: run.id, hostId: run.hostId, hostName: run.hostName, manager: run.manager, securityOnly: run.securityOnly, status: run.status, startedAt: run.startedAt, endedAt: run.endedAt ?? null, steps: run.steps, cancelRequested: run.cancelRequested, rebootRequired: run.rebootRequired, reachable: run.reachable ?? null, message: run.message || null, output: run.output.slice(from - run.cursor), next: run.cursor + run.output.length };
    }
    const row = this.db.get('SELECT * FROM update_runs WHERE id = ?', runId);
    if (!row) throw new HttpError(404, 'NOT_FOUND', 'Exécution introuvable');
    return { id: row.id, hostId: row.host_id, hostName: row.host_name, manager: row.manager, securityOnly: !!row.security_only, status: row.status, startedAt: row.started_at, endedAt: row.ended_at, steps: JSON.parse(row.steps || '[]'), rebootRequired: row.reboot_required === null ? null : !!row.reboot_required, message: row.message, output: '', next: 0 };
  }

  hostOfRun(runId) {
    return this.runs.get(runId)?.hostId || this.db.get('SELECT host_id FROM update_runs WHERE id = ?', runId)?.host_id || null;
  }

  history(hostId, limit = 20) {
    const n = Math.min(Math.max(Number.parseInt(limit, 10) || 20, 1), 100);
    return this.db.all('SELECT id, status, manager, security_only, started_at, ended_at, message, reboot_required FROM update_runs WHERE host_id = ? ORDER BY started_at DESC LIMIT ?', hostId, n)
      .map((r) => ({ id: r.id, status: r.status, manager: r.manager, securityOnly: !!r.security_only, startedAt: r.started_at, endedAt: r.ended_at, message: r.message, rebootRequired: r.reboot_required === null ? null : !!r.reboot_required }));
  }
}
