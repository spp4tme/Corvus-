// Corrections guidées : une correction est un PLAYBOOK (moteur 1.3) fabriqué à partir du catalogue fermé de remediations.js, jamais d'un texte libre.
//
// Règles (chaque ligne a son test, test/posture-fixes.test.js) :
//  - seul un contrôle EN ÉCHEC au dernier audit se corrige ; la clé de correction vient du catalogue, pas de la requête ;
//  - confirmation renforcée : `confirm: true` ET le nom exact de l'hôte retapé (une correction qui peut couper l'accès n'est jamais un simple clic) ;
//  - l'interrupteur général de l'automatisation doit être activé (comme pour tout playbook) ; la correction ne s'autorise JAMAIS à se lancer seule ;
//  - filet de retour arrière posé SUR L'HÔTE avant le changement ; ensuite Corvus rouvre une NOUVELLE connexion : réussie → minuterie désarmée ;
//    échouée → la minuterie de l'hôte restaure l'accès, et Corvus le constate (« rolled-back ») ou dit clairement qu'il ne le peut pas (« lost ») ;
//  - le journal reçoit qui / quoi / où / résultat, jamais la sortie des commandes.
import crypto from 'node:crypto';
import { HttpError } from '../validate.js';
import { remediationCatalog, paramDefs, TIMER_SEC, rbDir, rbOwner } from './remediations.js';
import { checkById } from './checks.js';
import { notApplicable } from './service.js';
import { RESERVED_PREFIX } from '../automation/service.js';

const RID_RE = /^[a-f0-9]{16}$/;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export class FixService {
  constructor({ automation, runs, hosts, pool, journal, posture, options = {}, pollMs = 10_000, graceMs = 60_000, now = Date.now, execFor = null }) {
    Object.assign(this, { automation, runs, hosts, pool, journal, posture, pollMs, graceMs, now });
    this.options = options;
    this.catalog = remediationCatalog(options);
    this.timerSec = options.timerSec || TIMER_SEC;
    this.fixes = new Map(); // fixId → état
    // Nouvelle connexion : on oublie celle du pool avant d'exécuter, sinon on testerait l'ancienne session (restée ouverte alors que le nouvel accès est coupé).
    this.execFor = execFor || ((hostId) => async (script, o) => { this.pool.drop?.(hostId); return this.pool.exec(hostId, script, o); });
  }

  keys() { return Object.keys(this.catalog); }

  /** Plan d'une correction (lecture) : ce qui sera exécuté, le risque, la phrase à retaper. Refuse ce qui ne se corrige pas. */
  plan(host, checkId) {
    const why = notApplicable(host);
    if (why) throw new HttpError(409, 'NOT_APPLICABLE', why);
    const check = checkById(checkId);
    if (!check) throw new HttpError(404, 'NOT_FOUND', 'Contrôle inconnu');
    const key = check.remediation;
    const r = key && this.catalog[key];
    if (!r) throw new HttpError(409, 'NO_REMEDIATION', 'Ce contrôle n\'a pas de correction guidée : suivez les conseils affichés.');
    const audit = this.posture.latest(host.id);
    const res = audit?.results.find((x) => x.id === checkId);
    if (!res || res.status !== 'fail') throw new HttpError(409, 'NOT_FAILING', 'Ce contrôle n\'est pas en échec au dernier audit : lancez un audit d\'abord.');
    return { checkId, key, title: r.title, cutsAccess: r.cutsAccess, timer: r.timer, timerSec: r.timer ? this.timerSec : null, undo: r.undo, confirmName: host.name, requiresAdmin: r.cutsAccess, steps: r.steps.map((s) => ({ name: s.name, run: s.run })) };
  }

  #ensurePlaybook(host, key, r, { user, ip }) {
    const name = `${RESERVED_PREFIX}${key} ${host.id}`.slice(0, 64);
    const input = {
      name, description: `Correction guidée de posture (${r.title}). Fabriquée par Corvus : ne la modifiez pas à la main.`,
      params: paramDefs(r), steps: r.steps.map((s) => ({ name: s.name.slice(0, 100), run: s.run, timeoutSec: s.timeoutSec || 120 })),
      targets: { hostIds: [host.id] }, autoAutorise: false,
    };
    const found = this.automation.list().find((p) => p.name === name);
    if (found) return this.automation.update(found.id, input, { user, ip, internal: true }).id;
    return this.automation.create(input, { user, ip, internal: true }).id;
  }

  /** Lance la correction. Rend tout de suite ; le suivi se fait par `view(fixId)`. */
  async start(host, checkId, { confirm, typedName, user, ip }) {
    const p = this.plan(host, checkId);
    if (confirm !== true) throw new HttpError(400, 'CONFIRM_REQUIRED', 'Confirmation explicite requise (confirm: true)');
    if (typeof typedName !== 'string' || typedName !== host.name) throw new HttpError(400, 'NAME_MISMATCH', `Confirmation renforcée : retapez le nom exact de l'hôte (« ${host.name} »)`);
    for (const f of this.fixes.values()) if (f.hostId === host.id && ['running', 'verifying', 'waiting'].includes(f.status)) throw new HttpError(409, 'ALREADY_RUNNING', 'Une correction est déjà en cours sur cet hôte');
    const r = this.catalog[p.key];
    const playbookId = this.#ensurePlaybook(host, p.key, r, { user, ip });
    const rid = crypto.randomBytes(8).toString('hex');
    const values = { rid, ...(r.needsPort ? { port: host.port } : {}) };
    const authorize = (h) => { if (h.id !== host.id) throw new HttpError(404, 'NOT_FOUND', 'Hôte introuvable'); };
    // Prévisualisation (n'exécute rien) : exigée par le moteur pour un playbook « danger » ; inoffensive sinon.
    await this.runs.start({ playbookId, values, dry: true, user, ip, authorize, internal: true });
    const { runId } = await this.runs.start({ playbookId, values, confirm: true, user, ip, authorize, internal: true });
    const fix = { id: crypto.randomBytes(8).toString('hex'), hostId: host.id, hostName: host.name, checkId, key: p.key, rid, runId, status: 'running', timer: r.timer, cutsAccess: r.cutsAccess, startedAt: this.now(), message: null };
    this.fixes.set(fix.id, fix);
    this.journal.add({ type: 'posture', event: 'fix-start', host, user, ip, ok: true, detail: `${checkId} → ${p.key}${r.cutsAccess ? ' (peut couper l\'accès : filet de retour arrière)' : ''}` });
    this.#watch(fix, host, { user, ip });
    return { fixId: fix.id, runId };
  }

  #watch(fix, host, { user, ip }) {
    const onEvent = (ev) => {
      if (ev.type !== 'run-end' || ev.runId !== fix.runId) return;
      this.runs.off('event', onEvent);
      this.#afterRun(fix, host, ev.status, { user, ip }).catch((err) => this.#finish(fix, host, 'failed', `erreur interne : ${String(err?.message || err).slice(0, 100)}`, { user, ip }));
    };
    this.runs.on('event', onEvent);
  }

  async #reachable(hostId) {
    try { const r = await this.execFor(hostId)('true', { timeoutMs: 15_000, maxBytes: 1024 }); return r.code === 0; } catch { return false; }
  }

  /**
   * Désarme la minuterie de l'hôte. Rend « armed » (elle était encore là : on l'a arrêtée), « fired » (son fichier a disparu : elle a DÉJÀ restauré la
   * configuration) ou « unknown » (impossible de le savoir).
   */
  async #disarm(hostId, rid) {
    if (!RID_RE.test(rid)) return 'unknown';
    const D = rbDir(this.options.prefix, rid);
    const S = this.options.sudo === 'never' ? "S=''" : "S=''; [ \"$(id -u)\" = 0 ] || S='sudo -n'";
    // Audit 1.4.4 : le PID est lu dans le dossier PRIVÉ de root, et on ne tue QUE si ce processus est bien le script de minuterie que nous avons lancé
    // (sa ligne de commande contient son chemin). Dossier disparu = la minuterie a déjà tourné et nettoyé. Tout le reste : « unknown », sans rien tuer.
    const script = `${S}
OWN=${rbOwner(this.options)}; D='${D}'
own() { [ -e "$1" ] && [ ! -L "$1" ] && [ "$($S stat -c %u "$1")" = "$OWN" ]; }
if [ ! -e "$D" ] && [ ! -L "$D" ]; then echo CV-FIRED; exit 0; fi
if [ -d "$D" ] && own "$D"; then
  PID=$($S cat "$D/pid" 2>/dev/null)
  case "$PID" in ""|*[!0-9]*) echo CV-UNKNOWN; exit 0;; esac
  if $S cat "/proc/$PID/cmdline" 2>/dev/null | tr '\\0' ' ' | grep -qF "$D/sh"; then $S kill "$PID" 2>/dev/null; $S rm -f "$D/bak" "$D/pid" "$D/sh"; $S rmdir "$D"; echo CV-ARMED; else echo CV-UNKNOWN; fi
else echo CV-UNKNOWN; fi`;
    try {
      const r = await this.execFor(hostId)(script, { timeoutMs: 20_000, maxBytes: 4096 });
      const out = Buffer.isBuffer(r.stdout) ? r.stdout.toString('utf8') : String(r.stdout ?? '');
      if (r.code !== 0) return 'unknown';
      return out.includes('CV-FIRED') ? 'fired' : out.includes('CV-ARMED') ? 'armed' : 'unknown';
    } catch { return 'unknown'; }
  }

  async #afterRun(fix, host, runStatus, { user, ip }) {
    if (!fix.timer) return this.#finish(fix, host, runStatus === 'succeeded' ? 'done' : 'failed', runStatus === 'succeeded' ? 'correction appliquée ; relancez un audit pour le vérifier' : `le playbook a fini en « ${runStatus} »`, { user, ip });
    fix.status = 'verifying';
    if (await this.#reachable(host.id)) {
      const disarmed = await this.#disarm(host.id, fix.rid);
      const ok = runStatus === 'succeeded';
      // Le playbook a ÉCHOUÉ et il n'y a plus de dossier du filet : la correction s'est arrêtée avant de rien changer (filet impossible à poser, ou nettoyé
      // par l'étape elle-même). Ce n'est pas un « retour arrière » : rien n'avait été modifié (audit 1.4.4 : les étapes échouent fermées).
      if (disarmed === 'fired' && !ok) return this.#finish(fix, host, 'failed', "la correction s'est arrêtée AVANT tout changement (le filet de retour arrière n'a pas pu être posé ou vérifié) : la configuration n'a pas été touchée et l'accès est intact", { user, ip });
      // La minuterie a déjà tourné (hôte lent, délai court) : la configuration d'origine est revenue. Ce n'est PAS une réussite.
      if (disarmed === 'fired') return this.#finish(fix, host, 'rolled-back', "la minuterie de retour arrière de l'hôte avait DÉJÀ restauré la configuration avant la vérification : rien n'est corrigé. Réessayez ; si l'hôte est lent, ce délai est trop court.", { user, ip });
      return this.#finish(fix, host, ok ? 'done' : 'failed', ok
        ? `correction appliquée, accès vérifié par une NOUVELLE connexion${disarmed === 'armed' ? ', filet de retour arrière désarmé' : ' (désarmement du filet à vérifier sur l\'hôte)'} ; relancez un audit pour le vérifier`
        : `le playbook a fini en « ${runStatus} » ; l'accès est intact${disarmed === 'armed' ? '' : ' (filet à désarmer sur l\'hôte)'}`, { user, ip });
    }
    // Accès coupé : la minuterie de l'HÔTE doit le rétablir toute seule. On attend, sans rien inventer.
    fix.status = 'waiting';
    fix.message = `accès perdu après la correction : la minuterie de l'hôte restaure la configuration dans ${this.timerSec} s`;
    this.journal.add({ type: 'posture', event: 'fix-access-lost', host, user, ip, ok: false, detail: `${fix.checkId} : accès perdu, retour arrière automatique attendu (${this.timerSec} s)` });
    const deadline = this.now() + this.timerSec * 1000 + this.graceMs;
    while (this.now() < deadline) {
      await sleep(this.pollMs);
      if (await this.#reachable(host.id)) return this.#finish(fix, host, 'rolled-back', 'la correction coupait l\'accès : la configuration a été RESTAURÉE automatiquement par la minuterie de l\'hôte. Rien n\'est corrigé ; ne relancez pas cette correction sans comprendre pourquoi.', { user, ip });
    }
    return this.#finish(fix, host, 'lost', `l'hôte n'est pas revenu dans le délai : la minuterie a pu échouer. Intervenez sur l'hôte (console) : restaurez /var/lib/corvus-rb-${fix.rid}/bak (sauvegarde, dossier réservé à root) ou /etc/ssh/sshd_config, puis rechargez SSH.`, { user, ip });
  }

  #finish(fix, host, status, message, { user, ip }) {
    Object.assign(fix, { status, message, endedAt: this.now() });
    this.journal.add({ type: 'posture', event: 'fix-end', host, user, ip, ok: status === 'done', detail: `${fix.checkId} : ${status}` });
    return fix;
  }

  view(fixId, hostId = null) {
    const f = this.fixes.get(fixId);
    if (!f || (hostId && f.hostId !== hostId)) throw new HttpError(404, 'NOT_FOUND', 'Correction introuvable');
    return { id: f.id, hostId: f.hostId, checkId: f.checkId, key: f.key, status: f.status, message: f.message, runId: f.runId, cutsAccess: f.cutsAccess, startedAt: f.startedAt, endedAt: f.endedAt ?? null };
  }
}
