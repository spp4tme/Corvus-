// Moteur de contrôles de posture. Module PUR : il reçoit `exec` (une commande sur l'hôte) en paramètre, ne connaît ni la base ni HTTP.
//
// Principes :
//  - AUCUNE commande modifiante : chaque argv passe par la liste blanche de readonly.js (au chargement du catalogue ET à chaque exécution) ;
//  - UN seul aller-retour par audit : toutes les commandes (dédupliquées) sont envoyées dans un seul script, séparées par des marqueurs à nonce
//    ALÉATOIRE par audit (un fichier de l'hôte ne peut pas forger un marqueur qu'il ne connaît pas) ;
//  - statuts distincts, jamais mélangés : conforme / non conforme / NON VÉRIFIABLE (droits, sortie illisible, commande absente…) / NON APPLICABLE ;
//  - la sortie brute n'est JAMAIS conservée : seuls `detail` et `evidence`, courts, nettoyés et débarrassés de toute empreinte de mot de passe ;
//  - sans droit root, un contrôle qui en exige un est « non vérifiable » avec la raison : jamais « échec », jamais de mot de passe sudo
//    (uniquement `sudo -n`, qui échoue au lieu d'en demander un).
import crypto from 'node:crypto';
import { assertReadOnly, q } from './readonly.js';

export const STATUS = Object.freeze({ PASS: 'pass', FAIL: 'fail', UNVERIFIABLE: 'unverifiable', NA: 'na' });
export const SEVERITY_WEIGHT = Object.freeze({ critical: 10, high: 6, medium: 3, low: 1 });
export const PROFILES = Object.freeze(['workstation', 'server', 'pi']);
export const REASONS = Object.freeze(['droits', 'illisible', 'absent', 'erreur', 'profil', 'systeme', 'delai']);

const DEFAULT_LIMITS = Object.freeze({ timeoutMs: 60_000, maxBytes: 2 * 1024 * 1024, perCommandBytes: 128 * 1024, maxEvidence: 25, maxText: 200 });

// --- constructeurs de verdicts (utilisés par les analyses) -------------------------------------------------------------------------
export const pass = (detail, evidence = []) => ({ status: STATUS.PASS, detail, evidence });
export const fail = (detail, evidence = []) => ({ status: STATUS.FAIL, detail, evidence });
export const unverifiable = (reason, detail, evidence = []) => ({ status: STATUS.UNVERIFIABLE, reason, detail, evidence });
export const na = (detail, reason = 'systeme') => ({ status: STATUS.NA, reason, detail, evidence: [] });

const key = (argv) => JSON.stringify(argv);
const DENIED = /password is required|a terminal is required|is not in the sudoers|may not run sudo|permission denied|operation not permitted|you must be root|must be run as root|doit être root/i;
const MISSING = /not found|no such file or directory|command not found|n'existe pas|unknown (?:unit|command)|could not be found|not-found/i;

/** Texte court issu d'un hôte : sans caractère de contrôle, borné, sans empreinte de mot de passe. */
export function clean(text, max = DEFAULT_LIMITS.maxText, { keepNewlines = false } = {}) {
  const t = String(text ?? '')
    .replace(/\$(?:1|2[abxy]?|5|6|7|y|gy|md5|sha1|sha256|sha512)\$[./A-Za-z0-9$,=+-]{6,}/g, '***') // empreintes crypt(3) : jamais conservées
    .replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, ''); // séquences d'échappement de terminal
  // keepNewlines : sortie en direct d'une commande (sauts de ligne conservés, autres caractères de contrôle remplacés).
  if (keepNewlines) return t.replace(/\r\n?/g, '\n').replace(/[\u0000-\u0009\u000b-\u001f\u007f]+/g, ' ').slice(0, max);
  return t.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
}

/** Lance des commandes (validées par `validate`) en UN script et rend l'accesseur de leurs résultats. Sert aussi aux mises à jour. */
export async function runCommands({ exec, commands, ctx = null, validate = assertReadOnly, timeoutMs = 60_000, maxBytes = 2 * 1024 * 1024, perCommandBytes = 128 * 1024 }) {
  const nonce = crypto.randomBytes(12).toString('hex');
  const { script, plan } = buildScript(commands, nonce, ctx, validate);
  const r = script ? await exec(script, { timeoutMs, maxBytes }) : { stdout: '' };
  const text = Buffer.isBuffer(r.stdout) ? r.stdout.toString('utf8') : String(r.stdout ?? '');
  return accessor(parseOutput(text, nonce, plan, { ...DEFAULT_LIMITS, perCommandBytes }));
}

// --- Contexte de l'hôte ------------------------------------------------------------------------------------------------------------
export const PROBE_COMMANDS = Object.freeze([['uname', '-s'], ['uname', '-r'], ['id', '-u'], ['sudo', '-n', 'true'], ['cat', '/etc/os-release']]);

export function parseOsRelease(text) {
  const kv = {};
  for (const line of String(text || '').split('\n')) {
    const m = /^([A-Z_]+)=(.*)$/.exec(line.trim());
    if (m) kv[m[1]] = m[2].replace(/^["']|["']$/g, '');
  }
  const id = (kv.ID || '').toLowerCase();
  const like = (kv.ID_LIKE || '').toLowerCase().split(/\s+/);
  const is = (...n) => n.includes(id) || n.some((x) => like.includes(x));
  let family = 'unknown';
  if (is('debian', 'ubuntu', 'raspbian')) family = 'debian';
  else if (is('rhel', 'fedora', 'centos', 'rocky', 'almalinux', 'ol')) family = 'rhel';
  else if (id === 'alpine') family = 'alpine';
  else if (is('arch', 'manjaro')) family = 'arch';
  else if (is('suse', 'opensuse', 'sles') || id.startsWith('opensuse')) family = 'suse';
  return { id: clean(id, 40), version: clean(kv.VERSION_ID || '', 40), name: clean(kv.PRETTY_NAME || kv.NAME || '', 80), family };
}

export function buildContext(results) {
  const out = (a) => results.get(key(a));
  const uid = Number.parseInt(String(out(['id', '-u'])?.out || '').trim(), 10);
  const system = clean(out(['uname', '-s'])?.out || '', 20);
  return {
    system: system || null,
    kernel: clean(out(['uname', '-r'])?.out || '', 60) || null,
    uid: Number.isInteger(uid) ? uid : null,
    root: uid === 0,
    sudo: out(['sudo', '-n', 'true'])?.rc === 0,
    os: parseOsRelease(out(['cat', '/etc/os-release'])?.out),
  };
}

// --- Script et analyse de la sortie ------------------------------------------------------------------------------------------------

/** Argv réellement exécuté : en root on retire `sudo -n` ; sans root ni sudo une commande privilégiée n'est PAS lancée. */
function effective(argv, ctx) {
  if (argv[0] !== 'sudo') return { argv, run: true };
  if (ctx?.root) return { argv: argv.slice(2), run: true };
  return { argv, run: ctx?.sudo !== false };
}

export function buildScript(commands, nonce, ctx = null, validate = assertReadOnly) {
  const lines = [];
  const plan = [];
  commands.forEach((argv, i) => {
    validate(argv); // défense en profondeur : refus à l'exécution même si le catalogue a été modifié après coup
    const e = effective(argv, ctx);
    plan.push({ key: key(argv), run: e.run });
    if (!e.run) return;
    lines.push(`printf '\\n<<CV:${nonce}:${i}:B>>\\n'`, `${e.argv.map(q).join(' ')} 2>&1`, `printf '\\n<<CV:${nonce}:${i}:E:%s>>\\n' "$?"`);
  });
  return { script: lines.join('\n'), plan };
}

/** Découpe la sortie en résultats par commande. Une commande sans marqueur de fin (sortie tronquée, délai) a `rc: null`. */
export function parseOutput(text, nonce, plan, limits = DEFAULT_LIMITS) {
  const results = new Map();
  const re = new RegExp(`\\n<<CV:${nonce}:(\\d+):(B|E:(-?\\d+))>>\\n`, 'g');
  const marks = [];
  let m;
  const body = String(text || '');
  while ((m = re.exec(body)) !== null) marks.push({ i: Number(m[1]), kind: m[2][0], rc: m[3] === undefined ? null : Number(m[3]), start: m.index, end: m.index + m[0].length });
  const begins = new Map();
  for (const k of marks) {
    if (k.kind === 'B') { begins.set(k.i, k); continue; }
    const b = begins.get(k.i);
    if (!b) continue;
    const out = body.slice(b.end, k.start).slice(0, limits.perCommandBytes);
    results.set(plan[k.i]?.key, { out, rc: k.rc, ran: true, truncated: body.slice(b.end, k.start).length > limits.perCommandBytes });
  }
  plan.forEach((p, i) => {
    if (results.has(p.key)) return;
    if (!p.run) { results.set(p.key, { out: '', rc: null, ran: false, denied: true, truncated: false }); return; }
    const b = begins.get(i);
    results.set(p.key, { out: b ? body.slice(b.end, b.end + limits.perCommandBytes) : '', rc: null, ran: !!b, truncated: true });
  });
  for (const r of results.values()) withFlags(r);
  return results;
}

/** Ajoute `denied` (droits insuffisants) et `missing` (programme ou fichier absent) à un résultat de commande. */
export function withFlags(r) {
  const failed = r.rc !== 0 && r.rc !== null;
  r.denied = !!r.denied || (failed && DENIED.test(r.out));
  r.missing = r.rc === 127 || (failed && MISSING.test(r.out));
  return r;
}

/** Résultat d'une commande tel que le voit une analyse : toujours un objet, même si la commande n'a pas tourné. */
export function accessor(results) {
  return (...argv) => results.get(key(argv)) || { out: '', rc: null, ran: false, denied: false, missing: false, truncated: false };
}
export const usable = (r) => !!r && r.ran && r.rc === 0 && !r.truncated;

// --- Audit -------------------------------------------------------------------------------------------------------------------------

function sanitize(v, limits) {
  const evidence = (Array.isArray(v.evidence) ? v.evidence : []).slice(0, limits.maxEvidence).map((e) => clean(e, limits.maxText)).filter(Boolean);
  const out = { status: v.status, detail: clean(v.detail, 300), evidence };
  if (v.reason) out.reason = v.reason;
  return out;
}

/**
 * @param {object} o
 * @param {(script: string, opts: {timeoutMs: number, maxBytes: number}) => Promise<{code: number|null, stdout: Buffer|string, stderr?: string, truncated?: boolean}>} o.exec
 * @param {object[]} o.checks catalogue (voir checks.js)
 * @param {'workstation'|'server'|'pi'} [o.profile]
 */
export async function runAudit({ exec, checks, profile = 'server', limits = {}, nonce = crypto.randomBytes(12).toString('hex') }) {
  const lim = { ...DEFAULT_LIMITS, ...limits };
  const startedAt = Date.now();
  const run = async (commands, ctx, n) => {
    const { script, plan } = buildScript(commands, n, ctx);
    if (!script) return { results: parseOutput('', n, plan, lim), truncated: false, error: null };
    let r;
    try { r = await exec(script, { timeoutMs: lim.timeoutMs, maxBytes: lim.maxBytes }); } catch (err) {
      return { results: parseOutput('', n, plan, lim), truncated: true, error: String(err?.code || err?.message || 'erreur').slice(0, 80) };
    }
    const text = Buffer.isBuffer(r.stdout) ? r.stdout.toString('utf8') : String(r.stdout ?? '');
    return { results: parseOutput(text, n, plan, lim), truncated: !!r.truncated, error: null };
  };

  // 1. Contexte (root ? sudo -n ? distribution ?). `sudo -n true` est lancé tel quel : il sert précisément à savoir si sudo est utilisable.
  const probeNonce = crypto.randomBytes(12).toString('hex');
  const probe = await run(PROBE_COMMANDS, { sudo: true }, probeNonce);
  const ctx = buildContext(probe.results);
  const out = { startedAt, profile, context: { system: ctx.system, kernel: ctx.kernel, root: ctx.root, sudo: ctx.sudo, os: ctx.os }, results: [], truncated: false, error: probe.error };

  if (probe.error || ctx.uid === null) {
    // Aucune information sur l'hôte : rien n'est « conforme », rien n'est « en échec » : tout est non vérifiable.
    for (const c of checks) out.results.push({ id: c.id, ...sanitize(unverifiable('erreur', probe.error ? `hôte injoignable ou commande refusée (${probe.error})` : 'le contexte de l\'hôte est illisible'), lim) });
    out.finishedAt = Date.now();
    return out;
  }
  if (ctx.system !== 'Linux') {
    for (const c of checks) out.results.push({ id: c.id, ...sanitize(na(`système « ${ctx.system || '?'} » : ces contrôles ne couvrent que Linux`, 'systeme'), lim) });
    out.finishedAt = Date.now();
    return out;
  }

  // 2. Contrôles applicables, puis TOUTES leurs commandes en un seul script.
  const applicable = [];
  for (const c of checks) {
    if (c.profiles && !c.profiles.includes(profile)) { out.results.push({ id: c.id, ...sanitize(na(`non retenu pour le profil « ${profile} »`, 'profil'), lim) }); continue; }
    applicable.push(c);
  }
  const unique = new Map();
  for (const c of applicable) for (const a of c.commands) unique.set(key(a), a);
  const batch = await run([...unique.values()], ctx, crypto.randomBytes(12).toString('hex'));
  out.truncated = batch.truncated;
  const r = accessor(batch.results);

  for (const c of applicable) {
    let v;
    try { v = c.analyze({ r, ctx }); } catch { v = unverifiable('illisible', 'la sortie de l\'hôte n\'a pas pu être analysée'); }
    if (!v || !Object.values(STATUS).includes(v.status)) v = unverifiable('erreur', 'analyse sans verdict');
    out.results.push({ id: c.id, ...sanitize(v, lim) });
  }
  out.finishedAt = Date.now();
  return out;
}
