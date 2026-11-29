// Mises à jour des hôtes : détection du gestionnaire de paquets, lecture des mises à jour en attente (LECTURE SEULE), plan d'application.
// Module PUR (aucune E/S). Gestionnaires : apt (Debian, Ubuntu, Raspberry Pi OS…), dnf / yum (Fedora, RHEL…), apk (Alpine), pacman (Arch), zypper (SUSE).
//
// Deux listes FERMÉES d'argv, sans paramètre libre (aucun nom de paquet, aucune option venue de l'extérieur) :
//   - LISTING : commandes de lecture seule (simulation, interrogation de la base locale) ;
//   - APPLY   : les seules commandes qui MODIFIENT l'hôte, lancées uniquement par l'application confirmée d'une mise à jour.
// Corvus met lui-même chaque argument entre quotes (shellOf, voir readonly.js).
//
// HONNÊTETÉ : les analyseurs de sortie sont écrits d'après la documentation des outils ; ils n'ont été essayés que sur des sorties simulées, pas sur de
// vraies machines Debian, Fedora, Alpine, Arch ou SUSE.
import { q } from './readonly.js';

const j = (a) => JSON.stringify(a);

/** Gestionnaires, avec : la famille de distribution, le test de présence, et les commandes de lecture. */
export const MANAGERS = Object.freeze({
  apt: {
    label: 'apt', family: 'debian', probe: ['test', '-x', '/usr/bin/apt-get'], securityOnly: false,
    list: ['apt-get', '-s', '-o', 'Debug::NoLocking=1', 'upgrade'], security: null, reboot: ['test', '-e', '/var/run/reboot-required'],
    stamp: ['stat', '-c', '%Y', '/var/lib/apt/periodic/update-success-stamp'],
    apply: [['env', 'DEBIAN_FRONTEND=noninteractive', 'apt-get', 'update'], ['env', 'DEBIAN_FRONTEND=noninteractive', 'apt-get', '-y', '-o', 'Dpkg::Options::=--force-confold', 'upgrade']],
  },
  dnf: {
    label: 'dnf', family: 'rhel', probe: ['test', '-x', '/usr/bin/dnf'], securityOnly: true,
    list: ['dnf', '-q', '--cacheonly', 'check-update'], security: ['dnf', '-q', '--cacheonly', 'updateinfo', 'list', 'security'], reboot: ['dnf', '-q', 'needs-restarting', '-r'], stamp: null,
    apply: [['dnf', '-y', 'upgrade']], applySecurity: [['dnf', '-y', 'upgrade', '--security']],
  },
  yum: {
    label: 'yum', family: 'rhel', probe: ['test', '-x', '/usr/bin/yum'], securityOnly: false,
    list: ['yum', '-q', 'check-update'], security: null, reboot: null, stamp: null, apply: [['yum', '-y', 'update']],
  },
  apk: {
    label: 'apk', family: 'alpine', probe: ['test', '-x', '/sbin/apk'], securityOnly: false,
    list: ['apk', 'version', '-l', '<'], security: null, reboot: null, stamp: null, apply: [['apk', 'update'], ['apk', 'upgrade']],
  },
  pacman: {
    label: 'pacman', family: 'arch', probe: ['test', '-x', '/usr/bin/pacman'], securityOnly: false,
    list: ['pacman', '-Qu'], security: null, reboot: null, stamp: null, apply: [['pacman', '-Syu', '--noconfirm']],
  },
  zypper: {
    label: 'zypper', family: 'suse', probe: ['test', '-x', '/usr/bin/zypper'], securityOnly: true,
    list: ['zypper', '--non-interactive', '--no-refresh', 'list-updates'], security: ['zypper', '--non-interactive', '--no-refresh', 'list-patches', '--category', 'security'], reboot: null, stamp: null,
    apply: [['zypper', '--non-interactive', 'refresh'], ['zypper', '--non-interactive', 'update']],
    applySecurity: [['zypper', '--non-interactive', 'refresh'], ['zypper', '--non-interactive', 'patch', '--category', 'security']],
  },
});

const orderFor = (family) => ({ debian: ['apt'], rhel: ['dnf', 'yum'], alpine: ['apk'], arch: ['pacman'], suse: ['zypper'] }[family] || []);

/** Commandes de lecture pour un gestionnaire (listées sans doublon). */
export function listingCommands(m) {
  const d = MANAGERS[m];
  return [d.list, d.security, d.reboot, d.stamp].filter(Boolean);
}
/** Commandes de test de présence des gestionnaires possibles pour une famille. */
export const probeCommands = (family) => orderFor(family).map((m) => MANAGERS[m].probe);

/** Choisit le gestionnaire : le premier de la famille dont le programme est présent (`present` = résultat du test -x, rc 0). */
export function pickManager(family, present) {
  for (const m of orderFor(family)) if (present(MANAGERS[m].probe)) return m;
  return null;
}

// --- Listes fermées -----------------------------------------------------------------------------------------------------------------

const READ_SET = new Set(Object.values(MANAGERS).flatMap((d) => [d.probe, d.list, d.security, d.reboot, d.stamp]).filter(Boolean).map(j));
const APPLY_SET = new Set(Object.values(MANAGERS).flatMap((d) => [...d.apply, ...(d.applySecurity || [])]).map(j));
/** Une commande de lecture est-elle dans la liste fermée ? (avec « sudo -n » devant, si besoin) */
export function isListing(argv) {
  const a = Array.isArray(argv) && argv[0] === 'sudo' && argv[1] === '-n' ? argv.slice(2) : argv;
  return Array.isArray(a) && READ_SET.has(j(a));
}
export function isApply(argv) {
  const a = Array.isArray(argv) && argv[0] === 'sudo' && argv[1] === '-n' ? argv.slice(2) : argv;
  return Array.isArray(a) && APPLY_SET.has(j(a));
}
export function assertListing(argv) { if (!isListing(argv)) throw new Error(`Commande de lecture refusée (mises à jour) : ${j(argv).slice(0, 120)}`); }
export function assertApply(argv) { if (!isApply(argv)) throw new Error(`Commande de mise à jour refusée : ${j(argv).slice(0, 120)}`); }

/** Plan d'application : liste d'étapes { label, argv }. `securityOnly` seulement si le gestionnaire sait le faire (sinon refusé par l'appelant). */
export function applyPlan(manager, { securityOnly = false } = {}) {
  const d = MANAGERS[manager];
  if (!d) throw new Error('Gestionnaire inconnu');
  if (securityOnly && !d.applySecurity) throw new Error(`${d.label} ne sait pas limiter la mise à jour aux correctifs de sécurité`);
  const steps = (securityOnly ? d.applySecurity : d.apply).map((argv, i, all) => ({ label: all.length > 1 && i === 0 ? 'actualiser la liste des paquets' : 'appliquer les mises à jour', argv }));
  for (const s of steps) assertApply(s.argv);
  return steps;
}

/**
 * Texte shell d'UNE étape d'application. `trap '' HUP PIPE` : si la connexion SSH tombe en plein milieu, la transaction du gestionnaire de paquets
 * CONTINUE (elle n'est pas tuée à moitié, ce qui laisserait dpkg/rpm dans un état incohérent). Le droit passe par `sudo -n` (jamais de mot de passe).
 */
export function stepScript(step, { root }) {
  assertApply(step.argv);
  const argv = root ? step.argv : ['sudo', '-n', ...step.argv];
  return `trap '' HUP PIPE; ${argv.map(q).join(' ')} 2>&1`;
}

// --- Analyse des sorties ------------------------------------------------------------------------------------------------------------

const MAX_PENDING = 500;
const NAME = /^[A-Za-z0-9][A-Za-z0-9+._:~-]{0,100}$/;
const VER = /^[A-Za-z0-9][A-Za-z0-9+._:~\-,]{0,60}$/;
const short = (s) => String(s || '').replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 100);

function parseApt(out) {
  const pending = [];
  for (const l of String(out || '').split('\n')) {
    const m = /^Inst (\S+) \[([^\]]*)\] \((\S+) ([^)]*)\)/.exec(l) || /^Inst (\S+) \((\S+) ([^)]*)\)/.exec(l);
    if (!m || !NAME.test(m[1])) continue;
    const hasOld = m.length === 5;
    const origin = hasOld ? m[4] : m[3];
    pending.push({ name: m[1], from: hasOld ? short(m[2]) : null, to: short(hasOld ? m[3] : m[2]), security: /-security|security\b/i.test(origin) });
  }
  return pending;
}

function parseColumns(out, { skip = [], nameAt = 0, verAt = 1 } = {}) {
  const pending = [];
  // Après « Obsoleting Packages », dnf liste autre chose : ce ne sont pas des mises à jour à appliquer.
  for (const l of String(out || '').split(/^Obsoleting Packages/m)[0].split('\n')) {
    const f = l.trim().split(/\s+/);
    if (f.length < 2 || !NAME.test(f[nameAt]) || !VER.test(f[verAt]) || skip.some((re) => re.test(l))) continue;
    pending.push({ name: f[nameAt].replace(/\.(x86_64|noarch|i686|aarch64|armv7hl|s390x|ppc64le)$/, ''), from: null, to: short(f[verAt]), security: false });
  }
  return pending;
}

const parseApk = (out) => String(out || '').split('\n').flatMap((l) => {
  const m = /^(\S+)-(\d\S*)\s+<\s+(\S+)\s*$/.exec(l.trim());
  return m && NAME.test(m[1]) ? [{ name: m[1], from: short(m[2]), to: short(m[3]), security: false }] : [];
});
const parsePacman = (out) => String(out || '').split('\n').flatMap((l) => {
  const m = /^(\S+) (\S+) -> (\S+)\s*$/.exec(l.trim());
  return m && NAME.test(m[1]) ? [{ name: m[1], from: short(m[2]), to: short(m[3]), security: false }] : [];
});
const parseZypper = (out) => String(out || '').split('\n').flatMap((l) => {
  const c = l.split('|').map((x) => x.trim());
  return c.length >= 5 && /^v$/.test(c[0]) && NAME.test(c[2]) ? [{ name: c[2], from: short(c[3]), to: short(c[4]), security: false }] : [];
});

/**
 * @param {string} manager
 * @param {(argv: string[]) => {out: string, rc: number|null, ran: boolean, denied?: boolean, missing?: boolean, truncated?: boolean}} r résultats des commandes de lecture
 * @returns {{manager: string, status: 'ok'|'unverifiable', reason?: string, detail: string, count: number, securityCount: number|null, rebootRequired: boolean|null, lastUpdate: number|null, pending: object[], truncated: boolean}}
 */
export function parseUpdates(manager, r) {
  const d = MANAGERS[manager];
  const base = { manager, count: 0, securityCount: null, rebootRequired: null, lastUpdate: null, pending: [], truncated: false };
  if (!d) return { ...base, status: 'unverifiable', reason: 'absent', detail: 'gestionnaire de paquets non reconnu' };
  const l = r(...d.list);
  // `check-update` (dnf, yum) rend 100 quand des mises à jour existent, 0 quand il n'y en a pas : les deux sont un succès.
  const okRc = (x) => x.ran && !x.truncated && (x.rc === 0 || ((manager === 'dnf' || manager === 'yum') && x.rc === 100));
  if (l.denied) return { ...base, status: 'unverifiable', reason: 'droits', detail: 'lecture des mises à jour impossible sans root (sudo -n)' };
  if (!okRc(l)) return { ...base, status: 'unverifiable', reason: l.missing ? 'absent' : 'illisible', detail: `${d.label} n'a pas répondu comme prévu (code ${l.rc ?? 'aucun'})` };
  let pending;
  switch (manager) {
    case 'apt': pending = parseApt(l.out); break;
    case 'dnf': case 'yum': pending = parseColumns(l.out, { skip: [/^Obsoleting/i, /^Security:/i, /^Last metadata/i, /^Error/i] }); break;
    case 'apk': pending = parseApk(l.out); break;
    case 'pacman': pending = parsePacman(l.out); break;
    default: pending = parseZypper(l.out);
  }
  const truncated = pending.length > MAX_PENDING;
  pending = pending.slice(0, MAX_PENDING);

  let securityCount = null;
  if (manager === 'apt') securityCount = pending.filter((p) => p.security).length;
  else if (d.security) {
    const s = r(...d.security);
    if (okRc(s)) {
      const names = new Set();
      for (const line of s.out.split('\n')) {
        const f = line.trim().split(/\s+/);
        if (manager === 'dnf' && f.length >= 3 && /\/Sec\./i.test(f[1])) names.add(f[2].replace(/-\d.*$/, ''));
        if (manager === 'zypper') { const c = line.split('|').map((x) => x.trim()); if (c.length >= 4 && NAME.test(c[1]) && /security/i.test(c.join(' '))) names.add(c[1]); }
      }
      securityCount = manager === 'zypper' ? names.size : 0;
      if (manager === 'dnf') { for (const p of pending) if ([...names].some((n) => p.name === n)) p.security = true; securityCount = pending.filter((p) => p.security).length; }
    }
  }
  let rebootRequired = null;
  if (d.reboot) {
    const x = r(...d.reboot);
    if (x.ran && !x.truncated) {
      if (manager === 'apt') rebootRequired = x.rc === 0 ? true : (x.rc === 1 ? false : null);
      else if (manager === 'dnf') rebootRequired = x.rc === 1 ? true : (x.rc === 0 ? false : null); // needs-restarting -r : 1 = redémarrage nécessaire
    }
  }
  let lastUpdate = null;
  if (d.stamp) {
    const x = r(...d.stamp);
    const t = Number.parseInt(String(x.out || '').trim(), 10);
    if (x.ran && x.rc === 0 && Number.isFinite(t) && t > 0 && t < 4_102_444_800) lastUpdate = t * 1000;
  }
  return { ...base, status: 'ok', detail: `${pending.length} mise(s) à jour en attente`, count: pending.length, securityCount, rebootRequired, lastUpdate, pending, truncated };
}

// --- Verrous et échecs --------------------------------------------------------------------------------------------------------------

const LOCKED = /(could not get lock|unable to acquire the dpkg frontend lock|dpkg frontend lock|waiting for process with pid|another app is currently holding the yum lock|already locked by|database is locked|unable to lock database|system management is locked by|packagekit|\/var\/lib\/dpkg\/lock|\/var\/lib\/apt\/lists\/lock|\/var\/cache\/apt\/archives\/lock|\/var\/run\/yum\.pid|\/lib\/apk\/db\/lock|db\.lck)/i;
const NETWORK = /(temporary failure resolving|could not resolve|failed to fetch|cannot find a valid baseurl|failed to download|connection timed out|network is unreachable|unable to connect|no route to host|failed retrieving file)/i;
const SPACE = /(no space left on device|not enough free space|insufficient space)/i;
const DPKG_BROKEN = /(dpkg was interrupted|dpkg --configure -a|you might want to run 'apt --fix-broken)/i;

/** Verdict d'une étape d'application, avec une explication en français et, pour un état douteux, la réparation à FAIRE À LA MAIN (jamais lancée par Corvus). */
export function classifyApply(text, rc) {
  const t = String(text || '').slice(-20_000);
  if (rc === 0) return { kind: 'ok', message: 'Étape terminée.' };
  if (LOCKED.test(t)) return { kind: 'locked', message: 'Un autre gestionnaire de paquets travaille déjà sur cet hôte (verrou dpkg/rpm/apk). Attendez qu\'il ait fini (mises à jour automatiques, autre session), puis relancez. Corvus ne force jamais un verrou.' };
  if (DPKG_BROKEN.test(t)) return { kind: 'broken', message: 'dpkg a été interrompu auparavant : l\'hôte est dans un état intermédiaire. Réparez-le À LA MAIN sur l\'hôte (sudo dpkg --configure -a, puis sudo apt-get -f install) avant de relancer.' };
  if (SPACE.test(t)) return { kind: 'space', message: 'Plus assez d\'espace disque pour appliquer les mises à jour. Libérez de la place puis relancez.' };
  if (NETWORK.test(t)) return { kind: 'network', message: 'Les dépôts de paquets sont injoignables depuis l\'hôte (réseau ou DNS). Vérifiez la connectivité de l\'hôte puis relancez.' };
  return { kind: 'failed', message: `Le gestionnaire de paquets a échoué (code ${rc ?? 'inconnu'}). Consultez la sortie ci-dessus.` };
}
