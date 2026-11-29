// Liste blanche STRICTE des commandes de lecture seule d'un contrôle de posture. Module PUR (aucune dépendance au serveur, ni à Node).
//
// Une commande de contrôle n'est JAMAIS un texte shell : c'est un tableau `argv` (['stat', '-c', '%a %U %G %n', '/etc/shadow']). Corvus met lui-même
// CHAQUE argument entre quotes POSIX : aucun opérateur de redirection, aucune substitution, aucun enchaînement, aucun glob ne peut donc exister, par
// construction. En plus, chaque argv est validé ici contre une liste blanche (programme, sous-commande, fichiers et unités connus) :
//   - au chargement du catalogue (checks.js refuse de démarrer si un contrôle n'y passe pas) ;
//   - à CHAQUE exécution (défense en profondeur : un argv modifié après coup serait refusé).
// Aucune commande qui modifie quoi que ce soit n'est dans cette liste : pas d'écriture, pas de `find -exec/-delete`, pas de `tee`, pas de `sed -i`…

const CONTROL = /[\u0000-\u001f\u007f]/;

/** Fichiers lisibles par `cat` (liste fermée : pas de chemin libre, donc pas de lecture arbitraire). */
export const READABLE_FILES = Object.freeze(new Set([
  '/etc/os-release', '/etc/passwd', '/etc/group', '/etc/login.defs', '/etc/ssh/sshd_config', '/etc/sudoers',
  '/etc/apt/apt.conf.d/20auto-upgrades', '/etc/dnf/automatic.conf', '/etc/security/pwquality.conf',
  '/proc/sys/kernel/randomize_va_space', '/sys/fs/selinux/enforce',
]));

/** Fichiers dont `stat` peut donner droits et propriétaire. */
export const STAT_FILES = Object.freeze(new Set([
  '/etc/passwd', '/etc/shadow', '/etc/group', '/etc/gshadow', '/etc/sudoers', '/etc/ssh/sshd_config', '/etc/crontab', '/etc/fstab', '/root',
]));
export const STAT_FORMATS = Object.freeze(new Set(['%a %U %G %n']));

/** Unités `systemctl is-active` / `is-enabled` (liste fermée). */
export const UNITS = Object.freeze(new Set([
  'ssh', 'sshd', 'ufw', 'firewalld', 'nftables', 'fail2ban', 'chrony', 'chronyd', 'systemd-timesyncd', 'ntp', 'ntpd', 'apparmor', 'auditd', 'rsyslog', 'systemd-journald',
  'unattended-upgrades', 'dnf-automatic.timer', 'dnf-automatic-install.timer', 'apt-daily-upgrade.timer', 'cron', 'crond',
  'telnet.socket', 'telnetd', 'rsh.socket', 'rlogin.socket', 'rexec.socket', 'tftp.socket', 'tftpd-hpa', 'vsftpd', 'avahi-daemon', 'cups', 'rpcbind', 'smbd', 'nmbd', 'nfs-server',
]));

export const SYSCTL_KEYS = Object.freeze(new Set([
  'kernel.randomize_va_space', 'net.ipv4.tcp_syncookies', 'net.ipv4.ip_forward', 'net.ipv4.conf.all.accept_redirects', 'net.ipv4.conf.all.rp_filter',
]));

export const TEST_FILES = Object.freeze(new Set([
  '/var/run/reboot-required', '/run/reboot-required', '/usr/sbin/ufw', '/usr/sbin/sshd', '/var/log/journal', '/usr/sbin/auditd', '/usr/bin/fail2ban-client',
]));

/** Commandes entièrement fixées (aucun paramètre libre). */
const EXACT = [
  ['id', '-u'], ['uname', '-r'], ['uname', '-m'], ['uname', '-s'], ['getenforce'],
  ['sshd', '-T'], ['/usr/sbin/sshd', '-T'],
  ['ss', '-tulnH'], ['ss', '-tulnpH'],
  ['ufw', 'status'], ['nft', 'list', 'ruleset'], ['iptables', '-S'], ['firewall-cmd', '--state'],
  ['systemctl', 'list-unit-files', '--state=enabled', '--type=service', '--no-legend', '--no-pager'],
  ['timedatectl', 'show', '--property=NTPSynchronized', '--property=NTP'],
  ['find', '/etc', '-xdev', '-maxdepth', '2', '-type', 'f', '-perm', '-0002'],
  // Les empreintes de mots de passe NE QUITTENT JAMAIS l'hôte : seul le NOM des comptes sans mot de passe est lu.
  ['awk', '-F:', '$2 == "" { print $1 }', '/etc/shadow'],
  ['true'],
].map((a) => JSON.stringify(a));
const EXACT_SET = new Set(EXACT);

const safe = (a) => typeof a === 'string' && a.length > 0 && a.length <= 400 && !CONTROL.test(a);

function plain(argv) {
  if (EXACT_SET.has(JSON.stringify(argv))) return null;
  const [bin, ...a] = argv;
  switch (bin) {
    case 'cat':
      return a.length === 1 && READABLE_FILES.has(a[0]) ? null : 'cat : fichier hors de la liste blanche';
    case 'stat':
      if (a[0] !== '-c' || !STAT_FORMATS.has(a[1])) return 'stat : format interdit';
      return a.length >= 3 && a.length <= 14 && a.slice(2).every((p) => STAT_FILES.has(p)) ? null : 'stat : fichier hors de la liste blanche';
    case 'systemctl':
      return a.length === 2 && (a[0] === 'is-active' || a[0] === 'is-enabled') && UNITS.has(a[1]) ? null : 'systemctl : sous-commande ou unité hors de la liste blanche';
    case 'sysctl':
      return a.length === 2 && a[0] === '-n' && SYSCTL_KEYS.has(a[1]) ? null : 'sysctl : clé hors de la liste blanche';
    case 'test':
      return a.length === 2 && ['-e', '-f', '-d', '-x'].includes(a[0]) && TEST_FILES.has(a[1]) ? null : 'test : chemin hors de la liste blanche';
    default:
      return `programme « ${String(bin).slice(0, 40)} » hors de la liste blanche`;
  }
}

/**
 * Valide un argv de contrôle.
 * @param {string[]} argv
 * @returns {{ ok: true, needsRoot: boolean } | { ok: false, reason: string }}
 */
export function validateArgv(argv) {
  if (!Array.isArray(argv) || argv.length === 0 || argv.length > 20) return { ok: false, reason: 'argv : tableau non vide attendu' };
  if (!argv.every(safe)) return { ok: false, reason: 'argv : arguments texte sans caractère de contrôle attendus' };
  let inner = argv;
  let needsRoot = false;
  if (argv[0] === 'sudo') {
    // « sudo -n » SEULEMENT (jamais de mot de passe : -n échoue au lieu d'en demander un) ; une seule commande derrière, elle aussi validée.
    if (argv[1] !== '-n' || argv.length < 3 || argv[2] === 'sudo') return { ok: false, reason: 'sudo : « sudo -n <commande validée> » uniquement' };
    inner = argv.slice(2);
    needsRoot = true;
  }
  const why = plain(inner);
  return why ? { ok: false, reason: why } : { ok: true, needsRoot };
}

export function assertReadOnly(argv) {
  const v = validateArgv(argv);
  if (!v.ok) throw new Error(`Commande de contrôle refusée (${v.reason}) : ${JSON.stringify(argv).slice(0, 120)}`);
  return v;
}

/** Quotes simples POSIX. */
export function q(value) {
  const s = String(value);
  if (s.includes('\u0000')) throw new Error('NUL interdit');
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

/** Texte shell d'un argv VALIDÉ : chaque argument entre quotes, rien d'autre. */
export function shellOf(argv) {
  assertReadOnly(argv);
  return argv.map(q).join(' ');
}
