// Hôte SIMULÉ pour les contrôles de posture : un `exec` qui lit le script produit par le moteur, retrouve chaque commande (argv) entre ses marqueurs et
// répond avec une sortie fixée. Il exerce donc le VRAI moteur (construction du script, marqueurs à nonce, découpage, drapeaux, analyses) sans shell.
//
// HONNÊTETÉ : ce sont des sorties écrites à la main d'après la documentation des distributions, pas des relevés de vraies machines.
export const K = (argv) => JSON.stringify(argv);

/** Découpe « 'a' 'b c' 'l'\''x' » en tableau (inverse de shellOf). */
export function parseQuoted(cmd) {
  const out = [];
  const re = /'((?:[^']|'\\'')*)'/g;
  let m;
  while ((m = re.exec(cmd)) !== null) out.push(m[1].replace(/'\\''/g, "'"));
  return out;
}

/**
 * @param {Record<string, [string, number?]>} files  clé = JSON de l'argv (avec « sudo -n » si le contrôle l'utilise) → [sortie, code]
 * @param {{uid?: number, sudo?: boolean, system?: string, kernel?: string, osRelease?: string}} [o]
 */
export function fakeHost(files, { uid = 1000, sudo = false, system = 'Linux', kernel = '6.1.0-test', osRelease = 'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12"\n' } = {}) {
  const base = {
    [K(['uname', '-s'])]: [`${system}\n`, 0], [K(['uname', '-r'])]: [`${kernel}\n`, 0], [K(['id', '-u'])]: [`${uid}\n`, 0],
    [K(['sudo', '-n', 'true'])]: sudo ? ['', 0] : ['sudo: a password is required\n', 1], [K(['cat', '/etc/os-release'])]: [osRelease, 0],
  };
  const table = { ...base, ...files };
  const log = [];
  const exec = async (script) => {
    const lines = script.split('\n');
    let out = '';
    for (let i = 0; i < lines.length; i++) {
      const b = /^printf '\\n<<CV:([0-9a-f]+):(\d+):B>>\\n'$/.exec(lines[i]);
      if (!b) continue;
      const argv = parseQuoted(lines[i + 1].replace(/ 2>&1$/, ''));
      log.push(argv);
      const hit = table[K(argv)] ?? table[K(['sudo', '-n', ...argv])] ?? [`${argv[0]}: command not found\n`, 127];
      out += `\n<<CV:${b[1]}:${b[2]}:B>>\n${hit[0]}\n<<CV:${b[1]}:${b[2]}:E:${hit[1] ?? 0}>>\n`;
    }
    return { code: 0, stdout: Buffer.from(out), stderr: '', truncated: false };
  };
  exec.log = log;
  return exec;
}

export const PASSWD_GOOD = 'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nsys:x:3:3:sys:/dev:/usr/sbin/nologin\nsync:x:4:65534:sync:/bin:/bin/sync\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n';
export const SSHD_T_GOOD = 'port 22\npermitrootlogin prohibit-password\npasswordauthentication no\npermitemptypasswords no\nx11forwarding no\nmaxauthtries 4\nciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com\nmacs hmac-sha2-512-etm@openssh.com\nkexalgorithms curve25519-sha256\n';
export const SS_GOOD = 'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\ntcp LISTEN 0 128 [::]:22 [::]:*\ntcp LISTEN 0 5 127.0.0.1:631 0.0.0.0:*\nudp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*\n';
export const INACTIVE = ['inactive\n', 3];
export const ACTIVE = ['active\n', 0];
export const NOTFOUND = (bin) => [`${bin}: command not found\n`, 127];

/** Un hôte Debian « bien réglé » : tout ce que Corvus vérifie y est conforme (utile de base pour les variantes). */
export function debianGood() {
  const f = {
    [K(['sudo', '-n', 'sshd', '-T'])]: [SSHD_T_GOOD, 0],
    [K(['cat', '/etc/ssh/sshd_config'])]: ['PermitRootLogin no\nPasswordAuthentication no\n', 0],
    [K(['cat', '/etc/passwd'])]: [PASSWD_GOOD, 0],
    [K(['sudo', '-n', 'awk', '-F:', '$2 == "" { print $1 }', '/etc/shadow'])]: ['', 0],
    [K(['cat', '/etc/login.defs'])]: ['PASS_MAX_DAYS\t90\n', 0],
    [K(['sudo', '-n', 'cat', '/etc/sudoers'])]: ['root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n', 0],
    [K(['systemctl', 'is-active', 'ufw'])]: ACTIVE,
    [K(['ss', '-tulnH'])]: [SS_GOOD, 0],
    [K(['stat', '-c', '%a %U %G %n', '/etc/passwd', '/etc/shadow', '/etc/group', '/etc/gshadow', '/etc/sudoers'])]: ['644 root root /etc/passwd\n640 root shadow /etc/shadow\n644 root root /etc/group\n640 root shadow /etc/gshadow\n440 root root /etc/sudoers\n', 0],
    [K(['stat', '-c', '%a %U %G %n', '/etc/ssh/sshd_config'])]: ['600 root root /etc/ssh/sshd_config\n', 0],
    [K(['find', '/etc', '-xdev', '-maxdepth', '2', '-type', 'f', '-perm', '-0002'])]: ['', 0],
    [K(['cat', '/etc/apt/apt.conf.d/20auto-upgrades'])]: ['APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n', 0],
    [K(['test', '-e', '/var/run/reboot-required'])]: ['', 1],
    [K(['timedatectl', 'show', '--property=NTPSynchronized', '--property=NTP'])]: ['NTP=yes\nNTPSynchronized=yes\n', 0],
    [K(['systemctl', 'is-active', 'rsyslog'])]: ACTIVE,
    [K(['systemctl', 'is-active', 'auditd'])]: ACTIVE,
    [K(['cat', '/proc/sys/kernel/randomize_va_space'])]: ['2\n', 0],
    [K(['sysctl', '-n', 'net.ipv4.tcp_syncookies'])]: ['1\n', 0],
    [K(['sysctl', '-n', 'net.ipv4.conf.all.accept_redirects'])]: ['0\n', 0],
    [K(['systemctl', 'is-active', 'apparmor'])]: ACTIVE,
    [K(['systemctl', 'is-active', 'fail2ban'])]: ACTIVE,
  };
  for (const u of ['telnet.socket', 'telnetd', 'rsh.socket', 'rlogin.socket', 'rexec.socket', 'tftp.socket', 'tftpd-hpa', 'vsftpd', 'avahi-daemon', 'cups', 'rpcbind', 'firewalld', 'nftables']) f[K(['systemctl', 'is-active', u])] = INACTIVE;
  return f;
}
