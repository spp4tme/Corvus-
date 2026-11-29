// Contrôles de posture : CHAQUE contrôle du catalogue est essayé sur une sortie conforme, non conforme, illisible ET « non vérifiable » (sans droit, ou
// commande absente). Les sorties sont écrites à la main d'après la documentation des outils : ce ne sont pas des relevés de machines réelles.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { CHECKS, checkById, parsePasswd, parseSshdT, parseSshdConfig } from '../server/lib/posture/checks.js';
import { accessor, withFlags, STATUS } from '../server/lib/posture/engine.js';
import { K } from './helpers/posture-host.js';

const SSHD_T = ['sudo', '-n', 'sshd', '-T'];
const CFG = ['cat', '/etc/ssh/sshd_config'];
const PASSWD = ['cat', '/etc/passwd'];
const AWK = ['sudo', '-n', 'awk', '-F:', '$2 == "" { print $1 }', '/etc/shadow'];
const SUDOERS = ['sudo', '-n', 'cat', '/etc/sudoers'];
const UFW = ['sudo', '-n', 'ufw', 'status'];
const NFT = ['sudo', '-n', 'nft', 'list', 'ruleset'];
const IPT = ['sudo', '-n', 'iptables', '-S'];
const SS = ['ss', '-tulnH'];
const STAT = ['stat', '-c', '%a %U %G %n', '/etc/passwd', '/etc/shadow', '/etc/group', '/etc/gshadow', '/etc/sudoers'];
const STAT_SSHD = ['stat', '-c', '%a %U %G %n', '/etc/ssh/sshd_config'];
const FIND = ['find', '/etc', '-xdev', '-maxdepth', '2', '-type', 'f', '-perm', '-0002'];
const LOGIN = ['cat', '/etc/login.defs'];
const AUTOUP = ['cat', '/etc/apt/apt.conf.d/20auto-upgrades'];
const REBOOT = ['test', '-e', '/var/run/reboot-required'];
const TD = ['timedatectl', 'show', '--property=NTPSynchronized', '--property=NTP'];
const act = (u) => ['systemctl', 'is-active', u];
const ena = (u) => ['systemctl', 'is-enabled', u];
const ASLR = ['cat', '/proc/sys/kernel/randomize_va_space'];
const sysctl = (k) => ['sysctl', '-n', k];

/** Entrée [argv, sortie, code] ; sortie `null` = commande NON lancée faute de droits. */
function host(entries) {
  const m = new Map();
  for (const [argv, out, rc = 0] of entries) {
    m.set(K(argv), out === null ? withFlags({ out: '', rc: null, ran: false, denied: true, truncated: false }) : withFlags({ out, rc, ran: true, truncated: false }));
  }
  return accessor(m);
}
const run = (id, entries, ctx = {}) => checkById(id).analyze({ r: host(entries), ctx: { system: 'Linux', root: false, sudo: true, os: { family: 'debian' }, ...ctx } });
const LIVE = ['active\n', 0];
const DEAD = ['inactive\n', 3];
const NOCMD = ['', 127];
const DENIED = ['x: Permission denied\n', 1];
const ODD = ['sortie sans rapport\n', 2];

const PASSWD_OK = 'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\nsync:x:4:65534::/bin:/bin/sync\nalice:x:1000:1000::/home/alice:/bin/bash\n';
const SS_OK = 'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\ntcp LISTEN 0 5 127.0.0.1:5432 0.0.0.0:*\nudp UNCONN 0 0 [::1]:323 [::]:*\n';
const STAT_OK = '644 root root /etc/passwd\n640 root shadow /etc/shadow\n644 root root /etc/group\n640 root shadow /etc/gshadow\n440 root root /etc/sudoers\n';
const sshCase = (key, good, bad) => ({
  pass: [[SSHD_T, `port 22\n${key} ${good}\n`]],
  fail: [[SSHD_T, `${key} ${bad}\n`]],
  bad: [[SSHD_T, 'port 22\n'], [CFG, 'sortie illisible\n', 2]],
  unv: [[SSHD_T, null], [CFG, 'Include /etc/ssh/sshd_config.d/*.conf\n']],
});
const allDead = (units) => units.map((u) => [act(u), ...DEAD]);
const noSystemd = (units) => units.map((u) => [act(u), ...NOCMD]);

// pass / fail / bad (sortie illisible) / unv (non vérifiable : sans droit, ou commande absente)
const CASES = {
  'ssh.root-login': sshCase('permitrootlogin', 'no', 'yes'),
  'ssh.password-auth': sshCase('passwordauthentication', 'no', 'yes'),
  'ssh.empty-passwords': sshCase('permitemptypasswords', 'no', 'yes'),
  'ssh.x11-forwarding': sshCase('x11forwarding', 'no', 'yes'),
  'ssh.max-auth-tries': { ...sshCase('maxauthtries', '4', '10'), bad: [[SSHD_T, 'maxauthtries abc\n']] },
  'ssh.weak-crypto': {
    pass: [[SSHD_T, 'ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com\nmacs hmac-sha2-512-etm@openssh.com\nkexalgorithms curve25519-sha256\n']],
    fail: [[SSHD_T, 'ciphers 3des-cbc,aes256-ctr\nmacs hmac-md5\nkexalgorithms curve25519-sha256,diffie-hellman-group1-sha1\n']],
    bad: [[SSHD_T, 'port 22\n']],
    unv: [[SSHD_T, null]],
  },
  'acct.uid0': { pass: [[PASSWD, PASSWD_OK]], fail: [[PASSWD, `${PASSWD_OK}toor:x:0:0::/root:/bin/sh\n`]], bad: [[PASSWD, 'rien d\'exploitable\n']], unv: [[PASSWD, ...DENIED]] },
  'acct.empty-password': { pass: [[AWK, '']], fail: [[AWK, 'guest\ntest\n']], bad: [[AWK, 'x', 2]], unv: [[AWK, null]] },
  'acct.system-shell': { pass: [[PASSWD, PASSWD_OK]], fail: [[PASSWD, `${PASSWD_OK}postgres:x:110:116::/var/lib/postgresql:/bin/bash\n`]], bad: [[PASSWD, '???\n']], unv: [[PASSWD, ...DENIED]] },
  'acct.duplicate-uid': { pass: [[PASSWD, PASSWD_OK]], fail: [[PASSWD, `${PASSWD_OK}bob:x:1000:1000::/home/bob:/bin/bash\n`]], bad: [[PASSWD, '???\n']], unv: [[PASSWD, ...DENIED]] },
  'acct.pass-max-days': { pass: [[LOGIN, '# c\nPASS_MAX_DAYS\t90\n']], fail: [[LOGIN, 'PASS_MAX_DAYS\t99999\n']], bad: [[LOGIN, 'x', 2]], unv: [[LOGIN, ...DENIED]] },
  'sudo.nopasswd': { pass: [[SUDOERS, 'root ALL=(ALL:ALL) ALL\n# alice NOPASSWD: ALL\n']], fail: [[SUDOERS, 'alice ALL=(ALL) NOPASSWD: ALL\n']], bad: [[SUDOERS, 'x', 2]], unv: [[SUDOERS, null]] },
  'fw.active': {
    pass: [[act('ufw'), ...LIVE]],
    fail: [[act('ufw'), ...DEAD], [act('firewalld'), ...DEAD], [act('nftables'), ...DEAD], [UFW, 'Status: inactive\n'], [NFT, ''], [IPT, '-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n']],
    bad: [[act('ufw'), ...DEAD], [UFW, '?', 2], [NFT, '?', 2], [IPT, '?', 2]],
    unv: [[act('ufw'), ...DEAD], [act('firewalld'), ...DEAD], [UFW, null], [NFT, null], [IPT, null]],
  },
  'svc.legacy': {
    pass: allDead(['telnet.socket', 'telnetd', 'rsh.socket', 'rlogin.socket', 'rexec.socket', 'tftp.socket', 'tftpd-hpa', 'vsftpd']),
    fail: [[act('telnet.socket'), ...LIVE], ...allDead(['telnetd'])],
    bad: noSystemd(['telnet.socket', 'telnetd', 'rsh.socket', 'rlogin.socket', 'rexec.socket', 'tftp.socket', 'tftpd-hpa', 'vsftpd']),
    unv: noSystemd(['telnet.socket', 'telnetd', 'rsh.socket', 'rlogin.socket', 'rexec.socket', 'tftp.socket', 'tftpd-hpa', 'vsftpd']),
  },
  'svc.exposed': { pass: [[SS, SS_OK]], fail: [[SS, 'tcp LISTEN 0 128 0.0.0.0:6379 0.0.0.0:*\n']], bad: [[SS, 'gibberish line\n']], unv: [[SS, ...NOCMD]] },
  'svc.unneeded': { pass: allDead(['avahi-daemon', 'cups', 'rpcbind']), fail: [[act('avahi-daemon'), ...LIVE], ...allDead(['cups', 'rpcbind'])], bad: noSystemd(['avahi-daemon', 'cups', 'rpcbind']), unv: noSystemd(['avahi-daemon', 'cups', 'rpcbind']) },
  'perm.sensitive-files': { pass: [[STAT, STAT_OK]], fail: [[STAT, STAT_OK.replace('640 root shadow /etc/shadow', '644 root shadow /etc/shadow')]], bad: [[STAT, 'stat: cannot stat\n', 1]], unv: [[STAT, ...DENIED]] },
  'perm.sshd-config': { pass: [[STAT_SSHD, '600 root root /etc/ssh/sshd_config\n']], fail: [[STAT_SSHD, '666 root root /etc/ssh/sshd_config\n']], bad: [[STAT_SSHD, '???\n']], unv: [[STAT_SSHD, 'stat: cannot stat: No such file or directory\n', 1]] },
  'perm.world-writable': { pass: [[FIND, '']], fail: [[FIND, '/etc/cron.d/oops\n']], bad: [[FIND, 'find: ?', 2]], unv: [[FIND, ...NOCMD]] },
  'upd.automatic': {
    pass: [[AUTOUP, 'APT::Periodic::Unattended-Upgrade "1";\n']], fail: [[AUTOUP, 'APT::Periodic::Unattended-Upgrade "0";\n']], bad: [[AUTOUP, 'x', 2]], unv: [[AUTOUP, ...DENIED]],
  },
  'upd.reboot-required': { pass: [[REBOOT, '', 1]], fail: [[REBOOT, '', 0]], bad: [[REBOOT, '', 7]], unv: [[REBOOT, null]] },
  'time.sync': {
    pass: [[TD, 'NTP=yes\nNTPSynchronized=yes\n']],
    fail: [[TD, 'NTP=no\nNTPSynchronized=no\n'], ...allDead(['chrony', 'chronyd', 'ntp', 'ntpd', 'systemd-timesyncd'])],
    bad: [[TD, 'x', 2], ...noSystemd(['chrony'])],
    unv: [[TD, ...NOCMD], ...noSystemd(['chrony'])],
  },
  'log.persistent': { pass: [[act('rsyslog'), ...LIVE]], fail: [[act('rsyslog'), ...DEAD], [['test', '-d', '/var/log/journal'], '', 1]], bad: noSystemd(['rsyslog']), unv: noSystemd(['rsyslog']) },
  'log.auditd': { pass: [[act('auditd'), ...LIVE]], fail: [[act('auditd'), ...DEAD]], bad: noSystemd(['auditd']), unv: noSystemd(['auditd']) },
  'kern.aslr': { pass: [[ASLR, '2\n']], fail: [[ASLR, '0\n']], bad: [[ASLR, 'abc\n']], unv: [[ASLR, ...DENIED]] },
  'kern.syncookies': { pass: [[sysctl('net.ipv4.tcp_syncookies'), '1\n']], fail: [[sysctl('net.ipv4.tcp_syncookies'), '0\n']], bad: [[sysctl('net.ipv4.tcp_syncookies'), 'x', 2]], unv: [[sysctl('net.ipv4.tcp_syncookies'), ...NOCMD]] },
  'kern.redirects': { pass: [[sysctl('net.ipv4.conf.all.accept_redirects'), '0\n']], fail: [[sysctl('net.ipv4.conf.all.accept_redirects'), '1\n']], bad: [[sysctl('net.ipv4.conf.all.accept_redirects'), 'x', 2]], unv: [[sysctl('net.ipv4.conf.all.accept_redirects'), ...NOCMD]] },
  'mac.enforced': { pass: [[act('apparmor'), ...LIVE]], fail: [[act('apparmor'), ...DEAD], [['getenforce'], 'Disabled\n']], bad: [[act('apparmor'), ...NOCMD], [['getenforce'], ...NOCMD]], unv: [[act('apparmor'), ...NOCMD], [['getenforce'], ...NOCMD]] },
  'brute.protection': { pass: [[act('fail2ban'), ...LIVE]], fail: [[act('fail2ban'), ...DEAD]], bad: noSystemd(['fail2ban']), unv: noSystemd(['fail2ban']) },
};

describe('chaque contrôle : conforme, non conforme, illisible, non vérifiable', () => {
  test('le catalogue est couvert en entier (aucun contrôle sans scénarios)', () => {
    assert.deepEqual(Object.keys(CASES).sort(), CHECKS.map((c) => c.id).sort());
    assert.ok(CHECKS.length >= 25 && CHECKS.length <= 40, `${CHECKS.length} contrôles : « une trentaine bien faits »`);
    for (const c of CHECKS) {
      assert.ok(c.title && c.why && c.how, `${c.id} : titre / pourquoi / comment corriger`);
      assert.ok(['critical', 'high', 'medium', 'low'].includes(c.severity));
      assert.match(c.id, /^[a-z]+\.[a-z0-9-]+$/);
    }
  });

  for (const c of CHECKS) {
    const sc = CASES[c.id];
    if (!sc) continue;
    test(`${c.id}`, () => {
      const p = run(c.id, sc.pass);
      assert.equal(p.status, STATUS.PASS, `conforme : ${JSON.stringify(p)}`);
      const f = run(c.id, sc.fail);
      assert.equal(f.status, STATUS.FAIL, `non conforme : ${JSON.stringify(f)}`);
      assert.ok(f.detail, 'un échec s\'explique');
      const b = run(c.id, sc.bad);
      assert.equal(b.status, STATUS.UNVERIFIABLE, `illisible → non vérifiable, jamais conforme ni échec : ${JSON.stringify(b)}`);
      assert.ok(['illisible', 'absent', 'droits', 'erreur'].includes(b.reason), `raison : ${b.reason}`);
      const u = run(c.id, sc.unv);
      assert.equal(u.status, STATUS.UNVERIFIABLE, `non vérifiable : ${JSON.stringify(u)}`);
      assert.ok(u.reason && u.detail, 'la raison est donnée');
    });
  }
});

describe('cas limites des analyses', () => {
  test('SSH : la PREMIÈRE valeur gagne, « Match » est ignoré, « Include » rend incertain sauf si la valeur est avant', () => {
    const v = (cfg, id = 'ssh.root-login') => run(id, [[SSHD_T, null], [CFG, cfg]]);
    assert.equal(v('PermitRootLogin no\nPermitRootLogin yes\n').status, STATUS.PASS, 'première occurrence');
    assert.equal(v('PermitRootLogin yes\nPermitRootLogin no\n').status, STATUS.FAIL);
    assert.equal(v('# PermitRootLogin yes\n').status, STATUS.PASS, 'commentaire ignoré : défaut prohibit-password');
    assert.equal(v('Match User bob\n  PermitRootLogin yes\n').status, STATUS.PASS, 'réglage conditionnel : pas la valeur globale');
    assert.equal(v('PermitRootLogin no\nInclude /etc/ssh/sshd_config.d/*.conf\n').status, STATUS.PASS, 'valeur avant l\'Include : définitive');
    assert.equal(v('Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n').status, STATUS.UNVERIFIABLE, 'valeur après l\'Include : un fichier inclus a pu décider avant');
    assert.equal(v('Include /etc/ssh/sshd_config.d/*.conf\n').status, STATUS.UNVERIFIABLE);
    assert.equal(v('permitrootlogin=yes\n').status, STATUS.FAIL, 'forme « clé=valeur » et casse');
    assert.equal(v('PermitRootLogin "no"\n').status, STATUS.PASS, 'valeur entre guillemets');
    assert.equal(v('PermitRootLogin without-password\n').status, STATUS.PASS);
    assert.equal(v('PermitRootLogin forced-commands-only\n').status, STATUS.PASS);
    assert.equal(v('PermitRootLogin YES\n').status, STATUS.FAIL, 'la casse de la valeur ne trompe pas');
    assert.equal(v('PasswordAuthentication yes\n', 'ssh.password-auth').status, STATUS.FAIL);
    assert.equal(v('', 'ssh.password-auth').status, STATUS.FAIL, 'défaut d\'OpenSSH : mots de passe acceptés');
    assert.equal(v('', 'ssh.empty-passwords').status, STATUS.PASS, 'défaut d\'OpenSSH : mots de passe vides refusés');
  });

  test('la configuration EFFECTIVE (sshd -T) l\'emporte sur le fichier', () => {
    const r = run('ssh.root-login', [[SSHD_T, 'permitrootlogin yes\n'], [CFG, 'PermitRootLogin no\n']]);
    assert.equal(r.status, STATUS.FAIL);
    assert.match(r.evidence.join(' '), /effective/);
  });

  test('comptes : lignes illisibles ignorées, doublons d\'UID (y compris 0), évidence limitée aux noms', () => {
    assert.deepEqual(parsePasswd('# c\nbad line\nroot:x:0:0::/root:/bin/sh\nx:y:notnum:0::/:/bin/sh\n').map((u) => u.name), ['root']);
    const r = run('acct.duplicate-uid', [[PASSWD, 'a:x:5:5::/:/bin/sh\nb:x:5:5::/:/bin/sh\nc:x:6:6::/:/bin/sh\n']]);
    assert.equal(r.status, STATUS.FAIL);
    assert.deepEqual(r.evidence, ['UID 5 : a, b']);
    // un compte système avec un shell est signalé, pas root ni les comptes ordinaires, pas sync/shutdown/halt
    const s = run('acct.system-shell', [[PASSWD, 'root:x:0:0::/root:/bin/bash\nsync:x:4:0::/bin:/bin/sync\nshutdown:x:6:0::/sbin:/sbin/shutdown\ndb:x:120:120::/var/db:/bin/bash\nu:x:1000:1000::/home/u:/bin/bash\n']]);
    assert.deepEqual(s.evidence, ['db (/bin/bash)']);
  });

  test('empreintes de mots de passe : jamais dans le verdict, même si la commande en rendait', () => {
    const r = run('acct.empty-password', [[AWK, 'guest\n$6$sel$abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH\n']]);
    assert.equal(r.status, STATUS.FAIL);
    // l'analyse met ces lignes dans `evidence` : c'est le moteur (clean) qui les masque avant tout stockage
    assert.equal(r.evidence.length, 2);
  });

  test('pare-feu : ufw actif sans root, règles nftables / iptables avec root, aucun pare-feu = échec seulement si on a pu tout lire', () => {
    assert.equal(run('fw.active', [[act('firewalld'), ...LIVE]]).status, STATUS.PASS);
    assert.equal(run('fw.active', [[act('ufw'), ...DEAD], [UFW, 'Status: active\n']]).status, STATUS.PASS);
    assert.equal(run('fw.active', [[act('ufw'), ...DEAD], [UFW, ...NOCMD], [NFT, 'table inet filter {\n chain input {\n type filter hook input priority 0; policy drop;\n }\n}\n'], [IPT, ...NOCMD]]).status, STATUS.PASS);
    assert.equal(run('fw.active', [[act('ufw'), ...DEAD], [UFW, ...NOCMD], [NFT, ...NOCMD], [IPT, '-P INPUT DROP\n']]).status, STATUS.PASS);
    assert.equal(run('fw.active', [[act('ufw'), ...DEAD], [UFW, ...NOCMD], [NFT, ...NOCMD], [IPT, ...NOCMD]]).status, STATUS.FAIL, 'aucun outil installé et rien d\'actif : pas de pare-feu');
    assert.equal(run('fw.active', [[act('ufw'), ...DEAD], [UFW, null], [NFT, null], [IPT, null]]).status, STATUS.UNVERIFIABLE, 'sans droit : on ne conclut PAS à l\'absence de pare-feu');
  });

  test('ports exposés : boucle locale, formats ss variés, ports sensibles seulement', () => {
    const ss = (t) => run('svc.exposed', [[SS, t]]);
    assert.equal(ss('tcp LISTEN 0 128 [::]:22 [::]:*\ntcp LISTEN 0 128 *:80 *:*\n').status, STATUS.PASS);
    assert.equal(ss('tcp LISTEN 0 128 [::]:3306 [::]:*\n').status, STATUS.FAIL);
    assert.equal(ss('tcp LISTEN 0 128 127.0.0.1:3306 0.0.0.0:*\ntcp LISTEN 0 128 [::1]:5432 [::]:*\n').status, STATUS.PASS, 'sur la boucle locale : acceptable');
    assert.equal(ss('udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*\n').status, STATUS.PASS);
    assert.equal(ss('tcp LISTEN 0 128 100.64.0.1:6379 0.0.0.0:*\n').status, STATUS.FAIL, 'une adresse Tailscale n\'est pas la boucle locale');
    assert.equal(ss('').status, STATUS.PASS, 'rien à l\'écoute');
    assert.match(ss('tcp LISTEN 0 128 0.0.0.0:6379 0.0.0.0:*\n').evidence[0], /Redis/);
  });

  test('droits des fichiers : mode, propriétaire, fichiers absents (Alpine sans gshadow)', () => {
    const s = (t) => run('perm.sensitive-files', [[STAT, t]]);
    assert.equal(s('644 root root /etc/passwd\n640 root root /etc/shadow\n').status, STATUS.PASS, 'fichiers absents ignorés');
    assert.equal(s('600 root root /etc/shadow\n').status, STATUS.PASS, 'plus strict que prévu : conforme');
    assert.equal(s('666 root root /etc/passwd\n').status, STATUS.FAIL);
    assert.equal(s('644 alice alice /etc/passwd\n').status, STATUS.FAIL, 'propriétaire');
    assert.equal(s('777 root root /etc/sudoers\n').status, STATUS.FAIL);
    assert.equal(s('stat: cannot stat\n').status, STATUS.UNVERIFIABLE);
    assert.equal(s('644 root root /tmp/autre\n').status, STATUS.UNVERIFIABLE, 'un fichier hors liste n\'est jamais pris en compte');
  });

  test('mises à jour automatiques et redémarrage : propres à chaque famille, « non applicable » sinon', () => {
    for (const fam of ['arch', 'alpine', 'suse', 'unknown']) {
      assert.equal(run('upd.automatic', [], { os: { family: fam } }).status, STATUS.NA, fam);
      assert.equal(run('upd.reboot-required', [], { os: { family: fam } }).status, STATUS.NA, fam);
    }
    assert.equal(run('upd.automatic', [[ena('dnf-automatic.timer'), 'enabled\n']], { os: { family: 'rhel' } }).status, STATUS.PASS);
    assert.equal(run('upd.automatic', [[ena('dnf-automatic.timer'), 'disabled\n', 1], [ena('dnf-automatic-install.timer'), 'disabled\n', 1]], { os: { family: 'rhel' } }).status, STATUS.FAIL);
    assert.equal(run('upd.automatic', [[AUTOUP, 'cat: /etc/apt/apt.conf.d/20auto-upgrades: No such file or directory\n', 1]], { os: { family: 'debian' } }).status, STATUS.FAIL, 'fichier absent : non configuré');
  });

  test('analyse de /etc/login.defs et du noyau : valeurs limites', () => {
    assert.equal(run('acct.pass-max-days', [[LOGIN, 'PASS_MAX_DAYS 365\n']]).status, STATUS.PASS);
    assert.equal(run('acct.pass-max-days', [[LOGIN, 'PASS_MAX_DAYS 366\n']]).status, STATUS.FAIL);
    assert.equal(run('acct.pass-max-days', [[LOGIN, '# PASS_MAX_DAYS 10\n']]).status, STATUS.FAIL, 'seulement un commentaire : non défini');
    assert.equal(run('kern.aslr', [[ASLR, '1\n']]).status, STATUS.FAIL);
    assert.equal(run('ssh.max-auth-tries', [[SSHD_T, 'maxauthtries 6\n']]).status, STATUS.PASS);
    assert.equal(run('ssh.max-auth-tries', [[SSHD_T, 'maxauthtries 7\n']]).status, STATUS.FAIL);
  });

  test('analyseurs de texte : sshd -T et sshd_config', () => {
    assert.equal(parseSshdT('Port 22\nPermitRootLogin no\nCiphers a,b\n').get('permitrootlogin'), 'no');
    assert.equal(parseSshdT('rien\n\n\n').size, 0);
    const c = parseSshdConfig('Port 2222\nMatch Address 10.0.0.0/8\n  PasswordAuthentication yes\n');
    assert.equal(c.values.get('port').value, '2222');
    assert.equal(c.values.has('passwordauthentication'), false);
  });

  test('un analyseur ne plante jamais sur une sortie hostile (très longue, binaire, caractères de contrôle)', () => {
    const hostile = ['x'.repeat(200_000), '\u0000\u0001\u0002'.repeat(1000), '\r\n'.repeat(5000), '$(id)`id`;rm -rf /', '😀'.repeat(5000), 'a:b:c:d:e:f:g:h\n'.repeat(5000)];
    for (const c of CHECKS) {
      for (const out of hostile) {
        const entries = c.commands.map((argv) => [argv, out, 0]);
        let v;
        assert.doesNotThrow(() => { v = c.analyze({ r: host(entries), ctx: { system: 'Linux', root: false, sudo: true, os: { family: 'debian' } } }); }, c.id);
        assert.ok(Object.values(STATUS).includes(v.status), `${c.id} : ${v.status}`);
      }
    }
  });
});
