// Contrôles de posture : la liste blanche de LECTURE SEULE (server/lib/posture/readonly.js). C'est la garantie centrale du jalon : un contrôle ne peut
// jamais modifier l'hôte. On essaie donc de glisser une commande modifiante par tous les chemins imaginables.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { validateArgv, assertReadOnly, shellOf, q, READABLE_FILES, STAT_FILES, UNITS, SYSCTL_KEYS } from '../server/lib/posture/readonly.js';
import { CHECKS } from '../server/lib/posture/checks.js';
import { PROBE_COMMANDS } from '../server/lib/posture/engine.js';
import { findBash } from './helpers/fake-sshd.js';

const ok = (argv) => assert.equal(validateArgv(argv).ok, true, JSON.stringify(argv));
const ko = (argv) => assert.equal(validateArgv(argv).ok, false, `ACCEPTÉ À TORT : ${JSON.stringify(argv)}`);

describe('commandes autorisées', () => {
  test('les formes prévues passent, avec ou sans « sudo -n »', () => {
    for (const a of [['id', '-u'], ['uname', '-r'], ['getenforce'], ['cat', '/etc/passwd'], ['cat', '/etc/os-release'], ['stat', '-c', '%a %U %G %n', '/etc/shadow', '/etc/passwd'],
      ['systemctl', 'is-active', 'ufw'], ['systemctl', 'is-enabled', 'dnf-automatic.timer'], ['sysctl', '-n', 'net.ipv4.tcp_syncookies'], ['test', '-e', '/var/run/reboot-required'],
      ['sshd', '-T'], ['ss', '-tulnH'], ['find', '/etc', '-xdev', '-maxdepth', '2', '-type', 'f', '-perm', '-0002'], ['true']]) ok(a);
    assert.deepEqual(validateArgv(['sudo', '-n', 'sshd', '-T']), { ok: true, needsRoot: true });
    assert.deepEqual(validateArgv(['cat', '/etc/passwd']), { ok: true, needsRoot: false });
    ok(['sudo', '-n', 'cat', '/etc/sudoers']);
    ok(['sudo', '-n', 'awk', '-F:', '$2 == "" { print $1 }', '/etc/shadow']);
    ok(['sudo', '-n', 'true']);
  });

  test('TOUT le catalogue (29 contrôles) et la sonde de contexte ne contiennent que des commandes de lecture seule', () => {
    assert.ok(CHECKS.length >= 25);
    for (const c of CHECKS) for (const a of c.commands) assert.equal(validateArgv(a).ok, true, `${c.id} : ${JSON.stringify(a)}`);
    for (const a of PROBE_COMMANDS) assert.equal(validateArgv(a).ok, true, JSON.stringify(a));
    // aucun programme modifiant, nulle part dans le catalogue
    const FORBIDDEN = new Set(['rm', 'mv', 'cp', 'chmod', 'chown', 'chgrp', 'tee', 'dd', 'sed', 'perl', 'python', 'python3', 'sh', 'bash', 'curl', 'wget', 'kill', 'pkill', 'useradd', 'usermod', 'passwd', 'apt', 'apt-get', 'dnf', 'yum', 'systemctl-start', 'service', 'iptables-restore', 'ufw-enable', 'reboot', 'shutdown', 'touch', 'mkdir', 'ln', 'nc', 'ncat', 'ssh', 'scp', 'sftp', 'eval', 'xargs']);
    for (const c of CHECKS) for (const a of c.commands) {
      const bin = (a[0] === 'sudo' ? a[2] : a[0]);
      assert.ok(!FORBIDDEN.has(bin), `${c.id} utilise ${bin}`);
    }
  });
});

describe('TENTATIVES de glisser une commande modifiante (toutes refusées)', () => {
  test('programmes modifiants ou inconnus', () => {
    for (const a of [['rm', '-rf', '/'], ['chmod', '777', '/etc/shadow'], ['tee', '/etc/passwd'], ['sed', '-i', 's/a/b/', '/etc/passwd'], ['dd', 'if=/dev/zero', 'of=/dev/sda'], ['bash', '-c', 'id'],
      ['sh', '-c', 'id'], ['curl', 'http://x'], ['wget', 'x'], ['kill', '-9', '1'], ['apt', 'install', 'x'], ['useradd', 'pirate'], ['passwd', 'root'], ['reboot'], ['python3', '-c', 'print(1)'], ['perl', '-e', '1'],
      ['env', 'id'], ['xargs', 'rm'], ['nohup', 'id'], ['nc', '-l', '1234'], ['/bin/rm', '-rf', '/'], ['./cat', '/etc/passwd'], ['CAT', '/etc/passwd'], ['Cat', '/etc/passwd'], [' cat', '/etc/passwd']]) ko(a);
  });

  test('les arguments d\'une commande autorisée ne sont pas libres', () => {
    ko(['cat', '/etc/shadow']); // les empreintes ne sont jamais lues par cat
    ko(['cat', '/etc/gshadow']);
    ko(['cat', '/root/.ssh/id_rsa']);
    ko(['cat', '/etc/../etc/passwd']);
    ko(['cat', '/etc/passwd', '/etc/group']);
    ko(['cat', '/etc/passwd; rm -rf /']);
    ko(['cat', '/etc/passwd\nid']);
    ko(['cat', '$(id)']);
    ko(['cat', '`id`']);
    ko(['cat', '/etc/*']);
    ko(['cat', '/etc/passwd', '>', '/tmp/x']);
    ko(['cat', '-n', '/etc/passwd']);
    ko(['cat']);
    ko(['cat', '/proc/self/environ']);
    ko(['stat', '/etc/passwd']);
    ko(['stat', '-c', '%a', '/etc/passwd']);
    ko(['stat', '-c', '%a %U %G %n', '/etc/passwd', '/tmp/x']);
    ko(['stat', '-c', '%a %U %G %n', '/etc/passwd', '/etc/passwd; id']);
    ko(['stat', '-f', '-c', '%a %U %G %n', '/etc/passwd']);
    ko(['systemctl', 'start', 'ufw']);
    ko(['systemctl', 'stop', 'sshd']);
    ko(['systemctl', 'disable', '--now', 'ufw']);
    ko(['systemctl', 'restart', 'ssh']);
    ko(['systemctl', 'mask', 'sshd']);
    ko(['systemctl', 'is-active', 'cron; id']);
    ko(['systemctl', 'is-active', 'inconnu']);
    ko(['systemctl', 'is-active', 'ufw', 'sshd']);
    ko(['systemctl', 'is-active', '--all']);
    ko(['systemctl', 'daemon-reload']);
    ko(['sysctl', '-w', 'net.ipv4.ip_forward=1']);
    ko(['sysctl', '-n', 'kernel.hostname']);
    ko(['sysctl', '-p']);
    ko(['sysctl', 'net.ipv4.ip_forward=1']);
    ko(['test', '-e', '/etc/shadow']);
    ko(['test', '-s', '/var/run/reboot-required']);
    ko(['test', '-e', '/var/run/reboot-required', '-a', '-e', '/etc/passwd']);
    ko(['sshd', '-T', '-f', '/tmp/evil']);
    ko(['sshd', '-t']);
    ko(['sshd', '-T', '-C', 'user=x']);
    ko(['ss', '-K']);
    ko(['ss', '-tulnH', '-K']);
    ko(['ufw', 'enable']);
    ko(['ufw', 'disable']);
    ko(['ufw', 'allow', '22']);
    ko(['iptables', '-F']);
    ko(['iptables', '-P', 'INPUT', 'ACCEPT']);
    ko(['nft', 'flush', 'ruleset']);
    ko(['firewall-cmd', '--reload']);
    ko(['id']);
    ko(['id', '-u', 'root']);
    ko(['uname', '-a']);
    ko(['true', 'x']);
  });

  test('find : seulement la commande exacte (jamais -exec, -delete, -ok, -fprint, -execdir)', () => {
    ko(['find', '/etc', '-xdev', '-maxdepth', '2', '-type', 'f', '-perm', '-0002', '-delete']);
    ko(['find', '/etc', '-xdev', '-maxdepth', '2', '-type', 'f', '-perm', '-0002', '-exec', 'rm', '{}', ';']);
    ko(['find', '/', '-xdev', '-maxdepth', '2', '-type', 'f', '-perm', '-0002']);
    ko(['find', '/etc', '-fprint', '/etc/passwd']);
    ko(['find', '/etc', '-execdir', 'id', ';']);
    ko(['find', '/etc', '-ok', 'id', ';']);
    ko(['find', '/etc', '-xdev', '-maxdepth', '9', '-type', 'f', '-perm', '-0002']);
  });

  test('awk : seulement le programme exact qui ne lit que le NOM des comptes sans mot de passe', () => {
    ko(['awk', '-F:', '{ print $2 }', '/etc/shadow']); // afficherait les empreintes
    ko(['awk', '-F:', '{ print }', '/etc/shadow']);
    ko(['awk', 'BEGIN { system("id") }']);
    ko(['awk', '-F:', '$2 == "" { print $1 }', '/etc/passwd']);
    ko(['awk', '-F:', '$2 == "" { print $1 }', '/etc/shadow', '/etc/passwd']);
    ko(['awk', '-F:', '$2 == "" { print $1; system("id") }', '/etc/shadow']);
    ko(['awk', '-f', '/tmp/evil.awk', '/etc/shadow']);
  });

  test('sudo : « sudo -n » + UNE commande validée, jamais autrement', () => {
    ko(['sudo', 'id', '-u']); // sans -n : pourrait demander un mot de passe
    ko(['sudo', '-S', 'true']);
    ko(['sudo', '-n']);
    ko(['sudo']);
    ko(['sudo', '-n', 'rm', '-rf', '/']);
    ko(['sudo', '-n', 'sudo', '-n', 'true']);
    ko(['sudo', '-n', '-u', 'root', 'true']);
    ko(['sudo', '-n', 'sh', '-c', 'id']);
    ko(['sudo', '-n', 'cat', '/etc/shadow']);
    ko(['sudo', '-n', 'bash']);
    ko(['sudo', '-n', '-i']);
    ko(['sudo', '-A', 'true']);
    ko(['sudo', '-n', 'true', 'x']);
  });

  test('entrées malformées : types, longueurs, caractères de contrôle, NUL', () => {
    for (const a of [null, undefined, 'cat /etc/passwd', 42, {}, [], [''], [null], [1], ['cat', null], ['cat', 1], ['cat', {}], [['cat']], ['cat', '/etc/passwd\u0000'], ['cat', '/etc/passwd\u001b[0m'], ['cat', '\u007f'],
      Array.from({ length: 30 }, () => 'a'), ['cat', `/etc/${'a'.repeat(500)}`], ['stat', '-c', '%a %U %G %n', ...Array.from({ length: 15 }, () => '/etc/passwd')]]) ko(a);
    assert.throws(() => assertReadOnly(['rm', '-rf', '/']), /refusée/);
    assert.throws(() => shellOf(['rm', '-rf', '/']), /refusée/);
  });
});

describe('texte shell produit : chaque argument entre quotes, aucune méta-signification possible', () => {
  test('quotes POSIX', () => {
    assert.equal(shellOf(['cat', '/etc/passwd']), "'cat' '/etc/passwd'");
    assert.equal(shellOf(['stat', '-c', '%a %U %G %n', '/etc/shadow']), "'stat' '-c' '%a %U %G %n' '/etc/shadow'");
    assert.equal(shellOf(['sudo', '-n', 'awk', '-F:', '$2 == "" { print $1 }', '/etc/shadow']), "'sudo' '-n' 'awk' '-F:' '$2 == \"\" { print $1 }' '/etc/shadow'");
    assert.equal(q("l'été"), "'l'\\''été'");
    assert.throws(() => q('a\u0000b'));
  });

  test('exécuté dans un vrai shell : la sortie est exactement celle de la commande, rien d\'autre ne s\'exécute', () => {
    const { bash } = findBash();
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'corvus-ro-'));
    try {
      const out = execFileSync(bash, ['-c', shellOf(['true'])], { encoding: 'utf8' });
      assert.equal(out, '');
      // Même un argv hostile (non validé : on contourne volontairement shellOf pour prouver le quoting) ne s'évade pas.
      const hostile = `/etc/passwd'; touch ${dir.replace(/\\/g, '/').replace(/^([A-Za-z]):/, (_m, d) => `/${d.toLowerCase()}`)}/PWNED; '`;
      const cmd = ['echo', hostile].map(q).join(' ');
      const printed = execFileSync(bash, ['-c', cmd], { encoding: 'utf8' }).replace(/\n$/, '');
      assert.equal(printed, hostile, 'imprimé tel quel, jamais interprété');
      assert.equal(fs.existsSync(path.join(dir, 'PWNED')), false);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
});

describe('les listes fermées', () => {
  test('aucun fichier sensible de mots de passe dans les lectures libres ; tout est absolu et sans « .. »', () => {
    for (const p of [...READABLE_FILES, ...STAT_FILES]) { assert.ok(p.startsWith('/'), p); assert.ok(!p.includes('..'), p); }
    for (const secret of ['/etc/shadow', '/etc/gshadow', '/etc/ssh/ssh_host_rsa_key', '/root/.ssh/id_rsa', '/root/.bash_history', '/proc/self/environ']) assert.ok(!READABLE_FILES.has(secret), `${secret} lisible par cat`);
    for (const u of UNITS) assert.match(u, /^[a-z0-9@._-]+$/);
    for (const k of SYSCTL_KEYS) assert.match(k, /^[a-z0-9._]+$/);
  });
});
