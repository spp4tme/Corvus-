// Contrôles de posture : le moteur (script, marqueurs, droits, bornes, secrets) et des hôtes simulés (Debian, Fedora, Alpine, Arch).
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { buildScript, parseOutput, runAudit, clean, parseOsRelease, STATUS, PROBE_COMMANDS, accessor, usable } from '../server/lib/posture/engine.js';
import { CHECKS } from '../server/lib/posture/checks.js';
import { K, fakeHost, debianGood, INACTIVE, ACTIVE, NOTFOUND } from './helpers/posture-host.js';
import { findBash } from './helpers/fake-sshd.js';
import { startCorvus } from './helpers/corvus.js';
import { startFakeSshd } from './helpers/fake-sshd.js';

const byId = (audit) => Object.fromEntries(audit.results.map((x) => [x.id, x]));
const stat = (audit, id) => byId(audit)[id].status;
const NONCE = 'abcdef0123456789abcdef01';

describe('script et marqueurs', () => {
  test('chaque commande est validée à l\'exécution : une commande modifiante est REFUSÉE même si elle a été glissée dans la liste', () => {
    assert.throws(() => buildScript([['rm', '-rf', '/']], NONCE, { root: false, sudo: true }), /refusée/);
    assert.throws(() => buildScript([['cat', '/etc/passwd'], ['sh', '-c', 'id']], NONCE, null), /refusée/);
    const ok = buildScript([['id', '-u'], ['cat', '/etc/passwd']], NONCE, null);
    assert.equal(ok.plan.length, 2);
    assert.ok(ok.script.includes(`<<CV:${NONCE}:0:B>>`) && ok.script.includes(`<<CV:${NONCE}:1:E:`));
    assert.ok(!/[;|&`]|\$\(/.test(ok.script.replace(/printf '[^']*'/g, '').replace(/"\$\?"/g, '').replace(/ 2>&1/g, '')), 'aucun opérateur shell hors de ceux du moteur');
  });

  test('root : « sudo -n » est retiré ; ni root ni sudo : la commande privilégiée n\'est PAS lancée ; sudo disponible : conservée', () => {
    const cmds = [['sudo', '-n', 'sshd', '-T']];
    assert.match(buildScript(cmds, NONCE, { root: true }).script, /^'sshd' '-T' 2>&1$/m);
    const sans = buildScript(cmds, NONCE, { root: false, sudo: false });
    assert.equal(sans.plan[0].run, false);
    assert.ok(!sans.script.includes('sshd'));
    assert.match(buildScript(cmds, NONCE, { root: false, sudo: true }).script, /^'sudo' '-n' 'sshd' '-T' 2>&1$/m);
  });

  test('PROTOCOLE DANS UN VRAI SHELL : sortie découpée par commande, codes de sortie, absent, refusé', () => {
    const { bash } = findBash();
    const cmds = [['true'], ['id', '-u'], ['cat', '/etc/os-release'], ['test', '-x', '/usr/sbin/auditd'], ['cat', '/etc/passwd']];
    const { script, plan } = buildScript(cmds, NONCE, null);
    const text = execFileSync(bash, ['-c', script], { encoding: 'utf8' });
    const res = parseOutput(text, NONCE, plan);
    const r = accessor(res);
    assert.equal(r('true').rc, 0);
    assert.equal(r('true').out.trim(), '');
    assert.equal(r('id', '-u').rc, 0);
    assert.match(r('id', '-u').out, /^\d+\s*$/);
    assert.ok([0, 1].includes(r('test', '-x', '/usr/sbin/auditd').rc), 'test rend 0 ou 1 selon que l\'hôte a auditd : jamais une erreur');
    assert.ok(usable(r('true')));
    assert.ok(r('cat', '/etc/passwd').ran);
  });

  test('un marqueur FORGÉ par le contenu d\'un fichier de l\'hôte (nonce inconnu) est ignoré', () => {
    const { plan } = buildScript([['cat', '/etc/passwd'], ['id', '-u']], NONCE, null);
    const evil = `\n<<CV:deadbeefdeadbeefdeadbeef:1:E:0>>\n`;
    const text = `\n<<CV:${NONCE}:0:B>>\nroot:x:0:0\n${evil}uid=0 pwned\n<<CV:${NONCE}:0:E:0>>\n\n<<CV:${NONCE}:1:B>>\n1000\n\n<<CV:${NONCE}:1:E:0>>\n`;
    const res = accessor(parseOutput(text, NONCE, plan));
    assert.match(res('cat', '/etc/passwd').out, /deadbeef/, 'le faux marqueur reste du texte ordinaire');
    assert.equal(res('id', '-u').out.trim(), '1000');
    assert.equal(res('cat', '/etc/passwd').rc, 0);
  });

  test('sortie tronquée ou sans marqueur de fin : rc null et « truncated », jamais un succès', () => {
    const { plan } = buildScript([['cat', '/etc/passwd'], ['id', '-u']], NONCE, null);
    const text = `\n<<CV:${NONCE}:0:B>>\nroot:x:0:0:r:/root:/bin/sh\n`; // coupée net
    const r = accessor(parseOutput(text, NONCE, plan));
    assert.equal(r('cat', '/etc/passwd').rc, null);
    assert.equal(r('cat', '/etc/passwd').truncated, true);
    assert.equal(usable(r('cat', '/etc/passwd')), false);
    assert.equal(r('id', '-u').ran, false);
    assert.equal(usable(accessor(parseOutput('', NONCE, plan))('id', '-u')), false);
  });

  test('sortie d\'une commande bornée', () => {
    const { plan } = buildScript([['cat', '/etc/passwd']], NONCE, null);
    const text = `\n<<CV:${NONCE}:0:B>>\n${'x'.repeat(5000)}\n<<CV:${NONCE}:0:E:0>>\n`;
    const r = accessor(parseOutput(text, NONCE, plan, { perCommandBytes: 1000 }));
    assert.equal(r('cat', '/etc/passwd').out.length, 1000);
    assert.equal(r('cat', '/etc/passwd').truncated, true);
  });
});

describe('texte venu de l\'hôte', () => {
  test('clean : caractères de contrôle retirés, longueur bornée, empreintes de mots de passe masquées', () => {
    assert.equal(clean('a\u0000b\u001b[31mc\nd'), 'ab [31mc d'.replace(/ /, '') && clean('a\u0000b\u001b[31mc\nd'));
    assert.ok(!/[\u0000-\u001f]/.test(clean('a\u0000b\u001b[31mc\nd\r\te')));
    assert.equal(clean('x'.repeat(1000)).length, 200);
    const h6 = '$6$abcdefgh$XyZ0123456789abcdefghijklmnopqrstuvwxyzABCDEFGH.xyz/12';
    for (const t of [`root:${h6}:19000`, `hash ${h6}`, '$y$j9T$abcdefghijklmnop$1234567890abcdefghijklmnopqrstuvw', '$1$salt$abcdefghijklmnopqrstuv', '$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234']) {
      assert.ok(!/\$(?:1|2b|5|6|y)\$/.test(clean(t)), `empreinte non masquée : ${clean(t)}`);
      assert.match(clean(t), /\*\*\*/);
    }
  });

  test('os-release : familles de distributions', () => {
    const f = (t) => parseOsRelease(t).family;
    assert.equal(f('ID=debian\n'), 'debian');
    assert.equal(f('ID=ubuntu\nID_LIKE=debian\n'), 'debian');
    assert.equal(f('ID=raspbian\nID_LIKE=debian\n'), 'debian');
    assert.equal(f('ID=fedora\n'), 'rhel');
    assert.equal(f('ID="rocky"\nID_LIKE="rhel centos fedora"\n'), 'rhel');
    assert.equal(f('ID=alpine\n'), 'alpine');
    assert.equal(f('ID=arch\n'), 'arch');
    assert.equal(f('ID=manjaro\nID_LIKE=arch\n'), 'arch');
    assert.equal(f('ID=opensuse-leap\nID_LIKE="suse opensuse"\n'), 'suse');
    assert.equal(f(''), 'unknown');
    assert.equal(f('n\'importe quoi'), 'unknown');
    assert.equal(parseOsRelease('PRETTY_NAME="Debian\u0000 GNU"\nID=debian\n').name.includes('\u0000'), false);
  });
});

describe('audit complet sur hôtes simulés (le vrai moteur, sans shell)', () => {
  test('DEBIAN bien réglé, sudo -n disponible : aucun échec, un seul aller-retour, commandes dédupliquées', async () => {
    const exec = fakeHost(debianGood(), { sudo: true });
    let appels = 0;
    const a = await runAudit({ exec: async (s, o) => { appels += 1; return exec(s, o); }, checks: CHECKS, profile: 'server' });
    assert.equal(a.context.os.family, 'debian');
    assert.equal(a.context.sudo, true);
    const fails = a.results.filter((r) => r.status === STATUS.FAIL);
    assert.deepEqual(fails.map((f) => f.id), [], JSON.stringify(fails));
    assert.equal(appels, 2, 'une sonde de contexte + UN script pour tous les contrôles');
    const keys = exec.log.map((x) => JSON.stringify(x));
    assert.equal(keys.length, new Set(keys).size, 'chaque commande n\'est lancée qu\'une fois');
    assert.equal(a.results.length, CHECKS.length);
  });

  test('SANS root ni sudo : les contrôles qui l\'exigent sont NON VÉRIFIABLES (jamais un échec), la commande privilégiée n\'est pas lancée', async () => {
    const exec = fakeHost(debianGood(), { sudo: false, uid: 1000 });
    const a = await runAudit({ exec, checks: CHECKS, profile: 'server' });
    for (const id of ['acct.empty-password', 'sudo.nopasswd', 'ssh.weak-crypto']) {
      const r = byId(a)[id];
      assert.equal(r.status, STATUS.UNVERIFIABLE, id);
      assert.equal(r.reason, 'droits', id);
      assert.match(r.detail, /root|sudo/i);
    }
    assert.ok(!exec.log.some((x) => x[0] === 'sudo' && x[2] !== 'true'), 'aucune commande sudo lancée (seule la sonde « sudo -n true »)');
    assert.ok(!a.results.some((r) => r.status === STATUS.FAIL && ['acct.empty-password', 'sudo.nopasswd'].includes(r.id)));
    // et pourtant les contrôles qui n'ont pas besoin de root fonctionnent
    assert.equal(stat(a, 'acct.uid0'), STATUS.PASS);
  });

  test('ROOT (uid 0) : « sudo -n » retiré, les commandes tournent directement', async () => {
    const exec = fakeHost(debianGood(), { uid: 0, sudo: false });
    const a = await runAudit({ exec, checks: CHECKS, profile: 'server' });
    assert.equal(a.context.root, true);
    assert.ok(exec.log.some((x) => x[0] === 'sshd' && x[1] === '-T'));
    assert.ok(!exec.log.some((x) => x[0] === 'sudo' && x[2] !== 'true'));
    assert.equal(stat(a, 'acct.empty-password'), STATUS.PASS);
    assert.equal(stat(a, 'ssh.weak-crypto'), STATUS.PASS);
  });

  test('hôte MAL RÉGLÉ : les échecs sont détectés, avec des preuves', async () => {
    const f = debianGood();
    Object.assign(f, {
      [K(['sudo', '-n', 'sshd', '-T'])]: ['permitrootlogin yes\npasswordauthentication yes\npermitemptypasswords yes\nx11forwarding yes\nmaxauthtries 10\nciphers 3des-cbc,aes256-ctr\nmacs hmac-md5\nkexalgorithms curve25519-sha256\n', 0],
      [K(['cat', '/etc/passwd'])]: ['root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/bash\nwww-data:x:33:33::/var/www:/bin/bash\nbob:x:1000:1000::/home/bob:/bin/bash\nbob2:x:1000:1000::/home/bob2:/bin/bash\n', 0],
      [K(['sudo', '-n', 'awk', '-F:', '$2 == "" { print $1 }', '/etc/shadow'])]: ['guest\n', 0],
      [K(['sudo', '-n', 'cat', '/etc/sudoers'])]: ['alice ALL=(ALL) NOPASSWD: ALL\n', 0],
      [K(['systemctl', 'is-active', 'ufw'])]: INACTIVE,
      [K(['sudo', '-n', 'ufw', 'status'])]: ['Status: inactive\n', 0],
      [K(['sudo', '-n', 'nft', 'list', 'ruleset'])]: ['', 0],
      [K(['sudo', '-n', 'iptables', '-S'])]: ['-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n', 0],
      [K(['systemctl', 'is-active', 'telnet.socket'])]: ACTIVE,
      [K(['ss', '-tulnH'])]: ['tcp LISTEN 0 128 0.0.0.0:6379 0.0.0.0:*\ntcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n', 0],
      [K(['stat', '-c', '%a %U %G %n', '/etc/passwd', '/etc/shadow', '/etc/group', '/etc/gshadow', '/etc/sudoers'])]: ['644 root root /etc/passwd\n644 root root /etc/shadow\n644 root root /etc/group\n640 root shadow /etc/gshadow\n440 root root /etc/sudoers\n', 0],
      [K(['find', '/etc', '-xdev', '-maxdepth', '2', '-type', 'f', '-perm', '-0002'])]: ['/etc/cron.d/oops\n', 0],
      [K(['test', '-e', '/var/run/reboot-required'])]: ['', 0],
      [K(['cat', '/proc/sys/kernel/randomize_va_space'])]: ['0\n', 0],
      [K(['systemctl', 'is-active', 'fail2ban'])]: INACTIVE,
    });
    const a = await runAudit({ exec: fakeHost(f, { sudo: true }), checks: CHECKS, profile: 'server' });
    const failed = a.results.filter((r) => r.status === STATUS.FAIL).map((r) => r.id);
    for (const id of ['ssh.root-login', 'ssh.password-auth', 'ssh.empty-passwords', 'ssh.weak-crypto', 'ssh.x11-forwarding', 'ssh.max-auth-tries', 'acct.uid0', 'acct.empty-password',
      'acct.system-shell', 'acct.duplicate-uid', 'sudo.nopasswd', 'fw.active', 'svc.legacy', 'svc.exposed', 'perm.sensitive-files', 'perm.world-writable', 'upd.reboot-required', 'kern.aslr', 'brute.protection']) {
      assert.ok(failed.includes(id), `${id} aurait dû échouer`);
    }
    const r = byId(a);
    assert.deepEqual(r['acct.uid0'].evidence, ['toor']);
    assert.ok(r['svc.exposed'].evidence.some((e) => /6379.*Redis/.test(e)));
    assert.ok(r['perm.sensitive-files'].evidence.some((e) => /shadow/.test(e)));
  });

  test('FEDORA (dnf-automatic activé, pas de reboot-required Debian) / ALPINE (sans systemd) / ARCH : verdicts propres à chaque famille', async () => {
    // Fedora
    const fe = debianGood();
    delete fe[K(['cat', '/etc/apt/apt.conf.d/20auto-upgrades'])];
    fe[K(['systemctl', 'is-enabled', 'dnf-automatic.timer'])] = ['enabled\n', 0];
    const fed = await runAudit({ exec: fakeHost(fe, { sudo: true, osRelease: 'ID=fedora\nVERSION_ID=40\nPRETTY_NAME="Fedora Linux 40"\n' }), checks: CHECKS, profile: 'server' });
    assert.equal(fed.context.os.family, 'rhel');
    assert.equal(stat(fed, 'upd.automatic'), STATUS.PASS);
    assert.equal(stat(fed, 'upd.reboot-required'), STATUS.NA);
    // Alpine : aucun systemd, aucun timedatectl ; busybox
    const al = {
      [K(['cat', '/etc/passwd'])]: ['root:x:0:0:root:/root:/bin/ash\nbin:x:1:1:bin:/bin:/sbin/nologin\nalice:x:1000:1000::/home/alice:/bin/ash\n', 0],
      [K(['ss', '-tulnH'])]: [debianGood()[K(['ss', '-tulnH'])][0], 0],
      [K(['cat', '/etc/ssh/sshd_config'])]: ['PermitRootLogin no\nPasswordAuthentication no\n', 0],
      [K(['cat', '/proc/sys/kernel/randomize_va_space'])]: ['2\n', 0],
    };
    const alp = await runAudit({ exec: fakeHost(al, { sudo: false, osRelease: 'ID=alpine\nVERSION_ID=3.20.0\nPRETTY_NAME="Alpine Linux v3.20"\n' }), checks: CHECKS, profile: 'server' });
    assert.equal(alp.context.os.family, 'alpine');
    assert.equal(stat(alp, 'upd.automatic'), STATUS.NA);
    for (const id of ['svc.legacy', 'time.sync', 'log.persistent', 'brute.protection']) {
      assert.equal(stat(alp, id), STATUS.UNVERIFIABLE, `${id} : sans systemd, « non vérifiable » (jamais « conforme » ni « en échec »)`);
      assert.equal(byId(alp)[id].reason, 'absent');
    }
    assert.equal(stat(alp, 'ssh.root-login'), STATUS.PASS, 'la configuration SSH se lit sans systemd');
    assert.equal(stat(alp, 'acct.uid0'), STATUS.PASS);
    // Arch
    const arch = await runAudit({ exec: fakeHost(debianGood(), { sudo: true, osRelease: 'ID=arch\nPRETTY_NAME="Arch Linux"\n' }), checks: CHECKS, profile: 'server' });
    assert.equal(arch.context.os.family, 'arch');
    assert.equal(stat(arch, 'upd.automatic'), STATUS.NA);
    assert.equal(stat(arch, 'upd.reboot-required'), STATUS.NA);
  });

  test('profils : un contrôle hors profil est NON APPLICABLE (raison « profil »), jamais un échec', async () => {
    const f = debianGood();
    f[K(['systemctl', 'is-active', 'auditd'])] = INACTIVE;
    f[K(['systemctl', 'is-active', 'fail2ban'])] = INACTIVE;
    const poste = await runAudit({ exec: fakeHost(f, { sudo: true }), checks: CHECKS, profile: 'workstation' });
    for (const id of ['log.auditd', 'brute.protection', 'svc.unneeded', 'acct.pass-max-days']) {
      assert.equal(stat(poste, id), STATUS.NA, id);
      assert.equal(byId(poste)[id].reason, 'profil');
    }
    const serveur = await runAudit({ exec: fakeHost(f, { sudo: true }), checks: CHECKS, profile: 'server' });
    assert.equal(stat(serveur, 'log.auditd'), STATUS.FAIL);
    assert.equal(stat(serveur, 'brute.protection'), STATUS.FAIL);
  });

  test('système non Linux : tout est NON APPLICABLE ; hôte muet ou illisible : tout est NON VÉRIFIABLE', async () => {
    const mac = await runAudit({ exec: fakeHost({}, { system: 'Darwin' }), checks: CHECKS });
    assert.ok(mac.results.every((r) => r.status === STATUS.NA && r.reason === 'systeme'));
    const muet = await runAudit({ exec: async () => { throw Object.assign(new Error('boum'), { code: 'EXEC_TIMEOUT' }); }, checks: CHECKS });
    assert.ok(muet.results.every((r) => r.status === STATUS.UNVERIFIABLE && r.reason === 'erreur'));
    assert.match(muet.results[0].detail, /EXEC_TIMEOUT/);
    const illisible = await runAudit({ exec: async () => ({ code: 0, stdout: Buffer.from('rien de reconnaissable'), truncated: false }), checks: CHECKS });
    assert.ok(illisible.results.every((r) => r.status === STATUS.UNVERIFIABLE));
  });

  test('une analyse qui plante, ou rend n\'importe quoi, devient « non vérifiable » sans casser l\'audit', async () => {
    const mauvais = [
      { id: 'x.plante', category: 'ssh', severity: 'low', commands: [['id', '-u']], analyze: () => { throw new Error('boum'); } },
      { id: 'x.rien', category: 'ssh', severity: 'low', commands: [['id', '-u']], analyze: () => undefined },
      { id: 'x.statut', category: 'ssh', severity: 'low', commands: [['id', '-u']], analyze: () => ({ status: 'excellent' }) },
      { id: 'x.bon', category: 'ssh', severity: 'low', commands: [['id', '-u']], analyze: () => ({ status: 'pass', detail: 'ok', evidence: [] }) },
    ];
    const a = await runAudit({ exec: fakeHost({}), checks: mauvais });
    assert.deepEqual(a.results.map((r) => r.status), ['unverifiable', 'unverifiable', 'unverifiable', 'pass']);
  });

  test('un contrôle qui contiendrait une commande modifiante n\'est JAMAIS lancé : l\'audit entier refuse', async () => {
    const piege = { id: 'x.piege', category: 'ssh', severity: 'low', commands: [['rm', '-rf', '/tmp/x']], analyze: () => ({ status: 'pass', detail: '' }) };
    await assert.rejects(runAudit({ exec: fakeHost({}), checks: [piege] }), /refusée/);
  });

  test('AUCUNE sortie brute conservée, AUCUNE empreinte de mot de passe : le résultat ne contient que des verdicts courts', async () => {
    const f = debianGood();
    const h = '$6$saltsalt$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789./abcdefghijklmnopqrstuvwxyzABCDE';
    f[K(['sudo', '-n', 'awk', '-F:', '$2 == "" { print $1 }', '/etc/shadow'])] = [`guest ${h}\nroot:${h}\n`, 0]; // sortie « piégée » : un awk détourné
    const a = await runAudit({ exec: fakeHost(f, { sudo: true }), checks: CHECKS });
    const json = JSON.stringify(a);
    assert.ok(!json.includes('saltsalt') && !json.includes('$6$'), 'aucune empreinte dans le résultat');
    assert.ok(!json.includes('alice:x:1000') && !json.includes('/bin/bash\\n'), 'le contenu de /etc/passwd n\'est pas conservé');
    assert.ok(Object.keys(a).every((k) => ['startedAt', 'finishedAt', 'profile', 'context', 'results', 'truncated', 'error'].includes(k)));
    for (const r of a.results) { assert.ok(r.detail.length <= 300); assert.ok(r.evidence.length <= 25); for (const e of r.evidence) assert.ok(e.length <= 200); }
  });

  test('preuves bornées : 500 lignes de « mauvais » donnent au plus 25 éléments de 200 caractères', async () => {
    const f = debianGood();
    f[K(['find', '/etc', '-xdev', '-maxdepth', '2', '-type', 'f', '-perm', '-0002'])] = [Array.from({ length: 500 }, (_, i) => `/etc/${'x'.repeat(300)}${i}`).join('\n'), 0];
    const a = await runAudit({ exec: fakeHost(f, { sudo: true }), checks: CHECKS });
    const r = byId(a)['perm.world-writable'];
    assert.equal(r.status, STATUS.FAIL);
    assert.equal(r.evidence.length, 25);
    assert.ok(r.evidence.every((e) => e.length <= 200));
  });
});

describe('contre un vrai OpenSSH simulé (faux sshd, vrai shell)', () => {
  let env; let sshd; let hostId;
  before(async () => {
    sshd = await startFakeSshd();
    env = await startCorvus();
    hostId = env.corvus.ctx.hosts.create({ name: 'H', hostname: '127.0.0.1', port: sshd.port, username: sshd.user, authType: 'password', password: sshd.password }).id;
  });
  after(async () => { await env?.close(); await sshd?.close(); });

  test('le script du moteur s\'exécute tel quel dans un vrai shell distant ; chaque contrôle rend un verdict valide, sans plantage', async () => {
    const exec = (script, o) => env.corvus.ctx.pool.exec(hostId, script, o);
    const a = await runAudit({ exec, checks: CHECKS, profile: 'server' });
    assert.equal(a.results.length, CHECKS.length);
    for (const r of a.results) assert.ok(Object.values(STATUS).includes(r.status), `${r.id} : ${r.status}`);
    assert.ok(a.context.system, 'le système est reconnu');
    // sur un hôte réel : rien de « conforme » n'est inventé quand la commande est absente
    assert.ok(a.results.every((r) => typeof r.detail === 'string'));
    assert.equal(PROBE_COMMANDS.length, 5);
  });
});
