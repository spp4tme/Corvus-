// Mises à jour : module pur (détection, analyse de sortie par gestionnaire, listes fermées, plan d'application, verrous). Sorties SIMULÉES d'après la
// documentation des outils — pas de relevés de vraies machines Debian, Fedora, Alpine, Arch ou SUSE.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { MANAGERS, pickManager, probeCommands, listingCommands, isListing, isApply, assertListing, assertApply, applyPlan, stepScript, parseUpdates, classifyApply } from '../server/lib/posture/packages.js';
import { accessor, withFlags } from '../server/lib/posture/engine.js';
import { K } from './helpers/posture-host.js';

function host(entries) {
  const m = new Map();
  for (const [argv, out, rc = 0] of entries) m.set(K(argv), withFlags({ out, rc, ran: true, truncated: false }));
  return accessor(m);
}
const L = (mgr, k) => MANAGERS[mgr][k];

describe('détection', () => {
  test('un gestionnaire par famille, le premier présent', () => {
    const only = (argv0) => (argv) => argv[2] === argv0;
    assert.equal(pickManager('debian', only('/usr/bin/apt-get')), 'apt');
    assert.equal(pickManager('rhel', only('/usr/bin/dnf')), 'dnf');
    assert.equal(pickManager('rhel', only('/usr/bin/yum')), 'yum', 'CentOS 7 : yum seul');
    assert.equal(pickManager('alpine', only('/sbin/apk')), 'apk');
    assert.equal(pickManager('arch', only('/usr/bin/pacman')), 'pacman');
    assert.equal(pickManager('suse', only('/usr/bin/zypper')), 'zypper');
    assert.equal(pickManager('debian', () => false), null);
    assert.equal(pickManager('unknown', () => true), null);
    assert.equal(pickManager('rhel', () => true), 'dnf', 'dnf préféré à yum');
    assert.deepEqual(probeCommands('rhel').length, 2);
  });
});

describe('analyse des mises à jour en attente', () => {
  test('APT (Debian) : paquets, correctifs de sécurité, redémarrage, dernière mise à jour', () => {
    const out = 'Reading package lists...\nInst libssl3 [3.0.11-1~deb12u1] (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64])\nInst curl [7.88.1-10] (7.88.1-10+deb12u5 Debian:12.5/stable [amd64])\nInst nouveau (1.0 Debian:12/stable [amd64])\nConf libssl3 (3.0.11 Debian)\n';
    const r = host([[L('apt', 'list'), out], [L('apt', 'reboot'), '', 0], [L('apt', 'stamp'), '1735700000\n']]);
    const u = parseUpdates('apt', r);
    assert.equal(u.status, 'ok'); assert.equal(u.count, 3); assert.equal(u.securityCount, 1);
    assert.deepEqual(u.pending[0], { name: 'libssl3', from: '3.0.11-1~deb12u1', to: '3.0.11-1~deb12u2', security: true });
    assert.equal(u.pending[1].security, false); assert.equal(u.pending[2].from, null);
    assert.equal(u.rebootRequired, true); assert.equal(u.lastUpdate, 1735700000000);
    assert.equal(parseUpdates('apt', host([[L('apt', 'list'), 'Reading package lists...\n'], [L('apt', 'reboot'), '', 1]])).rebootRequired, false);
    assert.equal(parseUpdates('apt', host([[L('apt', 'list'), ''], [L('apt', 'reboot'), '', 1]])).count, 0);
  });

  test('DNF (Fedora) : code 100 = mises à jour ; sécurité ; redémarrage', () => {
    const out = '\nkernel.x86_64   6.8.9-300.fc40   updates\nopenssl-libs.x86_64   1:3.2.1-2.fc40   updates\nObsoleting Packages\nold.x86_64 1 x\n';
    const sec = 'FEDORA-2024-abc Moderate/Sec.  openssl-libs-1:3.2.0-1.fc40.x86_64\n';
    const r = host([[L('dnf', 'list'), out, 100], [L('dnf', 'security'), sec], [L('dnf', 'reboot'), '', 1]]);
    const u = parseUpdates('dnf', r);
    assert.equal(u.status, 'ok'); assert.equal(u.count, 2); assert.deepEqual(u.pending.map((p) => p.name), ['kernel', 'openssl-libs']);
    assert.equal(u.securityCount, 1); assert.equal(u.rebootRequired, true);
    assert.equal(parseUpdates('dnf', host([[L('dnf', 'list'), '', 0], [L('dnf', 'security'), ''], [L('dnf', 'reboot'), '', 0]])).count, 0);
    assert.equal(parseUpdates('dnf', host([[L('dnf', 'list'), 'Error: boum', 1]])).status, 'unverifiable', 'code 1 : erreur, pas « à jour »');
  });

  test('YUM, APK (Alpine), PACMAN (Arch), ZYPPER (SUSE)', () => {
    assert.equal(parseUpdates('yum', host([[L('yum', 'list'), 'bash.x86_64 4.2.46-35.el7 updates\n', 100]])).count, 1);
    const apk = parseUpdates('apk', host([[L('apk', 'list'), 'busybox-1.36.1-r5 < 1.36.1-r7\nmusl-1.2.4-r1 < 1.2.4-r2\n']]));
    assert.deepEqual(apk.pending[0], { name: 'busybox', from: '1.36.1-r5', to: '1.36.1-r7', security: false });
    assert.equal(apk.count, 2); assert.equal(apk.rebootRequired, null, 'non détecté : jamais deviné'); assert.equal(apk.securityCount, null);
    const pac = parseUpdates('pacman', host([[L('pacman', 'list'), 'linux 6.8.1.arch1-1 -> 6.8.2.arch1-1\nopenssl 3.2.1-1 -> 3.2.1-2\n']]));
    assert.equal(pac.count, 2); assert.equal(pac.pending[0].name, 'linux'); assert.equal(pac.pending[0].to, '6.8.2.arch1-1');
    assert.equal(parseUpdates('pacman', host([[L('pacman', 'list'), '', 1]])).count, 0 && 1, 'pacman -Qu rend 1 sans mise à jour');
    const zy = parseUpdates('zypper', host([[L('zypper', 'list'), 'S | Repository | Name | Current Version | Available Version | Arch\n--+------+------+------+------+-----\nv | Update | vim | 9.0.1 | 9.0.2 | x86_64\n'], [L('zypper', 'security'), 'Repository | Name | Category | Severity\nUpdate | patch-1 | security | important\n']]));
    assert.equal(zy.count, 1); assert.equal(zy.pending[0].name, 'vim'); assert.equal(zy.securityCount, 1);
  });

  test('non vérifiable (jamais « à jour ») : sans droit, commande absente, sortie tronquée ; borné à 500 ; noms hostiles ignorés', () => {
    const den = withFlags({ out: '', rc: null, ran: false, denied: true, truncated: false });
    const m = new Map([[K(L('apt', 'list')), den]]);
    const u = parseUpdates('apt', accessor(m));
    assert.equal(u.status, 'unverifiable'); assert.equal(u.reason, 'droits'); assert.equal(u.count, 0);
    assert.equal(parseUpdates('apt', host([[L('apt', 'list'), 'apt-get: command not found', 127]])).reason, 'absent');
    assert.equal(parseUpdates('inconnu', host([])).status, 'unverifiable');
    const many = Array.from({ length: 700 }, (_, i) => `Inst pkg${i} [1] (2 Debian:12 [all])`).join('\n');
    const big = parseUpdates('apt', host([[L('apt', 'list'), many]]));
    assert.equal(big.pending.length, 500); assert.equal(big.truncated, true);
    const hostile = parseUpdates('apt', host([[L('apt', 'list'), 'Inst $(rm -rf /) [1] (2 x [a])\nInst a;b [1] (2 x [a])\nInst ok [1] (2 x [a])\nInst \u0000bad [1] (2 x [a])\n']]));
    assert.deepEqual(hostile.pending.map((p) => p.name), ['ok']);
    const t = new Map([[K(L('apt', 'list')), withFlags({ out: 'Inst a [1] (2 x [a])', rc: null, ran: true, truncated: true })]]);
    assert.equal(parseUpdates('apt', accessor(t)).status, 'unverifiable');
  });
});

describe('listes fermées et plan d\'application', () => {
  test('la lecture n\'accepte que ses commandes ; l\'application que les siennes ; aucune ne se mélange', () => {
    for (const m of Object.keys(MANAGERS)) {
      for (const a of listingCommands(m)) { assert.ok(isListing(a), m); assert.ok(!isApply(a)); }
      for (const a of probeCommands(MANAGERS[m].family)) assert.ok(isListing(a));
      for (const s of applyPlan(m)) { assert.ok(isApply(s.argv)); assert.ok(!isListing(s.argv), `${m} : une commande d'application n'est pas une lecture`); }
    }
    assert.ok(isListing(['sudo', '-n', ...L('dnf', 'list')]));
    for (const bad of [['apt-get', 'upgrade'], ['apt-get', '-y', 'install', 'x'], ['apt-get', '-y', 'remove', 'sshd'], ['rm', '-rf', '/'], ['apt-get', '-s', 'upgrade', ';id'], ['apt-get', '-y', 'upgrade', 'openssh-server'],
      ['dnf', '-y', 'upgrade', 'kernel'], ['dnf', '-y', 'remove', 'x'], ['pacman', '-Rns', 'x'], ['sudo', 'apt-get', '-y', 'upgrade'], 'apt-get -y upgrade', null, []]) {
      assert.ok(!isApply(bad) || !JSON.stringify(bad).includes('install'), JSON.stringify(bad));
      assert.throws(() => assertApply(bad), /refusée/);
    }
    assert.throws(() => assertListing(['apt-get', '-y', 'upgrade']), /refusée/);
  });

  test('plan : étapes séparées (actualiser puis appliquer), « sécurité seulement » refusé si le gestionnaire ne sait pas', () => {
    assert.equal(applyPlan('apt').length, 2); assert.equal(applyPlan('dnf').length, 1); assert.equal(applyPlan('zypper').length, 2);
    assert.deepEqual(applyPlan('dnf', { securityOnly: true })[0].argv, ['dnf', '-y', 'upgrade', '--security']);
    assert.throws(() => applyPlan('apt', { securityOnly: true }), /sécurité/);
    assert.throws(() => applyPlan('apk', { securityOnly: true }), /sécurité/);
    assert.throws(() => applyPlan('inconnu'), /inconnu/);
  });

  test('script d\'une étape : HUP ignoré (la transaction survit à une coupure SSH), sudo -n, jamais sudo seul', () => {
    const [, up] = applyPlan('apt');
    const asUser = stepScript(up, { root: false });
    assert.match(asUser, /^trap '' HUP PIPE; 'sudo' '-n' 'env' 'DEBIAN_FRONTEND=noninteractive' 'apt-get' '-y'/);
    assert.ok(!/ sudo [^-]/.test(asUser));
    assert.doesNotMatch(stepScript(up, { root: true }), /sudo/);
    assert.throws(() => stepScript({ label: 'x', argv: ['rm', '-rf', '/'] }, { root: true }), /refusée/);
  });
});

describe('échecs expliqués', () => {
  test('verrou dpkg/rpm/apk, dpkg interrompu, disque plein, réseau, échec générique', () => {
    assert.equal(classifyApply('', 0).kind, 'ok');
    const k = (t, rc = 100) => classifyApply(t, rc);
    assert.equal(k('E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 812 (unattended-upgr)').kind, 'locked');
    assert.equal(k('Waiting for process with pid 1234 to finish').kind, 'locked');
    assert.equal(k('Another app is currently holding the yum lock; waiting for it to exit...').kind, 'locked');
    assert.equal(k('ERROR: Unable to lock database: Resource temporarily unavailable').kind, 'locked');
    assert.equal(k('E: dpkg was interrupted, you must manually run \'sudo dpkg --configure -a\' to correct the problem.', 100).kind, 'broken');
    assert.match(k('dpkg was interrupted').message, /À LA MAIN/);
    assert.equal(k('write error: No space left on device', 1).kind, 'space');
    assert.equal(k('Temporary failure resolving \'deb.debian.org\'', 100).kind, 'network');
    assert.equal(k('boum', 2).kind, 'failed');
    assert.match(k('E: Could not get lock', 100).message, /ne force jamais un verrou/);
    assert.equal(classifyApply('x'.repeat(100_000), 1).kind, 'failed', 'sortie énorme : borné, pas de plantage');
  });
});
