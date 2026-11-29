// Catalogue des contrôles de posture Linux. Module PUR. Textes et seuils écrits pour Corvus, « inspirés de bonnes pratiques » : ce n'est PAS la
// transcription d'un benchmark (CIS, STIG…) et rien ici ne prétend à une conformité à l'un d'eux.
//
// Un contrôle : { id, category, title, severity, profiles?, commands: [argv…], analyze({ r, ctx }), why, how, remediation? }
//   - `commands` : tableaux argv de LECTURE SEULE, validés par readonly.js à l'import (le module refuse de se charger sinon) ;
//   - `analyze` ne reçoit jamais la sortie brute conservée : il rend un verdict court (detail + evidence), jamais une empreinte de mot de passe ;
//   - `remediation` : clé d'un correctif guidé (remediations.js, étape 7), absent = pas de correction automatique.
import { assertReadOnly } from './readonly.js';
import { pass, fail, unverifiable, na, usable } from './engine.js';

const ALL = ['workstation', 'server', 'pi'];
const lines = (t) => String(t || '').split('\n').map((l) => l.trim()).filter(Boolean);

// --- aides communes ----------------------------------------------------------------------------------------------------------------

/** Lit un fichier de comptes (passwd) : [{ name, uid, gid, home, shell }], lignes illisibles ignorées. */
export function parsePasswd(text) {
  const out = [];
  for (const l of lines(text)) {
    if (l.startsWith('#')) continue;
    const f = l.split(':');
    if (f.length < 7 || !/^\d+$/.test(f[2])) continue;
    out.push({ name: f[0], uid: Number(f[2]), gid: Number(f[3]), home: f[5], shell: f[6] });
  }
  return out;
}

/** `sshd -T` : lignes « clé valeur » en minuscules. */
export function parseSshdT(text) {
  const kv = new Map();
  for (const l of lines(text)) {
    const i = l.indexOf(' ');
    if (i > 0) kv.set(l.slice(0, i).toLowerCase(), l.slice(i + 1).trim());
  }
  return kv;
}

/**
 * sshd_config : pour chaque mot-clé, la PREMIÈRE valeur trouvée avant toute section « Match » (c'est celle qu'OpenSSH retient). `certain` vaut
 * faux si un « Include » précède (le fichier inclus pourrait décider) ou si le mot-clé n'est trouvé qu'après.
 */
export function parseSshdConfig(text) {
  const values = new Map();
  let includeSeen = false;
  let match = false;
  for (const raw of lines(text)) {
    if (raw.startsWith('#')) continue;
    const m = /^([^\s=]+)\s*=?\s*(.*)$/.exec(raw);
    if (!m) continue;
    const k = m[1].toLowerCase();
    if (k === 'match') { match = true; continue; }
    if (match) continue;
    if (k === 'include') { includeSeen = true; continue; }
    if (!values.has(k)) values.set(k, { value: m[2].trim().replace(/^"|"$/g, ''), certain: !includeSeen });
  }
  return { values, includeSeen };
}

const SSH_DEFAULTS = { permitrootlogin: 'prohibit-password', passwordauthentication: 'yes', permitemptypasswords: 'no', x11forwarding: 'no', maxauthtries: '6' };

/** Valeur effective d'un réglage SSH : `sshd -T` (root) sinon le fichier. null = impossible à déterminer, avec la raison. */
function sshValue({ r }, name) {
  const t = r('sudo', '-n', 'sshd', '-T');
  if (usable(t)) {
    const v = parseSshdT(t.out).get(name);
    if (v !== undefined) return { value: v.toLowerCase(), source: 'configuration effective (sshd -T)' };
  }
  const f = r('cat', '/etc/ssh/sshd_config');
  if (!usable(f)) return { error: f.missing ? 'absent' : (t.denied ? 'droits' : 'illisible') };
  const c = parseSshdConfig(f.out);
  const hit = c.values.get(name);
  if (hit) return hit.certain ? { value: hit.value.toLowerCase(), source: 'sshd_config' } : { error: 'droits', uncertain: true };
  if (c.includeSeen) return { error: 'droits', uncertain: true };
  return { value: SSH_DEFAULTS[name], source: 'valeur par défaut d\'OpenSSH' };
}
const sshProblem = (v) => unverifiable(v.error, v.uncertain
  ? 'la configuration inclut d\'autres fichiers (Include) que Corvus ne peut pas lire sans root (sudo -n)'
  : (v.error === 'droits' ? 'lecture de la configuration effective impossible sans root (sudo -n)' : 'configuration SSH absente ou illisible'));

const SSH_OK_ROOT = new Set(['no', 'prohibit-password', 'without-password', 'forced-commands-only']);

// --- le catalogue ------------------------------------------------------------------------------------------------------------------

const SSHD_T = ['sudo', '-n', 'sshd', '-T'];
const SSHD_CFG = ['cat', '/etc/ssh/sshd_config'];
const PASSWD = ['cat', '/etc/passwd'];

const DEFS = [
  // ---- SSH
  {
    id: 'ssh.root-login', category: 'ssh', severity: 'high', title: 'Connexion SSH directe en root', remediation: 'ssh.root-login',
    commands: [SSHD_T, SSHD_CFG],
    why: 'Un accès SSH direct au compte root offre à un attaquant un identifiant connu d\'avance : il n\'a plus qu\'à deviner un secret.',
    how: 'Mettre « PermitRootLogin no » (ou prohibit-password) dans sshd_config, après avoir vérifié qu\'un autre compte avec sudo fonctionne.',
    analyze(c) {
      const v = sshValue(c, 'permitrootlogin');
      if (v.error) return sshProblem(v);
      return SSH_OK_ROOT.has(v.value) ? pass(`PermitRootLogin ${v.value}`, [v.source]) : fail(`PermitRootLogin ${v.value} : la connexion directe en root est autorisée`, [v.source]);
    },
  },
  {
    id: 'ssh.password-auth', category: 'ssh', severity: 'medium', title: 'Authentification SSH par mot de passe', remediation: 'ssh.password-auth',
    commands: [SSHD_T, SSHD_CFG],
    why: 'Les mots de passe se devinent et se réutilisent ; une clé SSH ne se devine pas. Les serveurs exposés reçoivent des tentatives en continu.',
    how: 'Déployer des clés SSH, vérifier qu\'une connexion par clé fonctionne, puis mettre « PasswordAuthentication no ». Une exception se justifie si vous vous connectez volontairement par mot de passe.',
    analyze(c) {
      const v = sshValue(c, 'passwordauthentication');
      if (v.error) return sshProblem(v);
      return v.value === 'no' ? pass('PasswordAuthentication no', [v.source]) : fail(`PasswordAuthentication ${v.value} : les mots de passe sont acceptés`, [v.source]);
    },
  },
  {
    id: 'ssh.empty-passwords', category: 'ssh', severity: 'critical', title: 'Comptes sans mot de passe acceptés par SSH', remediation: 'ssh.empty-passwords',
    commands: [SSHD_T, SSHD_CFG],
    why: 'Si SSH accepte les mots de passe vides, tout compte qui n\'en a pas se connecte sans rien taper.',
    how: 'Mettre « PermitEmptyPasswords no » (c\'est la valeur par défaut d\'OpenSSH).',
    analyze(c) {
      const v = sshValue(c, 'permitemptypasswords');
      if (v.error) return sshProblem(v);
      return v.value === 'no' ? pass('PermitEmptyPasswords no', [v.source]) : fail(`PermitEmptyPasswords ${v.value}`, [v.source]);
    },
  },
  {
    id: 'ssh.weak-crypto', category: 'ssh', severity: 'medium', title: 'Algorithmes SSH obsolètes activés',
    commands: [SSHD_T],
    why: 'Des algorithmes anciens (3DES, RC4, MD5, échanges de clés SHA-1 faibles) affaiblissent la protection de la session.',
    how: 'Retirer les algorithmes listés de Ciphers, MACs et KexAlgorithms, ou mettre à jour OpenSSH dont les valeurs par défaut sont saines.',
    analyze({ r }) {
      const t = r(...SSHD_T);
      if (t.denied) return unverifiable('droits', 'la configuration effective (sshd -T) exige root : sudo -n indisponible');
      if (!usable(t)) return unverifiable(t.missing ? 'absent' : 'illisible', 'sshd -T a échoué ou n\'a rien rendu');
      const kv = parseSshdT(t.out);
      if (!kv.has('ciphers')) return unverifiable('illisible', 'sortie de sshd -T sans liste d\'algorithmes');
      const weak = [];
      for (const [name, bad] of [['ciphers', /^(3des-cbc|arcfour\d*|blowfish-cbc|cast128-cbc)$/], ['macs', /^(hmac-md5(-96)?|hmac-sha1-96)(-etm@openssh\.com)?$/], ['kexalgorithms', /^(diffie-hellman-group1-sha1|diffie-hellman-group-exchange-sha1)$/]]) {
        for (const a of String(kv.get(name) || '').split(',')) if (bad.test(a.trim())) weak.push(`${name} : ${a.trim()}`);
      }
      return weak.length ? fail(`${weak.length} algorithme(s) obsolète(s) activé(s)`, weak) : pass('aucun algorithme obsolète connu');
    },
  },
  {
    id: 'ssh.x11-forwarding', category: 'ssh', severity: 'low', profiles: ['server', 'pi'], title: 'Redirection X11 par SSH', remediation: 'ssh.x11-forwarding',
    commands: [SSHD_T, SSHD_CFG],
    why: 'La redirection X11 expose l\'affichage graphique du client à la machine distante ; un serveur n\'en a normalement pas besoin.',
    how: 'Mettre « X11Forwarding no ».',
    analyze(c) {
      const v = sshValue(c, 'x11forwarding');
      if (v.error) return sshProblem(v);
      return v.value === 'no' ? pass('X11Forwarding no', [v.source]) : fail(`X11Forwarding ${v.value}`, [v.source]);
    },
  },
  {
    id: 'ssh.max-auth-tries', category: 'ssh', severity: 'low', title: 'Nombre d\'essais d\'authentification SSH', remediation: 'ssh.max-auth-tries',
    commands: [SSHD_T, SSHD_CFG],
    why: 'Limiter les essais par connexion ralentit les attaques par devinette.',
    how: 'Mettre « MaxAuthTries 4 » (6 ou moins est acceptable).',
    analyze(c) {
      const v = sshValue(c, 'maxauthtries');
      if (v.error) return sshProblem(v);
      const n = Number.parseInt(v.value, 10);
      if (!Number.isInteger(n)) return unverifiable('illisible', `valeur inattendue : ${v.value}`);
      return n <= 6 ? pass(`MaxAuthTries ${n}`, [v.source]) : fail(`MaxAuthTries ${n} (au plus 6 attendu)`, [v.source]);
    },
  },
  // ---- Comptes
  {
    id: 'acct.uid0', category: 'accounts', severity: 'critical', title: 'Plusieurs comptes avec les droits de root (UID 0)',
    commands: [PASSWD],
    why: 'Tout compte d\'UID 0 a les pleins pouvoirs, quel que soit son nom : un second est presque toujours une porte dérobée.',
    how: 'Identifier le compte, comprendre pourquoi il existe, puis le supprimer ou lui donner un UID normal.',
    analyze({ r }) {
      const p = r(...PASSWD);
      if (!usable(p)) return unverifiable('illisible', '/etc/passwd illisible');
      const users = parsePasswd(p.out);
      if (!users.length) return unverifiable('illisible', '/etc/passwd sans ligne exploitable');
      const extra = users.filter((u) => u.uid === 0 && u.name !== 'root').map((u) => u.name);
      return extra.length ? fail(`${extra.length} compte(s) d'UID 0 autre(s) que root`, extra) : pass('seul root a l\'UID 0');
    },
  },
  {
    id: 'acct.empty-password', category: 'accounts', severity: 'critical', title: 'Comptes sans mot de passe',
    commands: [['sudo', '-n', 'awk', '-F:', '$2 == "" { print $1 }', '/etc/shadow']],
    why: 'Un compte au mot de passe vide peut être utilisé par n\'importe qui (console, su, parfois réseau).',
    how: 'Verrouiller le compte (passwd -l) ou lui définir un mot de passe fort.',
    analyze({ r }) {
      const a = r('sudo', '-n', 'awk', '-F:', '$2 == "" { print $1 }', '/etc/shadow');
      if (a.denied || (!a.ran && !a.missing)) return unverifiable('droits', 'lire /etc/shadow exige root (sudo -n indisponible) ; seul le nom des comptes concernés est lu, jamais les empreintes');
      if (a.missing) return unverifiable('absent', '/etc/shadow ou awk absent');
      if (!usable(a)) return unverifiable('illisible', 'lecture de /etc/shadow en échec');
      const names = lines(a.out);
      return names.length ? fail(`${names.length} compte(s) sans mot de passe`, names) : pass('aucun compte sans mot de passe');
    },
  },
  {
    id: 'acct.system-shell', category: 'accounts', severity: 'medium', title: 'Comptes système avec un interpréteur de connexion',
    commands: [PASSWD],
    why: 'Un compte de service qui peut ouvrir un shell est un point d\'appui inutile si le service est compromis.',
    how: 'Donner à ces comptes le shell /usr/sbin/nologin (usermod -s). Certains services (ex. une base de données) en ont besoin : justifiez alors une exception.',
    analyze({ r }) {
      const p = r(...PASSWD);
      if (!usable(p)) return unverifiable('illisible', '/etc/passwd illisible');
      const users = parsePasswd(p.out);
      if (!users.length) return unverifiable('illisible', '/etc/passwd sans ligne exploitable');
      const NOLOGIN = /(?:nologin|\/false|\/sync|\/shutdown|\/halt)$/;
      const bad = users.filter((u) => u.uid > 0 && u.uid < 1000 && !NOLOGIN.test(u.shell)).map((u) => `${u.name} (${u.shell})`);
      return bad.length ? fail(`${bad.length} compte(s) système avec un shell de connexion`, bad) : pass('les comptes système n\'ont pas de shell de connexion');
    },
  },
  {
    id: 'acct.duplicate-uid', category: 'accounts', severity: 'medium', title: 'UID partagés entre comptes',
    commands: [PASSWD],
    why: 'Deux comptes de même UID ont les mêmes droits sur les fichiers : l\'un peut agir sous l\'identité de l\'autre sans trace distincte.',
    how: 'Donner un UID unique à chaque compte puis corriger la propriété des fichiers.',
    analyze({ r }) {
      const p = r(...PASSWD);
      if (!usable(p)) return unverifiable('illisible', '/etc/passwd illisible');
      const users = parsePasswd(p.out);
      if (!users.length) return unverifiable('illisible', '/etc/passwd sans ligne exploitable');
      const by = new Map();
      for (const u of users) by.set(u.uid, [...(by.get(u.uid) || []), u.name]);
      const dup = [...by.entries()].filter(([, n]) => n.length > 1).map(([uid, n]) => `UID ${uid} : ${n.join(', ')}`);
      return dup.length ? fail(`${dup.length} UID partagé(s)`, dup) : pass('chaque compte a un UID unique');
    },
  },
  {
    id: 'acct.pass-max-days', category: 'accounts', severity: 'low', profiles: ['server'], title: 'Durée de vie maximale des mots de passe',
    commands: [['cat', '/etc/login.defs']],
    why: 'Sans durée maximale, un mot de passe volé reste valable indéfiniment.',
    how: 'Définir PASS_MAX_DAYS (par exemple 365) dans /etc/login.defs. Inutile si vous n\'utilisez que des clés SSH : exception justifiée.',
    analyze({ r }) {
      const f = r('cat', '/etc/login.defs');
      if (f.missing) return na('/etc/login.defs absent sur cette distribution', 'systeme');
      if (!usable(f)) return unverifiable('illisible', '/etc/login.defs illisible');
      const m = /^\s*PASS_MAX_DAYS\s+(\d+)/m.exec(f.out);
      if (!m) return fail('PASS_MAX_DAYS non défini (aucune limite)');
      const n = Number(m[1]);
      return n <= 365 ? pass(`PASS_MAX_DAYS ${n}`) : fail(`PASS_MAX_DAYS ${n} (365 ou moins attendu)`);
    },
  },
  // ---- sudo
  {
    id: 'sudo.nopasswd', category: 'sudo', severity: 'medium', title: 'Droits sudo sans mot de passe',
    commands: [['sudo', '-n', 'cat', '/etc/sudoers']],
    why: 'NOPASSWD donne les pleins pouvoirs à qui prend la main sur le compte, sans autre barrière.',
    how: 'Retirer NOPASSWD, ou le restreindre à des commandes précises. Limite : seul /etc/sudoers est lu, pas /etc/sudoers.d/.',
    analyze({ r }) {
      const s = r('sudo', '-n', 'cat', '/etc/sudoers');
      if (s.denied || (!s.ran && !s.missing)) return unverifiable('droits', 'lire /etc/sudoers exige root (sudo -n indisponible)');
      if (s.missing) return unverifiable('absent', 'sudo n\'est pas installé ou /etc/sudoers est absent');
      if (!usable(s)) return unverifiable('illisible', 'lecture de /etc/sudoers en échec');
      const hits = lines(s.out).filter((l) => !l.startsWith('#') && /\bNOPASSWD\b/.test(l));
      return hits.length ? fail(`${hits.length} règle(s) NOPASSWD dans /etc/sudoers`, hits) : pass('aucune règle NOPASSWD dans /etc/sudoers (sudoers.d non lu)');
    },
  },
  // ---- Pare-feu
  {
    id: 'fw.active', category: 'firewall', severity: 'high', title: 'Pare-feu actif', remediation: 'fw.enable',
    commands: [['systemctl', 'is-active', 'ufw'], ['systemctl', 'is-active', 'firewalld'], ['systemctl', 'is-active', 'nftables'], ['sudo', '-n', 'ufw', 'status'], ['sudo', '-n', 'nft', 'list', 'ruleset'], ['sudo', '-n', 'iptables', '-S']],
    why: 'Sans pare-feu, chaque service qui écoute est joignable depuis tout réseau qui atteint la machine.',
    how: 'Activer ufw, firewalld ou nftables avec une politique par défaut restrictive, en autorisant d\'abord SSH (voir le correctif guidé, qui pose un filet de retour arrière).',
    analyze({ r }) {
      const active = (u) => lines(r('systemctl', 'is-active', u).out)[0] === 'active';
      if (active('ufw')) return pass('ufw est actif');
      if (active('firewalld')) return pass('firewalld est actif');
      const ufw = r('sudo', '-n', 'ufw', 'status');
      if (usable(ufw) && /^Status:\s*active/mi.test(ufw.out)) return pass('ufw est actif (ufw status)');
      const nft = r('sudo', '-n', 'nft', 'list', 'ruleset');
      if (usable(nft) && /\bchain\b[\s\S]*\b(drop|reject|accept)\b/.test(nft.out) && /\bhook\s+input\b/.test(nft.out)) return pass('des règles nftables filtrent l\'entrée');
      const ipt = r('sudo', '-n', 'iptables', '-S');
      if (usable(ipt) && (/^-P INPUT (DROP|REJECT)/m.test(ipt.out) || /^-A INPUT /m.test(ipt.out))) return pass('des règles iptables filtrent l\'entrée');
      const checked = [ufw, nft, ipt].filter((x) => usable(x) || x.missing);
      if (checked.length === 3) return fail('aucun pare-feu actif (ufw, firewalld, nftables, iptables)');
      return unverifiable('droits', 'aucun pare-feu actif détecté sans root, et la lecture des règles (ufw, nft, iptables) exige root (sudo -n indisponible)');
    },
  },
  // ---- Services
  {
    id: 'svc.legacy', category: 'services', severity: 'high', title: 'Services réseau obsolètes actifs', remediation: 'svc.disable-legacy',
    commands: ['telnet.socket', 'telnetd', 'rsh.socket', 'rlogin.socket', 'rexec.socket', 'tftp.socket', 'tftpd-hpa', 'vsftpd'].map((u) => ['systemctl', 'is-active', u]),
    why: 'Telnet, rsh, TFTP et FTP en clair transmettent identifiants et données sans chiffrement.',
    how: 'Désactiver ces services (systemctl disable --now) et utiliser SSH / SFTP.',
    analyze({ r }) {
      const units = ['telnet.socket', 'telnetd', 'rsh.socket', 'rlogin.socket', 'rexec.socket', 'tftp.socket', 'tftpd-hpa', 'vsftpd'];
      const res = units.map((u) => [u, r('systemctl', 'is-active', u)]);
      if (res.every(([, x]) => x.missing && x.rc === 127)) return unverifiable('absent', 'systemd absent : impossible de lister les services actifs');
      const on = res.filter(([, x]) => lines(x.out)[0] === 'active').map(([u]) => u);
      return on.length ? fail(`${on.length} service(s) obsolète(s) actif(s)`, on) : pass('aucun service obsolète actif');
    },
  },
  {
    id: 'svc.exposed', category: 'services', severity: 'medium', title: 'Services sensibles joignables depuis le réseau',
    commands: [['ss', '-tulnH']],
    why: 'Une base de données, un cache ou une API d\'administration qui écoute sur toutes les interfaces est une cible directe.',
    how: 'Faire écouter ces services sur 127.0.0.1 (ou l\'adresse du réseau privé) ou les filtrer par le pare-feu.',
    analyze({ r }) {
      const s = r('ss', '-tulnH');
      if (s.missing) return unverifiable('absent', 'la commande ss est absente');
      if (!usable(s)) return unverifiable('illisible', 'ss -tulnH a échoué');
      const RISKY = { 21: 'FTP', 23: 'Telnet', 69: 'TFTP', 111: 'rpcbind', 139: 'NetBIOS', 445: 'SMB', 512: 'rexec', 513: 'rlogin', 514: 'rsh', 873: 'rsync', 2049: 'NFS', 2375: 'API Docker sans TLS', 3306: 'MySQL/MariaDB', 5432: 'PostgreSQL', 5984: 'CouchDB', 6379: 'Redis', 9200: 'Elasticsearch', 11211: 'Memcached', 27017: 'MongoDB' };
      const exposed = []; let total = 0; let parsed = 0;
      for (const l of lines(s.out)) {
        const f = l.split(/\s+/);
        if (f.length < 5) continue;
        const local = f[4];
        const i = local.lastIndexOf(':');
        if (i < 0 || !/^\d+$/.test(local.slice(i + 1))) continue;
        parsed += 1;
        const host = local.slice(0, i).replace(/^\[|\]$/g, '').replace(/%.*$/, '');
        const port = Number(local.slice(i + 1));
        if (host.startsWith('127.') || host === '::1') continue;
        total += 1;
        if (RISKY[port]) exposed.push(`${f[0]}/${port} ${RISKY[port]} sur ${host || '*'}`);
      }
      if (!parsed && lines(s.out).length) return unverifiable('illisible', 'sortie de ss non reconnue');
      return exposed.length ? fail(`${exposed.length} service(s) sensible(s) joignable(s) hors boucle locale`, exposed) : pass(`${total} port(s) à l'écoute hors boucle locale, aucun service sensible connu`);
    },
  },
  {
    id: 'svc.unneeded', category: 'services', severity: 'low', profiles: ['server', 'pi'], title: 'Services inutiles sur un serveur (impression, découverte réseau, rpcbind)', remediation: 'svc.disable-unneeded',
    commands: ['avahi-daemon', 'cups', 'rpcbind'].map((u) => ['systemctl', 'is-active', u]),
    why: 'Chaque service à l\'écoute agrandit la surface d\'attaque ; ceux-ci ne servent presque jamais sur un serveur.',
    how: 'Les désactiver (systemctl disable --now) si vous ne les utilisez pas.',
    analyze({ r }) {
      const res = ['avahi-daemon', 'cups', 'rpcbind'].map((u) => [u, r('systemctl', 'is-active', u)]);
      if (res.every(([, x]) => x.rc === 127)) return unverifiable('absent', 'systemd absent');
      const on = res.filter(([, x]) => lines(x.out)[0] === 'active').map(([u]) => u);
      return on.length ? fail(`${on.length} service(s) inutile(s) actif(s)`, on) : pass('aucun de ces services n\'est actif');
    },
  },
  // ---- Permissions
  {
    id: 'perm.sensitive-files', category: 'permissions', severity: 'high', title: 'Droits des fichiers de comptes', remediation: 'perm.sensitive-files',
    commands: [['stat', '-c', '%a %U %G %n', '/etc/passwd', '/etc/shadow', '/etc/group', '/etc/gshadow', '/etc/sudoers']],
    why: 'Si /etc/shadow ou /etc/sudoers est lisible par tous, n\'importe quel compte peut casser les mots de passe ou lire les droits.',
    how: 'chmod 644 /etc/passwd /etc/group ; chmod 640 /etc/shadow /etc/gshadow ; chmod 440 /etc/sudoers (propriétaire root).',
    analyze({ r }) {
      const s = r('stat', '-c', '%a %U %G %n', '/etc/passwd', '/etc/shadow', '/etc/group', '/etc/gshadow', '/etc/sudoers');
      const MAX = { '/etc/passwd': 0o644, '/etc/group': 0o644, '/etc/shadow': 0o640, '/etc/gshadow': 0o640, '/etc/sudoers': 0o440 };
      const seen = []; const bad = [];
      for (const l of lines(s.out)) {
        const m = /^([0-7]{3,4}) (\S+) (\S+) (\/etc\/\S+)$/.exec(l);
        if (!m || !(m[4] in MAX)) continue;
        seen.push(m[4]);
        const mode = Number.parseInt(m[1], 8);
        if ((mode & ~MAX[m[4]]) !== 0) bad.push(`${m[4]} : mode ${m[1]} (au plus ${MAX[m[4]].toString(8)})`);
        if (m[2] !== 'root') bad.push(`${m[4]} : propriétaire ${m[2]} (root attendu)`);
      }
      if (!seen.length) return unverifiable('illisible', 'stat n\'a rien rendu d\'exploitable');
      return bad.length ? fail(`${bad.length} écart(s) de droits`, bad) : pass(`droits corrects sur ${seen.length} fichier(s)`);
    },
  },
  {
    id: 'perm.sshd-config', category: 'permissions', severity: 'medium', title: 'Droits de la configuration SSH',
    commands: [['stat', '-c', '%a %U %G %n', '/etc/ssh/sshd_config']],
    why: 'Si un autre compte peut modifier sshd_config, il peut ouvrir ou fermer l\'accès à la machine.',
    how: 'chown root:root /etc/ssh/sshd_config ; chmod 600 (644 au plus).',
    analyze({ r }) {
      const s = r('stat', '-c', '%a %U %G %n', '/etc/ssh/sshd_config');
      const m = /^([0-7]{3,4}) (\S+) (\S+) \/etc\/ssh\/sshd_config$/m.exec(s.out || '');
      if (!m) return s.missing ? unverifiable('absent', 'sshd_config absent (serveur SSH non installé ?)') : unverifiable('illisible', 'stat illisible');
      const mode = Number.parseInt(m[1], 8);
      const probs = [];
      if (m[2] !== 'root') probs.push(`propriétaire ${m[2]}`);
      if (mode & 0o022) probs.push(`mode ${m[1]} modifiable par le groupe ou tous`);
      return probs.length ? fail(`sshd_config : ${probs.join(', ')}`) : pass(`sshd_config : mode ${m[1]}, propriétaire root`);
    },
  },
  {
    id: 'perm.world-writable', category: 'permissions', severity: 'medium', title: 'Fichiers de /etc modifiables par tous',
    commands: [['find', '/etc', '-xdev', '-maxdepth', '2', '-type', 'f', '-perm', '-0002']],
    why: 'Un fichier de configuration modifiable par n\'importe quel compte permet de détourner le système.',
    how: 'Retirer le droit d\'écriture général : chmod o-w <fichier>.',
    analyze({ r }) {
      const f = r('find', '/etc', '-xdev', '-maxdepth', '2', '-type', 'f', '-perm', '-0002');
      if (!f.ran || (f.rc !== 0 && !f.truncated)) return unverifiable(f.missing ? 'absent' : 'illisible', 'find a échoué');
      const files = lines(f.out).filter((l) => l.startsWith('/'));
      // Sortie énorme (tronquée) mais déjà accusatrice : c'est un échec. Tronquée ET vide : on ne peut rien affirmer.
      if (files.length) return fail(`${files.length}${f.truncated ? ' ou plus' : ''} fichier(s) modifiable(s) par tous`, files);
      return f.truncated ? unverifiable('illisible', 'sortie de find tronquée') : pass('aucun fichier de /etc modifiable par tous');
    },
  },
  // ---- Mises à jour
  {
    id: 'upd.automatic', category: 'updates', severity: 'medium', title: 'Mises à jour de sécurité automatiques', remediation: 'upd.automatic',
    commands: [['cat', '/etc/apt/apt.conf.d/20auto-upgrades'], ['systemctl', 'is-enabled', 'dnf-automatic.timer'], ['systemctl', 'is-enabled', 'dnf-automatic-install.timer']],
    why: 'Une faille corrigée mais non installée reste exploitable. L\'automatisation réduit ce délai.',
    how: 'Debian/Ubuntu : paquet unattended-upgrades ; Fedora/RHEL : dnf-automatic. Un hôte à mise à jour manuelle assumée justifie une exception.',
    analyze({ r, ctx }) {
      const fam = ctx.os.family;
      if (fam === 'debian') {
        const f = r('cat', '/etc/apt/apt.conf.d/20auto-upgrades');
        if (f.missing) return fail('unattended-upgrades non configuré (20auto-upgrades absent)');
        if (!usable(f)) return unverifiable('illisible', '20auto-upgrades illisible');
        return /APT::Periodic::Unattended-Upgrade\s+"1"/.test(f.out) ? pass('unattended-upgrades est activé') : fail('unattended-upgrades n\'est pas activé');
      }
      if (fam === 'rhel') {
        const on = ['dnf-automatic.timer', 'dnf-automatic-install.timer'].some((u) => lines(r('systemctl', 'is-enabled', u).out)[0] === 'enabled');
        return on ? pass('dnf-automatic est activé') : fail('dnf-automatic n\'est pas activé');
      }
      return na(`famille « ${fam} » : pas de mécanisme standard de mises à jour automatiques vérifié par Corvus`, 'systeme');
    },
  },
  {
    id: 'upd.reboot-required', category: 'updates', severity: 'medium', title: 'Redémarrage nécessaire',
    commands: [['test', '-e', '/var/run/reboot-required']],
    why: 'Un noyau ou une bibliothèque mis à jour n\'est pas actif tant que la machine n\'a pas redémarré : la faille reste ouverte.',
    how: 'Planifier un redémarrage (jamais automatique depuis Corvus sans votre confirmation).',
    analyze({ r, ctx }) {
      if (ctx.os.family !== 'debian') return na('détection du redémarrage nécessaire disponible pour Debian et dérivées seulement ici (voir Mises à jour pour les autres)', 'systeme');
      const t = r('test', '-e', '/var/run/reboot-required');
      if (!t.ran) return unverifiable('erreur', 'commande non exécutée');
      return t.rc === 0 ? fail('/var/run/reboot-required existe : un redémarrage est nécessaire') : (t.rc === 1 ? pass('aucun redémarrage en attente') : unverifiable('illisible', `test a rendu le code ${t.rc}`));
    },
  },
  // ---- Horloge
  {
    id: 'time.sync', category: 'time', severity: 'medium', title: 'Synchronisation de l\'horloge',
    commands: [['timedatectl', 'show', '--property=NTPSynchronized', '--property=NTP'], ...['chrony', 'chronyd', 'ntp', 'ntpd', 'systemd-timesyncd'].map((u) => ['systemctl', 'is-active', u])],
    why: 'Une horloge dérivante fausse les journaux, fait échouer TLS, TOTP et les signatures, et complique toute enquête.',
    how: 'Activer systemd-timesyncd, chrony ou ntpd (timedatectl set-ntp true).',
    analyze({ r }) {
      const t = r('timedatectl', 'show', '--property=NTPSynchronized', '--property=NTP');
      if (usable(t) && /NTPSynchronized=yes/.test(t.out)) return pass('horloge synchronisée (NTPSynchronized=yes)');
      const on = ['chrony', 'chronyd', 'ntp', 'ntpd', 'systemd-timesyncd'].filter((u) => lines(r('systemctl', 'is-active', u).out)[0] === 'active');
      if (on.length) return pass(`service de temps actif : ${on.join(', ')} (synchronisation non confirmée)`);
      if (!usable(t) && r('systemctl', 'is-active', 'chrony').rc === 127) return unverifiable('absent', 'ni timedatectl ni systemd : état de l\'horloge non vérifiable');
      return fail('aucun service de synchronisation de l\'horloge actif');
    },
  },
  // ---- Journalisation
  {
    id: 'log.persistent', category: 'logging', severity: 'low', title: 'Journaux conservés après redémarrage',
    commands: [['systemctl', 'is-active', 'rsyslog'], ['test', '-d', '/var/log/journal']],
    why: 'Des journaux perdus au redémarrage empêchent de comprendre ce qui s\'est passé juste avant un incident.',
    how: 'Créer /var/log/journal (journald persistant) ou installer rsyslog.',
    analyze({ r }) {
      const rs = r('systemctl', 'is-active', 'rsyslog');
      if (rs.rc === 127) return unverifiable('absent', 'systemd absent : journalisation non vérifiable');
      if (lines(rs.out)[0] === 'active') return pass('rsyslog est actif');
      const d = r('test', '-d', '/var/log/journal');
      if (d.ran && d.rc === 0) return pass('journald persistant (/var/log/journal)');
      return fail('ni rsyslog ni journal persistant : les journaux sont perdus au redémarrage');
    },
  },
  {
    id: 'log.auditd', category: 'logging', severity: 'low', profiles: ['server'], title: 'Audit système (auditd)',
    commands: [['systemctl', 'is-active', 'auditd']],
    why: 'auditd enregistre les actions sensibles (accès aux fichiers, élévations) pour les retrouver après coup.',
    how: 'Installer et activer auditd si votre exploitation le demande ; sinon justifiez une exception.',
    analyze({ r }) {
      const a = r('systemctl', 'is-active', 'auditd');
      if (a.rc === 127) return unverifiable('absent', 'systemd absent');
      return lines(a.out)[0] === 'active' ? pass('auditd est actif') : fail('auditd n\'est pas actif');
    },
  },
  // ---- Noyau
  {
    id: 'kern.aslr', category: 'kernel', severity: 'medium', title: 'Randomisation de l\'espace d\'adressage (ASLR)', remediation: 'kern.sysctl',
    commands: [['cat', '/proc/sys/kernel/randomize_va_space']],
    why: 'L\'ASLR rend l\'exploitation de nombreuses failles mémoire beaucoup plus difficile.',
    how: 'kernel.randomize_va_space = 2.',
    analyze({ r }) {
      const f = r('cat', '/proc/sys/kernel/randomize_va_space');
      if (!usable(f)) return unverifiable('illisible', 'valeur illisible');
      const n = Number.parseInt(f.out.trim(), 10);
      if (!Number.isInteger(n)) return unverifiable('illisible', `valeur inattendue : ${f.out.trim().slice(0, 20)}`);
      return n === 2 ? pass('randomize_va_space = 2') : fail(`randomize_va_space = ${n} (2 attendu)`);
    },
  },
  {
    id: 'kern.syncookies', category: 'kernel', severity: 'low', title: 'Protection contre l\'inondation SYN', remediation: 'kern.sysctl',
    commands: [['sysctl', '-n', 'net.ipv4.tcp_syncookies']],
    why: 'Les « SYN cookies » aident la machine à rester joignable sous une inondation de connexions TCP.',
    how: 'net.ipv4.tcp_syncookies = 1.',
    analyze({ r }) {
      const s = r('sysctl', '-n', 'net.ipv4.tcp_syncookies');
      if (s.missing) return unverifiable('absent', 'sysctl absent');
      if (!usable(s)) return unverifiable('illisible', 'sysctl a échoué');
      return s.out.trim() === '1' ? pass('tcp_syncookies = 1') : fail(`tcp_syncookies = ${s.out.trim().slice(0, 10)} (1 attendu)`);
    },
  },
  {
    id: 'kern.redirects', category: 'kernel', severity: 'low', profiles: ['server', 'pi'], title: 'Redirections ICMP acceptées', remediation: 'kern.sysctl',
    commands: [['sysctl', '-n', 'net.ipv4.conf.all.accept_redirects']],
    why: 'Accepter les redirections ICMP permet à un voisin du réseau de détourner le trafic de la machine.',
    how: 'net.ipv4.conf.all.accept_redirects = 0.',
    analyze({ r }) {
      const s = r('sysctl', '-n', 'net.ipv4.conf.all.accept_redirects');
      if (s.missing) return unverifiable('absent', 'sysctl absent');
      if (!usable(s)) return unverifiable('illisible', 'sysctl a échoué');
      return s.out.trim() === '0' ? pass('accept_redirects = 0') : fail(`accept_redirects = ${s.out.trim().slice(0, 10)} (0 attendu)`);
    },
  },
  {
    id: 'mac.enforced', category: 'kernel', severity: 'low', profiles: ['server', 'workstation'], title: 'Contrôle d\'accès obligatoire (AppArmor / SELinux)',
    commands: [['systemctl', 'is-active', 'apparmor'], ['getenforce']],
    why: 'AppArmor ou SELinux limitent ce qu\'un service compromis peut faire, même s\'il tourne avec des droits élevés.',
    how: 'Activer AppArmor (Debian/Ubuntu) ou passer SELinux en « enforcing » (Fedora/RHEL).',
    analyze({ r }) {
      if (lines(r('systemctl', 'is-active', 'apparmor').out)[0] === 'active') return pass('AppArmor est actif');
      const g = r('getenforce');
      if (usable(g) && /^Enforcing$/i.test(g.out.trim())) return pass('SELinux est en mode enforcing');
      if (usable(g) && /^(Permissive|Disabled)$/i.test(g.out.trim())) return fail(`SELinux : ${g.out.trim()}`);
      if (r('systemctl', 'is-active', 'apparmor').rc === 127 && g.missing) return unverifiable('absent', 'ni systemd ni SELinux : état non vérifiable');
      return fail('ni AppArmor ni SELinux actif');
    },
  },
  {
    id: 'brute.protection', category: 'services', severity: 'low', profiles: ['server', 'pi'], title: 'Protection contre la devinette de mots de passe (fail2ban)',
    commands: [['systemctl', 'is-active', 'fail2ban']],
    why: 'fail2ban bloque temporairement les adresses qui multiplient les échecs de connexion.',
    how: 'Installer et activer fail2ban, ou n\'accepter que les clés SSH (alors justifiez une exception).',
    analyze({ r }) {
      const a = r('systemctl', 'is-active', 'fail2ban');
      if (a.rc === 127) return unverifiable('absent', 'systemd absent');
      return lines(a.out)[0] === 'active' ? pass('fail2ban est actif') : fail('fail2ban n\'est pas actif');
    },
  },
];

// Le catalogue ne se charge QUE si chaque commande est de lecture seule et chaque identifiant unique.
const seen = new Set();
for (const c of DEFS) {
  if (seen.has(c.id)) throw new Error(`Contrôle en double : ${c.id}`);
  seen.add(c.id);
  if (!['critical', 'high', 'medium', 'low'].includes(c.severity)) throw new Error(`Gravité invalide : ${c.id}`);
  for (const a of c.commands) assertReadOnly(a);
  if (c.profiles) for (const p of c.profiles) if (!ALL.includes(p)) throw new Error(`Profil invalide : ${c.id}`);
  Object.freeze(c);
}

export const CHECKS = Object.freeze(DEFS);
export const CATEGORIES = Object.freeze({ ssh: 'SSH', accounts: 'Comptes', sudo: 'sudo', firewall: 'Pare-feu', services: 'Services', permissions: 'Permissions', updates: 'Mises à jour', time: 'Horloge', logging: 'Journalisation', kernel: 'Noyau et isolation' });
export const checkById = (id) => CHECKS.find((c) => c.id === id) || null;
