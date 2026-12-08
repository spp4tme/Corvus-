// Corrections guidées. Module PUR : il fabrique les ÉTAPES d'un playbook (le moteur de l'étape 1.3 les exécute : confirmation, prévisualisation,
// journal, jamais de secret avec un paramètre libre). Aucune commande ne contient de texte venu d'un utilisateur : seuls `rid` (identifiant hexadécimal
// choisi par Corvus) et, pour le pare-feu, `port` (entier lu dans la fiche de l'hôte) sont des paramètres.
//
// FILET DE RETOUR ARRIÈRE (corrections qui peuvent couper l'accès : SSH, pare-feu) — posé SUR L'HÔTE AVANT le changement.
// Tout vit dans un dossier PRIVÉ /var/lib/corvus-rb-<rid>/ (root, 700), jamais dans /var/tmp ni /tmp (audit 1.4.4) ; chaque étape échoue FERMÉE :
//   0. dossier créé sans -p puis vérifié (dossier, pas un lien, propriétaire attendu) ;
//   1. sauvegarde de la configuration ;
//   2. une minuterie détachée (nohup, insensible à la coupure de la session) qui, au bout de TIMER_SEC, restaure la sauvegarde et recharge le service ;
//   3. le changement, validé (`sshd -t`) ; en cas d'échec de validation, restauration immédiate ;
//   4. Corvus ouvre une NOUVELLE connexion : si elle réussit il désarme la minuterie, sinon la minuterie restaure l'accès toute seule.
// Aucune de ces corrections n'est jamais automatique (ni planifiée, ni déclenchée par une alerte) : `autoAutorise` reste faux.

export const TIMER_SEC = 180;
const PORT_RE = /^[1-9]\d{0,4}$/;
const RID_CHECK = 'case "$RID" in *[!a-f0-9]*) echo "identifiant de correction invalide"; exit 1;; esac; [ "${#RID}" -eq 16 ] || { echo "identifiant de correction invalide"; exit 1; }';

/** Dossier PRIVÉ du filet d'une correction sur l'hôte : créé et vérifié par la correction elle-même (voir `remediationCatalog`). Jamais dans /var/tmp ni /tmp. */
export const rbDir = (prefix, rid) => `${prefix || ''}/var/lib/corvus-rb-${rid}`;

/**
 * Propriétaire attendu du dossier du filet, comme expression shell : `0` (root, y compris via `sudo -n`) en production. Sans sudo (hôte simulé des
 * tests, où l'on n'est pas root), l'identité qui exécute les commandes. Valeur contrôlée : elle est insérée telle quelle dans un script.
 */
export function rbOwner({ owner, sudo } = {}) {
  const o = String(owner ?? (sudo === 'never' ? '$(id -u)' : '0'));
  if (!/^(\d{1,10}|\$\(id -u\))$/.test(o)) throw new Error('propriétaire du dossier du filet invalide');
  return o;
}

/** Variables communes : `$S` = « sudo -n » sauf si l'on est root (jamais de mot de passe demandé ni conservé). */
const head = (sudo) => (sudo === 'never' ? "S=''" : "S=''; [ \"$(id -u)\" = 0 ] || S='sudo -n'");

/**
 * @param {object} [o]
 * @param {string} [o.prefix] préfixe de chemin (vide en production ; un dossier temporaire dans les tests)
 * @param {string} [o.reload] commande de rechargement du service SSH
 * @param {string} [o.check] commande de validation de la configuration SSH (`sshd -t`)
 * @param {'auto'|'never'} [o.sudo] « never » : tests, hôte simulé sans sudo
 * @param {number} [o.timerSec]
 */
export function remediationCatalog({ prefix = '', reload = 'systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || service ssh reload', check = 'sshd -t', sudo = 'auto', timerSec = TIMER_SEC, owner } = {}) {
  const H = head(sudo);
  const CONF = `${prefix}/etc/ssh/sshd_config`;
  // --- Filet de retour arrière : dossier PRIVÉ (audit 1.4.4) -------------------------------------------------------------------------------
  // Plus aucun fichier du filet dans /var/tmp ni /tmp (dossiers partagés, inscriptibles par tous, noms prévisibles) : tout vit dans
  // /var/lib/corvus-rb-<rid>/ (bak, sh, pid), créé par `mkdir -m 700` SANS -p (échoue s'il existe déjà : un dossier posé à l'avance par un autre compte
  // n'est jamais réutilisé), puis vérifié (dossier, pas un lien, propriétaire attendu). Chaque étape échoue FERMÉE : sans filet vérifié, rien ne change.
  const OWN = rbOwner({ owner, sudo });
  const PRE = [
    'RID={{rid}}', RID_CHECK,
    `OWN=${OWN}`,
    `D="${prefix}/var/lib/corvus-rb-$RID"; BAK="$D/bak"; PIDF="$D/pid"; SCR="$D/sh"`,
    'die() { echo "$1"; exit 1; }',
    'own() { [ -e "$1" ] && [ ! -L "$1" ] && [ "$($S stat -c %u "$1")" = "$OWN" ]; }',
  ].join('\n');
  const MKDIR = [
    'cleanup() { $S rm -f "$BAK" "$PIDF" "$SCR" 2>/dev/null; $S rmdir "$D" 2>/dev/null; }',
    'abort() { echo "$1"; cleanup; exit 1; }',
    '$S mkdir -m 700 "$D" || die "dossier du filet impossible à créer (existe déjà ?) : arrêt avant tout changement"',
    '{ [ -d "$D" ] && own "$D"; } || abort "dossier du filet non conforme (lien ou propriétaire inattendu) : arrêt avant tout changement"',
  ].join('\n');
  /** Écriture du script de minuterie puis contrôles : il n'est lancé que s'il appartient à l'identité de root et n'est modifiable que par elle. */
  const WRITE = (lines) => [
    `printf '%s\\n' ${lines} | $S tee "$SCR" >/dev/null || abort "écriture du script de minuterie impossible : arrêt avant tout changement"`,
    '$S chmod 700 "$SCR" || abort "droits du script de minuterie impossibles à poser : arrêt avant tout changement"',
    '{ [ -f "$SCR" ] && own "$SCR"; } || abort "script de minuterie non conforme (absent, lien ou autre propriétaire) : arrêt avant tout changement"',
    'M=$($S stat -c %a "$SCR"); case "$M" in ""|*[!0-7]*) abort "droits du script de minuterie illisibles : arrêt avant tout changement";; esac',
    '[ $((0$M & 022)) -eq 0 ] || abort "script de minuterie modifiable par d\'autres que root : arrêt avant tout changement"',
  ].join('\n');
  /** Lancement, puis preuve que la minuterie TOURNE (PID écrit = processus vivant dont la ligne de commande contient bien notre script). */
  const LAUNCH = [
    `$S sh -c "nohup sh '$SCR' >/dev/null 2>&1 </dev/null & echo \\$! > '$PIDF'" || abort "lancement de la minuterie impossible : arrêt avant tout changement"`,
    'PID=$($S cat "$PIDF" 2>/dev/null); case "$PID" in ""|*[!0-9]*) abort "PID de la minuterie illisible : arrêt avant tout changement";; esac',
    '$S kill -0 "$PID" 2>/dev/null || abort "la minuterie ne tourne pas : arrêt avant tout changement"',
    `{ $S cat "/proc/$PID/cmdline" 2>/dev/null | tr '\\0' ' ' | grep -qF "$SCR"; } || abort "le processus de la minuterie n'est pas le script attendu : arrêt avant tout changement"`,
  ].join('\n');
  /** Avant le CHANGEMENT : le filet est toujours là et la minuterie tourne encore (sinon : aucune modification). */
  const VERIFY = (withBak) => [
    `{ [ -d "$D" ] && own "$D" && ${withBak ? '[ -f "$BAK" ] && own "$BAK" && ' : ''}[ -f "$SCR" ] && own "$SCR"; } || die "filet de retour arrière absent ou non conforme : aucune modification"`,
    'PID=$($S cat "$PIDF" 2>/dev/null); case "$PID" in ""|*[!0-9]*) die "minuterie introuvable : aucune modification";; esac',
    `{ $S kill -0 "$PID" 2>/dev/null && $S cat "/proc/$PID/cmdline" 2>/dev/null | tr '\\0' ' ' | grep -qF "$SCR"; } || die "la minuterie ne tourne plus : aucune modification"`,
  ].join('\n');

  /** Étapes « filet + changement d'une directive sshd ». */
  const sshdSetting = (key, value) => [
    {
      name: 'Poser le filet de retour arrière (sauvegarde + minuterie sur l\'hôte)',
      run: [H, PRE, MKDIR,
        `$S cp -p "${CONF}" "$BAK" || abort "sauvegarde de la configuration impossible : arrêt avant tout changement"`,
        `$S cmp -s "${CONF}" "$BAK" || abort "sauvegarde non conforme : arrêt avant tout changement"`,
        WRITE(`'sleep ${timerSec}' "cp -p '$BAK' '${CONF}' && { ${reload}; }" "rm -f '$BAK' '$PIDF' '$SCR'; rmdir '$D'"`), LAUNCH,
        `echo "Filet posé : la configuration sera restaurée dans ${timerSec} s si personne ne l'annule."`].join('\n'),
      timeoutSec: 60,
    },
    {
      name: `Régler ${key} sur ${value} (validé avant rechargement)`,
      run: [H, PRE, VERIFY(true),
        'TMP="$(mktemp)" || die "fichier temporaire impossible : aucune modification"',
        `{ echo "${key} ${value}"; grep -v -i -E "^[[:space:]]*${key}[[:space:]=]" "${CONF}"; } > "$TMP"`,
        `$S cp "$TMP" "${CONF}" || { rm -f "$TMP"; $S cp -p "$BAK" "${CONF}"; die "écriture de la configuration impossible : configuration d'origine remise"; }; rm -f "$TMP"`,
        `if ! $S ${check} 2>&1; then echo "Configuration refusée par sshd : restauration immédiate."; $S cp -p "$BAK" "${CONF}"; exit 1; fi`,
        `{ ${reload}; } 2>&1`,
        `echo "${key} ${value} appliqué."`].join('\n'),
      timeoutSec: 60,
    },
  ];

  const plain = (name, run) => [{ name, run: `${H}\n${run}`, timeoutSec: 120 }];

  return Object.freeze({
    'ssh.root-login': { title: 'Interdire la connexion SSH directe en root', cutsAccess: true, timer: true, steps: sshdSetting('PermitRootLogin', 'no'), undo: 'Remettre « PermitRootLogin » à sa valeur précédente (sauvegarde sur l\'hôte : /var/lib/corvus-rb-*/bak).' },
    'ssh.password-auth': { title: 'Désactiver l\'authentification SSH par mot de passe', cutsAccess: true, timer: true, steps: sshdSetting('PasswordAuthentication', 'no'), undo: 'Remettre « PasswordAuthentication yes ».' },
    'ssh.empty-passwords': { title: 'Refuser les mots de passe vides en SSH', cutsAccess: false, timer: true, steps: sshdSetting('PermitEmptyPasswords', 'no'), undo: 'Remettre « PermitEmptyPasswords yes ».' },
    'ssh.x11-forwarding': { title: 'Désactiver la redirection X11 par SSH', cutsAccess: false, timer: true, steps: sshdSetting('X11Forwarding', 'no'), undo: 'Remettre « X11Forwarding yes ».' },
    'ssh.max-auth-tries': { title: 'Limiter les essais d\'authentification SSH à 4', cutsAccess: false, timer: true, steps: sshdSetting('MaxAuthTries', '4'), undo: 'Remettre « MaxAuthTries 6 ».' },
    'fw.enable': {
      title: 'Activer le pare-feu ufw (SSH autorisé d\'abord)', cutsAccess: true, timer: true, needsPort: true,
      steps: [
        { name: 'Poser le filet de retour arrière (désactivation d\'ufw dans le délai)', run: [H, PRE, 'command -v ufw >/dev/null 2>&1 || die "ufw n\'est pas installé : correction non applicable."', MKDIR, WRITE(`'sleep ${timerSec}' 'ufw disable' "rm -f '$PIDF' '$SCR'; rmdir '$D'"`), LAUNCH, `echo "Filet posé : ufw sera désactivé dans ${timerSec} s si personne ne l'annule."`].join('\n'), timeoutSec: 60 },
        { name: 'Autoriser SSH puis activer ufw', run: [H, PRE, VERIFY(false), '$S ufw allow {{port}}/tcp 2>&1 && $S ufw --force enable 2>&1'].join('\n'), timeoutSec: 60 },
      ],
      undo: 'sudo ufw disable',
    },
    'svc.disable-legacy': { title: 'Désactiver les services réseau obsolètes (telnet, rsh, tftp, ftp)', cutsAccess: false, timer: false, steps: plain('Désactiver les services obsolètes actifs', 'for u in telnet.socket telnetd rsh.socket rlogin.socket rexec.socket tftp.socket tftpd-hpa vsftpd; do if systemctl is-active --quiet "$u" 2>/dev/null; then $S systemctl disable --now "$u" 2>&1 && echo "désactivé : $u"; fi; done'), undo: 'systemctl enable --now <service>' },
    'svc.disable-unneeded': { title: 'Désactiver les services inutiles (avahi, cups, rpcbind)', cutsAccess: false, timer: false, steps: plain('Désactiver les services inutiles actifs', 'for u in avahi-daemon cups rpcbind; do if systemctl is-active --quiet "$u" 2>/dev/null; then $S systemctl disable --now "$u" 2>&1 && echo "désactivé : $u"; fi; done'), undo: 'systemctl enable --now <service>' },
    'perm.sensitive-files': { title: 'Rétablir les droits des fichiers de comptes', cutsAccess: false, timer: false, steps: plain('Rétablir les droits', 'for f in /etc/passwd /etc/group; do [ -e "$f" ] && $S chown root "$f" && $S chmod 644 "$f"; done\nfor f in /etc/shadow /etc/gshadow; do [ -e "$f" ] && $S chown root "$f" && $S chmod 640 "$f"; done\n[ -e /etc/sudoers ] && $S chown root /etc/sudoers && $S chmod 440 /etc/sudoers\necho "droits rétablis"'), undo: 'Aucune : ces droits sont les valeurs attendues.' },
    'kern.sysctl': { title: 'Durcir le noyau (ASLR, SYN cookies, redirections ICMP)', cutsAccess: false, timer: false, steps: plain('Écrire /etc/sysctl.d/99-corvus.conf et l\'appliquer', 'printf "%s\\n" "kernel.randomize_va_space = 2" "net.ipv4.tcp_syncookies = 1" "net.ipv4.conf.all.accept_redirects = 0" | $S tee /etc/sysctl.d/99-corvus.conf >/dev/null\n$S sysctl --system 2>&1 | tail -n 5'), undo: 'Supprimer /etc/sysctl.d/99-corvus.conf puis sysctl --system.' },
    'upd.automatic': { title: 'Activer les mises à jour de sécurité automatiques (Debian/Ubuntu : unattended-upgrades)', cutsAccess: false, timer: false, steps: plain('Activer unattended-upgrades', 'printf "%s\\n" \'APT::Periodic::Update-Package-Lists "1";\' \'APT::Periodic::Unattended-Upgrade "1";\' | $S tee /etc/apt/apt.conf.d/20auto-upgrades >/dev/null\necho "unattended-upgrades activé (le paquet unattended-upgrades doit être installé)"'), undo: 'Remettre « Unattended-Upgrade "0" » dans /etc/apt/apt.conf.d/20auto-upgrades.' },
  });
}

/** Définition de paramètres du playbook d'une correction. */
export const paramDefs = (r) => [{ name: 'rid', type: 'string', max: 24, required: true, label: 'Identifiant de correction' }, ...(r.needsPort ? [{ name: 'port', type: 'int', min: 1, max: 65535, required: true, label: 'Port SSH' }] : [])];

export const validPort = (n) => Number.isInteger(n) && PORT_RE.test(String(n)) && n <= 65535;
