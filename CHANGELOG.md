# Changelog

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/). Les versions suivent [SemVer](https://semver.org/lang/fr/).
Publier une version : mettre à jour ce fichier, `package.json` et `agent/Cargo.toml`, puis `git tag vX.Y.Z && git push origin vX.Y.Z`
(le workflow `.github/workflows/release.yml` fait le reste).

## [Non publié]

## [1.4.4] - 2026-12-08

Correctif de sécurité (gravité **moyenne**) du filet de retour arrière des corrections guidées, et un défaut d'interface (onglets de la vue Admin) à l'origine d'un test instable.
Les mises à jour de dépendances fusionnées depuis la 1.4.3 (ws, sha2, sysinfo, tungstenite 0.30 et les actions GitHub) sont dans cette version.

### Sécurité
- **Moyenne — chemins prévisibles dans `/var/tmp`** : le filet de retour arrière posait sa sauvegarde, son script de minuterie et son PID dans `/var/tmp/corvus-rb-<rid>.{bak,sh,pid}`, dossier **partagé** dont
  l'identifiant se lit dans `ps`. Un compte local hostile pouvait créer ces fichiers (ou des liens) avant root : si l'écriture du script échouait, `nohup sh "$SCR"` **exécutait en root le script de l'attaquant** ;
  `cp -p` pouvait écraser un fichier arbitraire ; `#disarm` pouvait faire tuer un processus qui n'était pas le sien.
  **L'exploitation exige un compte local hostile sur l'hôte cible** ; les protections du noyau (`fs.protected_regular`, `fs.protected_symlinks`) en couvrent une partie selon la distribution, **pas tous les cas**
  (Alpine, noyaux sans systemd).
  Corrigé : dossier **privé** `/var/lib/corvus-rb-<rid>/` créé par `mkdir -m 700` sans `-p` puis vérifié (dossier, pas un lien, propriétaire root) ; plus aucun fichier du filet dans `/var/tmp` ni `/tmp` ; chaque étape
  **échoue fermée** (rien n'est modifié sans filet posé *et* minuterie vérifiée vivante) ; script de minuterie contrôlé (propriétaire, droits) avant lancement ; `#disarm` ne tue que le processus qu'il a lancé
  (`/proc/<pid>/cmdline`), sinon résultat « inconnu ». Même traitement pour `fw.enable`. Détails : `docs/audit-1.4.0.md` (suivi 1.4.4).
  *Essayé avec un hôte simulé (faux sshd, vrai bash) et la CI Linux, **pas** sur un vrai hôte avec un vrai `sshd`. Le retour arrière sur un hôte réel reste non éprouvé.*

### Corrigé
- Une correction qui s'arrêtait avant tout changement (filet impossible à poser) était annoncée « retour arrière déjà effectué » (`rolled-back`) : elle est maintenant « échec », avec l'explication.
- **Vue Admin** : la réponse tardive d'un onglet ou d'un hôte déjà quitté (par exemple « Services », lent) pouvait **remplacer l'onglet affiché**. Chaque rendu écrit désormais dans son propre conteneur. C'était la
  cause du test instable « barre de commande… vues Commandes / Admin » (`test/ui.test.js`), qui échouait sous charge.

### Tests
- `test/posture-fixes.test.js` : 10 tests ajoutés pour le filet (dont 2 sautés sous Windows sans mode développeur : liens symboliques) ; `test/ui.test.js` : « admin : la réponse tardive… » (réponses retenues par une
  barrière, sans délai).
- Sous Windows (Git Bash/NTFS), les modes POSIX ne sont pas émulés : les tests retirent `-m 700` de `mkdir` et simulent `tee` ou `stat` en modifiant le texte de la commande ; le vrai `mkdir -m 700` est exécuté par la CI Linux.

## [1.4.3] - 2026-12-08

Correctif de sécurité des dépendances de l'agent. Même contenu fonctionnel que la 1.4.2.

### Sécurité
- **`serde_json` 1.0.154 → 1.0.157** dans l'agent (RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659, publiés le 6 décembre 2026) : un `RawValue` désérialisé depuis une `Map`
  sans validation JSON, un dépassement de pile par `RawValue` imbriqué malgré la limite de profondeur, et un message d'erreur non UTF-8 pour une clé booléenne.
  **Exposition de l'agent faible** : il ne désérialise que des messages signés de son propre serveur Corvus, sans `RawValue` ni table à clé booléenne. Corrigé quand même : `cargo audit`
  faisait échouer la CI (étiquette `v1.4.2`) et les binaires de la 1.4.2 embarquent encore la version concernée, d'où cette publication. Seule cette ligne change dans `Cargo.lock`.
- Aucun avis sur les 160 paquets Rust du verrou après correction (contrôle OSV) ; `npm audit` inchangé (aucune vulnérabilité haute ou critique).

## [1.4.2] - 2026-12-01

**Notifications au choix.** Jusqu'ici, seules les alertes et la séquence « commande terminée » d'un terminal produisaient une notification, et
un appareil pouvait afficher la mauvaise (voir *Corrigé*). Désormais **chaque événement du journal et chaque alerte** peut être notifié, et
chaque compte choisit ce qu'il reçoit. Audit : `docs/audit-1.4.2.md`.

### Ajouté
- **Centre de notifications** : *Réglages → Notifications → Que recevoir ?*, une case par catégorie (28, une par type du journal) et par événement
  nommé (environ 80). Défauts sobres : alertes, sécurité, comptes, sauvegardes et résultats d'opérations longues activés ; actions courantes coupées.
  Un compte ne reçoit que ce que le journal lui montrerait (droits revérifiés à la livraison) ; ses propres actions ne lui sont pas notifiées,
  sauf le résultat d'une opération longue (réglable). Alertes critiques toujours envoyées. Au plus 20 notifications par minute et par compte,
  puis un résumé. Routes `GET/PUT/DELETE /api/notifications/prefs` (son propre compte ; remise par défaut confirmée ; journalisées). Migration 9.
- **« Hôte de nouveau joignable »** : nouvel événement quand un hôte revient après une interruption qui avait levé une alerte.
- **Alertes par hôte** : case « Recevoir les alertes et notifications de cet hôte » dans le réglage de l'hôte (administrateur de l'hôte ; badge « alertes coupées » sur sa carte).
  Décochée, les alertes non critiques de l'hôte restent dans l'historique et le journal, mais sont acquittées d'office : ni notification, ni bannière. Les alertes **critiques** (rançongiciel, fichier piège…) passent toujours ;
  les déclencheurs d'automatisation sur alerte restent actifs.
- **« Tout acquitter »** dans la vue Journal : les alertes ouvertes (celles de la bannière « ⚠ N alertes ») s'acquittent d'un coup, après confirmation (`POST /api/alerts/ack-all`, `confirm: true` exigé côté serveur, rôle « operator »).
  Un compte restreint n'acquitte que les alertes de ses hôtes ; au plus 5 000 par appel ; une seule entrée de journal avec le décompte par type. Rien n'est supprimé.

### Corrigé
- **Une notification pouvait afficher le mauvais contenu** : le serveur ne gardait qu'**une** « dernière notification » pour tous les comptes et
  appareils ; deux événements rapprochés, ou un appareil d'un compte sans accès, donnaient la notification d'un autre événement ou le texte générique
  « Une commande est terminée », et chaque notification remplaçait la précédente. Chaque appareil a maintenant sa file (50 au plus, 15 min) et
  chaque notification sa propre étiquette. À chaque push, l'appareil récupère **tout** ce qui l'attend (une notification non récupérée ne
  décale plus les suivantes : constaté sur un vrai téléphone, qui affichait le test précédent au lieu du nouvel événement).
- **Sécurité (audit 1.4.2, faible)** : une notification en attente restait lisible par un compte dont l'accès à l'hôte avait été retiré, ou qui
  avait été désactivé, entre-temps ; les droits sont revérifiés à la livraison.
- **Supprimer un hôte laissait son agent enrôlé** : orphelin, il continuait de s'authentifier et levait une alerte « Agent de un hôte hors ligne » toutes les heures. L'agent est désormais révoqué avec l'hôte ;
  un agent déjà orphelin est refusé (journalisé une fois par démarrage) et n'alerte plus. Pour un agent orphelin existant : le révoquer dans la page Agents.

## [1.4.1] - 2026-11-30

Même contenu que 1.4.0 ; ne corrige que la publication. L'étiquette `v1.4.0` n'a donné **aucune release GitHub** : le job macOS (expérimental) n'a jamais obtenu de runner et a été **annulé**, et `publier`
ne tolérait qu'un *échec* de ce job, pas une annulation. (L'image Docker `1.4.0` a bien été publiée ; l'étiquette `v1.4.0` est conservée.) Aussi dans cette version : le correctif de la minuterie de retour arrière (ci-dessous).

### Corrigé
- **Publication** : `publier` n'exige plus que Linux et Windows ; macOS reste facultatif quel que soit son résultat (échec, annulation, absence).
- **Une correction guidée dont la minuterie de retour arrière avait déjà tourné** (hôte lent, délai court) était déclarée « appliquée » alors que la configuration d'origine était revenue ; elle est maintenant annulée (« rolled-back »).

## [1.4.0] - 2026-11-29

**Audit de conformité et gestion des correctifs.** Chaque hôte Linux reçoit un **score de posture** (SSH, comptes, sudo, pare-feu, services, permissions, mises à jour, horloge, journalisation, noyau) avec des corrections proposées, et Corvus
liste et **applique** les mises à jour après confirmation. Les contrôles sont **inspirés de bonnes pratiques** : ils ne reprennent aucun benchmark (CIS, STIG…) et n'attestent la conformité à aucun. Audit : `docs/audit-1.4.0.md`.

### Ajouté
- **Audit de posture, en lecture seule par construction** : un contrôle est une liste d'arguments (jamais un texte shell), mise entre quotes par Corvus et validée contre une **liste blanche fermée** au chargement et à chaque exécution.
  29 contrôles Linux ; un seul aller-retour SSH par hôte ; les empreintes de mots de passe ne quittent jamais l'hôte ; rien de brut n'est conservé.
- **Verdicts distincts** : conforme, non conforme, **non vérifiable** (sans `sudo -n`, outil absent, sortie illisible), **non applicable** (hors profil, Windows, « agent seul »), **exception justifiée**. Les trois derniers ne pénalisent pas le score
  mais sont comptés et montrés ; une **couverture** accompagne le score ; rien de mesurable = pas de score.
- **Historique, différences entre audits, comparaison du parc** (les hôtes non auditables sont exclus de la moyenne), **trois profils** (poste de travail, serveur, Raspberry Pi), **exceptions justifiées** (justification obligatoire et journalisée, visible dans les rapports).
- **Mises à jour des hôtes** : gestionnaire détecté (apt, dnf/yum, apk, pacman, zypper), mises à jour en attente, correctifs de sécurité, redémarrage nécessaire, dernière mise à jour ; **application confirmée**, sur un hôte ou un groupe (tous les hôtes accordés),
  fenêtre de maintenance facultative, sortie en direct, annulation sûre **entre deux transactions**, un verrou par hôte, **jamais de redémarrage automatique**, verrous dpkg/rpm expliqués et jamais forcés.
- **Corrections guidées** par le moteur des playbooks : confirmation renforcée (nom de l'hôte retapé), **filet de retour arrière posé sur l'hôte avant le changement** (sauvegarde + minuterie détachée), vérification de l'accès par une **nouvelle connexion** ;
  jamais automatiques.
- **Rapports** HTML autonomes et imprimables (aucun script, aucune ressource externe, CSP stricte, contenu d'hôte échappé, sans secret ni adresse) et JSON, par hôte et pour le parc.
- **Écran « Conformité »** (parc, hôte, filtre de gravité, historique, corrections, exceptions, mises à jour) ; hôtes Windows et « agent seul » grisés avec leur raison.
- Nouvelle option de `pool.exec` : `onData`, pour la diffusion en direct de la sortie.

### Sécurité
- **(Haute, audit 1.4) Les playbooks de correction étaient des playbooks ordinaires** : un opérateur accordé sur l'hôte pouvait les lancer par la route générique, sans le nom d'hôte retapé, sans l'exigence « administrateur de l'hôte » et sans la vérification
  de l'accès, avec un paramètre libre servant dans des chemins de fichiers. Ils sont maintenant **réservés** (préfixe « Posture-fix »), refusés par la route générique, invisibles des opérateurs, non modifiables à la main ; les scripts valident leur identifiant.
- **Un démon système critique n'est plus jamais gelé automatiquement, même si l'agent le désigne.** Lors d'un essai réel (25/11), un ancien
  agent avait désigné PostgreSQL comme « écrivain principal » d'une attaque simulée : le gel automatique l'a figé. L'attribution avait été
  corrigée côté agent (`96034f4`), mais rien d'autre ne protégeait la base. Deux barrières de plus :
  - **serveur** : le gel automatique (anti-ransomware et anomalie à heure creuse) refuse un démon critique ; l'alerte indique « gel
    automatique refusé », le journal note `auto-freeze-refused` ; l'isolement réseau s'applique normalement ;
  - **agent** : `proc.freeze` refuse un démon critique (« Arrêter » reste possible).
- **Démon critique = nom connu ET binaire dans `/usr`, `/bin`, `/sbin` ou `/lib`** (côté serveur et agent, y compris pour désigner
  l'écrivain). Avant, le nom seul suffisait : un rançongiciel nommé `postgres` lancé depuis `/tmp` n'était jamais désigné ni gelé.
- **L'arrêt d'urgence d'un opérateur est borné à ses lancements** et à ceux dont tous les hôtes lui sont accordés (avant : il pouvait interrompre n'importe quel lancement).

### Corrigé
- **Agent : `ed25519-dalek` 2 → 3** (donc `curve25519-dalek` 4.1.3 → 5.1.0) pour l'avis RUSTSEC-2026-0620 (bogue d'arithmétique du backend AVX-512), publié le jour de la release et qui rendait la CI rouge. Aucun changement de protocole (signatures Ed25519
  standard) ; la graine de la clé de l'agent est tirée de `OsRng`. Dépendance changée sans nouvelle dépendance ajoutée.
- **Des tests pouvaient être annulés en silence** (minuterie du délai total de l'exécuteur de playbooks laissant Node terminer) : le minuteur garde maintenant la boucle d'événements, et `npm test` échoue si « cancelled » n'est pas 0.

### Pas fait / limites
- **Aucune vraie machine Debian, Fedora, Alpine, Arch ou SUSE n'a été testée** : les sorties des contrôles et des gestionnaires de paquets sont simulées d'après la documentation. Le retour arrière n'a été éprouvé qu'avec un hôte simulé (faux sshd, vrai bash), pas sur un vrai `sshd`.
- **Instantané avant mise à jour (Proxmox, Rembobiner) : non intégré**, l'option est refusée.
- Contrôles « non vérifiables » sans `sudo -n` ; `sudoers.d/` non lu ; redémarrage nécessaire non détecté hors apt et dnf ; sécurité seulement impossible avec apt, yum, apk, pacman.

## [1.3.1] - 2026-11-28

Correctif d'interface, trouvé en essayant un PC Windows suivi par un hôte « agent seul » : l'agent fonctionnait (connecté, métriques envoyées) mais l'interface n'affichait rien.

### Corrigé
- **Sur ordinateur, la barre latérale n'avait pas Agents, Rembobiner, Radiographie, Playbooks, Comparer ni Services web.** Ces écrans n'existaient que dans « Plus », page réservée au mobile : ils étaient
  inaccessibles autrement que par l'adresse. Ils sont maintenant dans la barre latérale (grands écrans) ; **« Plus » (mobile) liste aussi Playbooks**, que j'avais oublié en 1.3.
- **Un hôte « agent seul » n'avait aucun écran de métriques** : Supervision est bâti sur SSH et l'excluait depuis la 1.2.5, alors que les métriques de l'agent étaient bien stockées. Supervision propose
  maintenant ces hôtes et affiche **ce que l'agent envoie** (CPU, mémoire, swap, réseau, disques, charge ; tuiles et graphiques, période au choix, rafraîchi toutes les 30 s), en disant si l'agent est en
  ligne ou hors ligne. Pas d'onglets SSH (processus, Docker) pour ces hôtes : les processus sont dans Radiographie, les changements de fichiers dans Rembobiner.
- La carte d'un hôte « agent seul » avec agent a des raccourcis **Métriques, Radiographie, Rembobiner**.

### Pas fait
- Le navigateur de fichiers (Fichiers) reste SSH : un hôte « agent seul » n'a pas de navigation de fichiers, seulement l'historique des changements (Rembobiner) sur les dossiers surveillés.

## [1.3.0] - 2026-11-28

**Playbooks** : des scripts nommés, versionnés, lancés sur un ou plusieurs hôtes, à la main, sur planning ou sur déclencheur. C'est l'endroit le plus dangereux de Corvus
(des commandes s'exécutent sur vos machines sans que personne ne regarde) : **tout est désactivé par défaut**, tout est borné, tout est journalisé. Audit : `docs/audit-1.3.0.md`.

### Ajouté
- **Interrupteur général `automation.enabled`** (faux par défaut, visible dans l'interface, journalisé à chaque changement). Éteint : rien ne se lance, ni à la main, ni sur planning, alerte ou
  webhook, et ce qui tourne est interrompu. **Arrêt d'urgence** (un opérateur peut le demander) et annulation d'un lancement (son auteur ou un administrateur).
- **Playbooks** (`/api/automation/playbooks`, écran « Playbooks ») : étapes séquentielles ou parallèles (concurrence bornée par hôte et globale), délai maximal par commande et par lancement,
  sortie bornée et **masquée**, pas de reprise automatique. Un playbook s'exécute **sur l'hôte cible par SSH**, jamais dans le processus Corvus. Versions conservées (qui, quand, différence,
  retour en arrière = nouvelle version). Éditeur texte à **validation en direct** (rien n'est écrit).
- **Paramètres typés** (texte borné, entier, choix, hôte, chemin) **injectés échappés** (quotes POSIX) ; un modèle est **refusé** si un paramètre tombe entre quotes, dans un backtick, un commentaire
  ou avec un heredoc. **Secrets nommés** dans le coffre (`{{secret.NOM}}`) : transmis sur l'entrée standard (jamais dans une ligne de commande), masqués dans toute sortie, jamais journalisés.
- **Risque calculé par le serveur** (`risk.js`) : un playbook risqué exige `confirm: true` ; un playbook « danger » exige en plus une **prévisualisation** récente quand l'agent d'un hôte en propose une.
  Étapes d'agent : seulement des actions **nommées et existantes** (`xray.live`, `net.status`, `net.isolate`, `net.release`, `preview.run`), jamais de nouvelle ; les capacités annoncées par l'agent sont respectées.
- **Droits** : l'administrateur crée et modifie ; un opérateur lance seulement les playbooks dont **tous** les hôtes cibles lui sont accordés au niveau opérateur (sinon 404) ; un lecteur lit l'historique des hôtes qu'il voit.
  **Hôtes Windows** et hôtes **« agent seul »** refusés comme cibles de commandes, à la création **et à chaque exécution**.
- **Planification** (cron pur, 5 champs, **fuseau horaire obligatoire**, heure d'été/hiver gérée : heure inexistante sautée, heure répétée déclenchée une fois), fenêtres de maintenance, intervalle minimal de
  5 minutes, **jamais de rattrapage** après une panne (tolérance de 2 minutes). Exige un playbook `autoAutorise` (faux par défaut), jamais « danger ».
- **Déclencheurs** : (a) alerte → playbook par **liste d'autorisations** explicite, repos, **coupe-circuit** (N déclenchements en M minutes → désactivé + alerte critique), aucune boucle possible ;
  (b) **webhook entrant** `POST /api/hooks/run` (jeton `cvu_hk_…` limité à un playbook, signature HMAC, horodatage ±5 min, anti-rejeu, limites par IP et par jeton, refus uniformes) ;
  (c) **webhook sortant** (n8n…) signé, sans redirection, sans sortie ni paramètre.
- **Interface** : liste, éditeur, lancement avec confirmation, historique avec sortie par hôte (affichée comme **texte**), état en direct par **WebSocket authentifié** (`/ws/automation`, sans sortie,
  filtré par hôtes visibles), arrêt d'urgence ; hôtes indisponibles grisés avec l'explication.

### Sécurité
- **Haute** : un secret pouvait partir vers une destination choisie par celui qui lance le playbook (`curl -H {{secret.TOKEN}} {{url}}`). Une commande qui utilise un secret n'accepte plus de
  paramètre libre (texte, chemin, hôte). Détail et vérifications : `docs/audit-1.3.0.md`.
- Le lancement d'un playbook et l'arrêt d'urgence sont soumis au plafond **strict** du limiteur de débit (comme les sauvegardes) ; le webhook entrant, public, a ses propres limites.

### Modifié
- `pool.exec` accepte un `AbortSignal` (la commande distante reçoit `KILL`) ; `Alerts.raise` appelle un crochet facultatif (déclencheurs) ; migrations 5 et 6.

### Pas validé / limites
- Playbooks exécutés **seulement contre le faux sshd** (vrai `bash`), jamais sur un vrai hôte Linux ni un Raspberry Pi ; webhooks essayés en local (pas via Tailscale Serve, pas avec n8n réel) ;
  cron testé avec Paris et New York ; prévisualisation « danger » testée avec un faux agent. Le masquage des secrets ne peut pas attraper une commande qui encode elle-même le secret.

### Corrigé
- **Release : une panne du job macOS (expérimental) n'empêche plus de publier Linux et Windows.** `agent-macos` est en `continue-on-error` (et `fail-fast: false` : une architecture
  ne fait plus annuler l'autre). `publier` continue de l'**attendre** (on ne le retire pas de `needs` : sans cela la publication pourrait partir avant les binaires macOS, même quand
  ils réussissent) mais n'est plus bloqué par son échec. Les binaires macOS ne sont joints, et annoncés dans les notes, que **s'ils existent** ; sinon les notes le disent et le
  workflow émet un avertissement. *Non rejoué en conditions réelles (le workflow ne tourne que sur un tag) : la logique shell des notes est testée en local, la syntaxe YAML est validée.*

## [1.2.5] - 2026-11-28

### Ajouté
- **Hôte « agent seul »** : une machine suivie **uniquement par l'agent Corvus**, sans aucun accès SSH. Méthode d'authentification **« Aucune (agent seul) »** : seul l'alias est
  obligatoire (l'adresse est facultative, pour l'affichage), **ni utilisateur, ni mot de passe, ni clé**. Pensé pour un PC Windows ou un Mac que l'on ne veut pas ouvrir en SSH.
  - **Aucune connexion SSH ne part jamais vers un tel hôte** : test, terminal, fichiers, Git, supervision par SSH, Docker, copie d'hôte à hôte répondent `409 AGENT_ONLY` (garde unique dans
    `connectConfig`). La sonde de disponibilité l'ignore : il n'est jamais déclaré « injoignable » (c'est l'agent qui dit s'il est en ligne). Vérifié par un faux « port SSH » qui compte
    les connexions entrantes : zéro.
  - **Aucun secret SSH** n'est accepté ni stocké (`400` si un mot de passe, une clé ou une passphrase est fourni).
  - **Passer un hôte existant en « agent seul » efface ses secrets SSH** : irréversible, donc `confirm: true` exigé côté serveur (`CONFIRM_REQUIRED`) et écran de confirmation dans
    l'interface ; annuler ne change rien. Création et changement de méthode restent réservés à l'**administrateur** (testé avec un opérateur et un lecteur, variantes de casse et « / » final).
  - Interface : carte avec le badge « agent seul » (pas de faux « secret manquant »), sans Terminal / Fichiers / Claude Code / Tester, avec un bouton vers l'écran Agents ; absent des
    sélecteurs d'hôte des écrans qui ouvrent du SSH ; proposé dans « Installer un agent » ; journal sans « () » ni secret.
  - L'agent (métriques, processus, fichiers surveillés, Rembobiner, Radiographie) fonctionne normalement sur un hôte agent seul. *Testé avec le **vrai binaire de l'agent** (enrôlement, en ligne, métriques, Radiographie ; SSH refusé en 409), un faux port SSH et un vrai
    navigateur, sur Windows ; pas sur Linux ni macOS réels.*

### Corrigé (installation du serveur Corvus sous Windows, `deploy/windows/`)
Premier essai réel du script sur un Windows 11 (2026-11-28) : **trois défauts**, tous corrigés et couverts par `test/install-windows-server.test.js`.
- **Le serveur mourait une seconde après son démarrage** : Windows PowerShell 5.1, avec `$ErrorActionPreference = 'Stop'` et la sortie redirigée (tâche planifiée), transformait
  l'avertissement `ExperimentalWarning: SQLite` de Node (stderr) en erreur fatale. `start-corvus.ps1` ne garde plus « Stop » que pour la préparation.
- **Port 7680 déjà pris par Windows lui-même** (`svchost`, optimisation de distribution de Windows Update) : le script échouait sans explication. Il détecte maintenant le port occupé,
  nomme le processus, prend le port libre suivant si `-Port` n'a pas été demandé, et refuse clairement (sans changer de port en silence) si `-Port` l'a été. Un Corvus déjà démarré
  sur ce port n'est pas pris pour un conflit.
- **`-Uninstall` n'arrêtait pas le serveur** (il le cherchait par son chemin absolu, mais il était lancé en chemin relatif) : il reste actif après la désinstallation.
- Les accents s'affichaient mal (`Ã©`) : les deux scripts n'avaient pas de BOM UTF-8, que Windows PowerShell 5.1 exige. En cas d'échec de démarrage, la fin du journal est affichée.
- *Essayé pour de vrai* sur ce PC : installation (port 7681 choisi), santé, redémarrage par la tâche planifiée, désinstallation propre. *Pas essayé* : redémarrage de Windows / ouverture de session.

## [1.2.1] - 2026-11-28

### Validé sur une machine réelle (2026-11-28, Windows 11 x64, binaire publié de la 1.2.0)
- **`install.ps1` de bout en bout** : SHA-256 vérifié, installation dans `C:\Program Files\Corvus Agent` (lecture seule pour les utilisateurs), enrôlement, service **CorvusAgent**
  sous `NT SERVICE\CorvusAgent` (démarrage automatique, redémarrage sur échec 5 s / 5 s / 30 s), puis `-Uninstall -RemoveData` : plus aucun service ni dossier.
- **Le service Windows** (`run --service`) démarre, l'agent apparaît « en ligne » (plateforme `windows`, version 1.2.0), le compte du service lit bien `identity.json` (ACL sans héritage),
  l'agent **revient en ligne tout seul** après la mort forcée de son processus, et l'arrêt du service est propre.
- Observé : l'ACL de `identity.json` nomme aussi le **compte de l'administrateur qui a enrôlé** (contrôle total), en plus de SYSTEM, des Administrateurs et du compte du service.
  Conforme au comportement décrit, mais à savoir.
- *Essai fait contre un serveur Corvus local en HTTP (`127.0.0.1`), pas via Tailscale / HTTPS ; un seul PC.*
- **Hôte Windows par SSH, avec un vrai OpenSSH pour Windows** (binaires Win32-OpenSSH 10.4.0.0p1, signés Microsoft, exécutés en local sur `127.0.0.1:2222`, authentification par clé) :
  détection du système « windows », fonctions POSIX refusées (409 `POSIX_ONLY`), `~` résolu en `/C:/Users/<nom>`, SFTP (liste, création de dossier, écriture et lecture d'un nom accentué,
  suppression confirmée) et **terminal ConPTY** (une commande tapée renvoie sa sortie, sans tmux). Aucun défaut trouvé. Nouveau test `test/real-openssh-windows.test.js`, ignoré tant que
  `CORVUS_REAL_WIN_SSH` n'est pas défini. *La fonctionnalité Windows « OpenSSH Server » n'a pas pu être installée sur ce PC (fichiers sources introuvables) : l'essai n'a pas porté sur le
  service `sshd` fourni par Windows, ni sur une authentification par mot de passe.*
- *Toujours **pas** observé* : un Mac réel (binaire, `install.sh`, LaunchDaemon).

### Corrigé
- **Supervision** : `df` n'est plus mal découpé quand le nom du système de fichiers ou le point de montage contient des espaces (ex. `C:/Program Files/Git`).
- **Interface** : le libellé « SIGSTOP » de la case de gel automatique n'apparaît plus là où le gel n'existe pas (hors Linux) ; helper `agentFeature` partagé entre Rembobiner et Radiographie.

### Tests
- Les 3 échecs connus sous Windows sont résolus : traduction de `/tmp` par le faux SFTP (Git Bash récent) et `df`.
- Échec intermittent « Malformed OpenSSH private key » expliqué : `ssh2` génère parfois une clé chiffrée qu'il ne relit pas (≈ 0,7 %, mesuré). Le faux sshd la contrôle, la régénère et la garde en cache. Ce n'est pas un défaut de Corvus.
- Suite complète sous Windows : 332 tests, 0 échec, 7 sautés (raisons écrites).

## [1.2.0] - 2026-11-27

L'agent Rust fonctionne aussi sous **Windows** et **macOS** (expérimental). Ce qui a été observé sur une machine réelle et ce qui ne l'a pas été est écrit
explicitement ci-dessous : *validé par la CI* ou *simulé* n'est pas *validé sur une machine réelle*.

### Ajouté
- **Agent Windows** (x64) : métriques (`cpu`, `mem`, `swap`, `df:<disque>`, `uptime`, `net:rx`/`net:tx`) et processus par `sysinfo`, évènements de fichiers par
  `ReadDirectoryChangesW` (`notify`) qui *déclenchent* le balayage (le balayage reste la source de vérité), service Windows (`run --service`), identité protégée par une
  **ACL restrictive sans héritage** (SYSTEM, Administrateurs, propriétaire). Chemins validés pour Windows (UNC, `\?\`, flux `:`, noms réservés, points finals, casse).
  *Observé sur un vrai Windows 11 : enrôlement, connexion authentifiée, métriques, Radiographie en direct, évènement de fichier, ACL réelle (`icacls`). **Pas observé** : le service Windows
  (`run --service`, droits d'administrateur requis) ni `install.ps1` de bout en bout.*
- **Agent macOS** (Apple Silicon et Intel, **EXPÉRIMENTAL**, **non signé**) : mêmes fonctions de lecture que Windows (FSEvents, `load1`), surveille `/private/etc`.
  **Jamais essayé sur un Mac réel** : compilé et testé par la CI sur des runners GitHub seulement.
- **Installation en une commande** : `install.ps1` (Windows ; SHA-256 vérifié avant toute exécution, paramètres validés, `-DryRun`, `-Uninstall`, dossier d'installation
  refusé s'il est modifiable par un non-administrateur) et **`install.sh` pour macOS** (binaire et identité dans `/Library/Application Support/CorvusAgent`, propriété de root, jamais
  `/usr/local/bin` ; LaunchDaemon `com.corvus.agent`). L'écran « Installer un agent » propose la bonne commande selon le système. `--full` n'existe que sous Linux.
  *`install.ps1` et la branche macOS de `install.sh` n'ont **jamais été exécutés pour de vrai** : le premier seulement en `-DryRun`, la seconde seulement en simulation (faux `uname`).*
- **Plateforme et capacités des agents** (serveur + interface) : `platform` (`linux|windows|macos`, facultatif, absent = linux, protocole v1 inchangé). Rembobiner, Radiographie et
  Agents **grisent ou masquent avec une explication** ce que l'agent d'un hôte ne propose pas ; le serveur répond `409 UNSUPPORTED` au lieu d'envoyer l'action. La plateforme
  **informe seulement** : aucun droit n'en dépend.
- **Hôtes Windows côté SSH** (OpenSSH Server) : détection du système, réglage « Système de l'hôte », fonctions qui supposent un shell POSIX **désactivées** (409 `POSIX_ONLY`).
  *Testé avec un faux hôte (simulation de cmd.exe), pas avec un vrai OpenSSH Server pour Windows (terminal ConPTY, SFTP, chemins `/C:/…` non vérifiés).*
- Release : binaires `corvus-agent-<v>-windows-x86_64.exe`, `-macos-aarch64`, `-macos-x86_64`, tous dans `SHA256SUMS` ; CI Windows et macOS (job `agent-os`).

### Sécurité
- **Limiteur de débit** des routes authentifiées de `/api` (JavaScript pur) : seau à jetons **par compte** (1200/min) et **par IP** (2400/min), plafond **plus strict pour les
  sauvegardes** (10/min). Réglables (`CORVUS_RATE_ACCOUNT_PER_MIN`, `CORVUS_RATE_IP_PER_MIN`, `CORVUS_RATE_BACKUP_PER_MIN`), jamais désactivables. Dépassement : **429** + `Retry-After`,
  une entrée de journal par minute et par compte/IP. *Plafonds non mesurés sous un usage réel intensif ; les WebSockets n'y sont pas soumis.*
- **Faible** : la clé privée de l'agent n'est plus écrite avant la protection du fichier (0600 / ACL) : elle était lisible un instant selon les droits hérités du dossier (`--dir`).
- Hors Linux, les capacités sont **fausses** (ports, services, restauration, gel, isolement réseau, prévisualisation, anti-ransomware) : seule la lecture existe, et le serveur ne se fie pas à `platform` pour les droits.

### Corrigé
- Alerte « programme jamais vu » : tous les `|` du chemin sont remplacés (`replaceAll`), côté serveur et interface.
- Test d'ACL de l'agent Windows indépendant de la langue de Windows ; `clippy -D warnings` sur le code Windows/macOS.

### Modifié
- Image Docker de base **épinglée par empreinte** (`node:24-alpine@sha256:…`, amd64 + arm64) ; Dependabot propose les mises à jour. *Non reconstruite localement.*
- Dépendances de l'agent hors Linux : `sysinfo`, `notify`, `windows-service` (aucune ajoutée côté Node : `npm run check:pure` reste vert).
- `test/agent-install.test.js` ajouté au script `npm test` (il n'y figurait pas) ; tests rendus portables sous Windows.

### Pas fait / limites connues
- Agent Windows : service (`run --service`) et `install.ps1` jamais exécutés pour de vrai ; OpenSSH Server pour Windows jamais essayé.
- Agent macOS : jamais essayé sur un Mac réel (ni binaire, ni `install.sh`, ni LaunchDaemon).
- Hors Linux : pas d'écrivain exact (fanotify), de ports, services, paquets, restauration, gel/arrêt de processus, isolement réseau, prévisualisation ni anti-ransomware.
- Sur la machine de développement Windows, 3 tests Node échouent aussi sur `main` (sortie de `df` de Git Bash avec espaces, chemins `/tmp` du faux sshd) : sans lien avec ce jalon.

## [1.1.0] - 2026-11-27

Cinq fonctions nouvelles, et un audit de sécurité complet (rapport : `docs/audit-1.1.0.md`).

### Ajouté
- **Comparer** : un fichier de configuration lu sur 2 à 5 hôtes (SFTP, sans shell), différences côte à côte, blocs identiques repliés ; les mots de passe,
  jetons et clés sont **masqués côté serveur** (révélation sur demande, journalisée) ; diff en JavaScript pur, tailles bornées.
- **Replays** : **recherche plein texte** dans une session ou dans toutes celles que vous pouvez relire (déchiffrement à la volée, sans index sur disque,
  séquences d'échappement retirées même coupées entre deux paquets, bornée en temps, requête jamais journalisée) et **export `.cast`**.
- **Notifications** : boutons **Ouvrir**, **Acquitter** et **Isoler…** calculés par compte ; « Isoler… » ouvre l'écran de confirmation, il n'isole jamais d'un seul geste ;
  le push reste sans contenu.
- **Copie d'hôte à hôte** (Fichiers → ⋯) : fichier ou dossier en flux par Corvus, progression, annulation sans résidu, jamais d'écrasement sans confirmation,
  liens symboliques jamais suivis, écriture atomique, limites (`COPY_MAX_MB`, `COPY_MAX_FILES`, `COPY_MAX_MBPS`).
- **Partager vers Corvus** : menu Partager d'Android et des ordinateurs (`share_target`), stockage temporaire propre au compte, envoi après le choix de l'hôte et du dossier.
  **iPhone** : Safari ne le permet pas ; page du wiki « Raccourci iPhone » (jeton d'API personnel).
- `sudo corvus journal-head` : empreinte de tête du journal d'audit à noter hors du serveur (code de sortie 2 si la chaîne est rompue).
- `SECURITY.md` (signalement privé), `docs/modele-de-menace.md`, `docs/audit-1.1.0.md`.
- CI : `npm audit`, `cargo audit`, `cargo clippy -- -D warnings`, CodeQL, OpenSSF Scorecard, Dependabot ; **actions GitHub épinglées par empreinte de commit**.

### Sécurité
Correctifs de l'audit (détails et gravité dans `docs/audit-1.1.0.md`) — **mise à jour recommandée, agents compris** :
- **Haute** : un **jeton d'API ne peut plus créer** de jeton, de passkey ni de compte (un jeton volé pouvait se perpétuer après sa révocation). Ces actions exigent une session de navigateur.
- **Moyenne** : un **lecteur** ne lit plus les journaux système, le pare-feu, les comptes de l'hôte ni l'historique des fichiers (réservés aux opérateurs) ;
  geler / dégeler / arrêter un processus par l'agent (root) est réservé à l'**administrateur de l'hôte**.
- **Moyenne** : SQLite embarqué dans l'**agent** mis à jour (RUSTSEC-2026-0459, CVE-2026-119375).
- **Moyenne** : « Partager vers Corvus » refuse les dépôts venus d'un autre site.
- **Moyenne** : **avertissement bloquant sans passphrase maître** (script d'installation, bandeau pour les administrateurs, réglages).
- Seconde barrière générique sur toutes les routes d'hôte ; identifiants d'hôte en majuscules traités comme des identifiants.
- « Journal infalsifiable » corrigé en « à chaînage cryptographique (toute modification est détectable) ».

### Modifié
- Droits : voir « Sécurité » ci-dessus (lecteur → opérateur pour quatre lectures ; processus de l'agent → administrateur).
- Le protocole de l'agent et les données restent compatibles avec la 1.0.x.

### Limites connues
- Partager vers Corvus et les boutons des notifications : testés par logique, **pas sur un vrai téléphone**. Pas de partage natif sur iPhone.
- Voir « Reste ouvert » dans `docs/audit-1.1.0.md` (jetons d'API sans expiration, rôle « lecteur » large, restauration de sauvegarde non bornée…).

## [1.0.2] - 2026-11-27

### Modifié
- Documentation : le README est minimaliste, la documentation complète est dans le **wiki** du dépôt (37 pages : installation,
  utilisation, agent, sécurité, dépannage). Deux messages de l'interface renvoient désormais au wiki au lieu du README.

## [1.0.1] - 2026-11-27

### Corrigé
- Droits par hôte : le contrôle de rôle ne tient plus compte de la casse ni d'un `/` final dans le chemin.

### Validé sur le Pi (agent 1.0.0)
- Isolement réseau : API, bouton de l'interface et levée automatique à l'expiration (voir `docs/suite-pi.md`).

## [1.0.0] - 2026-11-26

La première version stable : l'agent s'installe en une commande et sait désigner exactement qui écrit.

### Ajouté
- **Installation de l'agent en une commande** : l'écran Agents affiche `curl -fsSL …/api/agent/install.sh | sudo sh -s -- --server … --token …`.
  Le script détecte x86_64 / aarch64, télécharge le binaire de la release de la même version, **vérifie son SHA-256**, installe
  l'unité systemd (`--full` : droits complets), enrôle et démarre l'agent. `--dry-run` montre les étapes sans rien modifier.
- **fanotify** dans l'agent (droits complets) : l'**écrivain exact** d'un fichier est désigné même s'il est déjà mort (alertes
  ransomware), les **programmes de moins de 2 s** sont vus par l'empreinte du normal, et une écriture déclenche aussitôt un
  balayage des fichiers surveillés. Sans les droits, l'agent retombe sur le balayage et `/proc` comme avant.
- Nouvelle capacité annoncée : `procEvents` (en plus de `fanotify`).

### Modifié
- Numérotation : 1.0.0. Le protocole de l'agent et les données restent compatibles avec la 0.2.x.

### Limites connues
- Pas d'eBPF (Rust nightly et `bpf-linker` requis). À l'`exec`, les arguments ne sont pas encore connus.
- Pas de certificats SSH courts (bloqués par la bibliothèque `ssh2`).
- Voir « Limites connues » dans le README.

## [0.2.1] - 2026-11-26

### Modifié
- **Nouveau logo** : un corbeau de profil dessiné plume par plume dans un médaillon à graduations (`scripts/make-logo.mjs`).
  Icônes de la PWA, en-tête, écran de connexion et README mis à jour.
- Rembobinage : l'état des fichiers est regroupé par chemin dans SQLite (les changements récents d'un hôte actif n'étaient
  plus vus), l'état à l'instant visé est calculé une seule fois par restauration, le diff tient en un seul bloc mémoire.
- Enregistrements : la relecture est refusée quand l'accès à l'hôte est retiré.
- Productivité : réimporter l'historique du shell remplace l'import précédent (plus de doublons) ; l'annulation est protégée
  par un verrou atomique contre la double restauration.

## [0.2.0] - 2026-11-26

La version « multi-comptes + agent » : Corvus ne se limite plus à un terminal, il surveille, protège et sait revenir en arrière.

### Ajouté
- **Agent Corvus** (Rust, binaire statique de 3 Mo, facultatif) : enrôlement par jeton à usage unique, authentification mutuelle
  Ed25519, tampon local sans doublon après une coupure, protocole documenté (`docs/protocole-agent.md`).
- **Rembobiner** : surveillance des fichiers, versions chiffrées côté serveur, curseur de temps, diff coloré, restauration
  confirmée (jamais automatique).
- **Prévisualiser** une commande risquée dans un bac à sable (OverlayFS, sans réseau, capacités abandonnées), puis appliquer le
  diff seulement si rien n'a changé entre-temps.
- **Radiographie** : processus et lignée, session SSH d'origine, connexions, gel / dégel / arrêt de processus validés.
- **Empreinte du normal** : apprentissage de 14 jours, alerte sur tout programme, destination ou port jamais vu, alerte
  critique en heure creuse. Statistiques et règles simples, aucune IA.
- **Anti-ransomware** : fichiers pièges, détection de rafales de fichiers chiffrés (entropie), alertes critiques, isolement réseau
  nftables optionnel (Tailscale et Corvus restent joignables, levée automatique), démonstration avec un faux ransomware.
- **Comptes** nominatifs, TOTP obligatoire, passkeys (WebAuthn), rôles et droits par hôte, jetons d'API, journal d'audit
  chaîné par SHA-256.
- **Stockage SQLite** (option : disque externe), sauvegarde et restauration chiffrées en un bouton, rétention automatique.
- **Supervision étendue** : état des hôtes en continu, CPU par cœur, E/S disque, TCP, historique de 1 h à 1 an.
- **Enregistrement et relecture** des sessions, partage de terminal en direct (spectateur ou co-pilote).
- **Productivité** : snippets, exécution sur plusieurs hôtes, routines, suggestions sans IA, analyse des commandes risquées,
  mode annulable, administration façon Cockpit (services, journal, pare-feu, mises à jour, sudoers limité).
- **Contrôle vocal** continu (dictée, commandes parlées, symboles).
- **Installeurs** Linux et Windows, image Docker multi-architecture, CI GitHub (Node x86_64 et ARM64, OpenSSH réel, agent Rust).
- Cette **release** : archive de Corvus, binaires de l'agent (x86_64 et aarch64), empreintes SHA-256 et image Docker publiée
  sur `ghcr.io`.

### Modifié
- Interface refondue (« plumage ») : dock flottant, mobile d'abord, 320 px pris en charge.
- Durcissements issus d'audits : limiteurs d'essais, HSTS, droits des connexions revérifiés, enregistrement SFTP atomique,
  chemins git littéraux, capacités de l'agent bornées.

### Limites connues
- Pas d'eBPF ni de fanotify : les fichiers sont surveillés par balayage (3 à 10 s) et les processus lus dans `/proc` (2 s).
- L'isolement réseau n'a été validé qu'avec une liaison Tailscale directe.
- Voir « Limites connues » dans le README.

## [0.1.0] - 2026-11-24

### Ajouté
- Première version : hôtes SSH, terminal à onglets (xterm.js), fichiers SFTP, git distant, supervision et Docker, PWA,
  bouton Claude Code (sessions tmux), proxy de services web, notifications push.
