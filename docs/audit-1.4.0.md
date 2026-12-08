# Audit de sécurité 1.4.0 (conformité et mises à jour)

Audit interne court mené pendant le jalon 1.4, selon la règle du dépôt : **un test qui exploite le problème d'abord (rouge), puis le correctif**.
Les tests sont dans `test/posture-audit.test.js` ; les garanties permanentes dans `test/posture-*.test.js`, `test/second-barrier.test.js`,
`test/accounts.test.js` et `test/ui-posture.test.js`.

Le jalon ajoute une surface sensible : Corvus **lit** la configuration de sécurité de toutes les machines, **applique des mises à jour** et **modifie des
configurations** (corrections). Les règles : lecture seule prouvée par une liste blanche, rien de brut conservé, aucune nouvelle voie d'exécution (les corrections
passent par les playbooks), tout le reste borné et journalisé.

## Trouvé et corrigé

| # | Gravité | Problème | Correctif | Test |
|---|---|---|---|---|
| 1 | **Haute** | **Les playbooks de correction étaient des playbooks ordinaires.** Corvus fabrique un playbook par (correction, hôte) pour appliquer une correction guidée. Rien ne les distinguait des autres : un **opérateur** accordé sur l'hôte les voyait et pouvait les lancer par la route générique `POST /api/automation/playbooks/:id/run`, **sans** le nom d'hôte retapé, **sans** l'exigence « administrateur de l'hôte » (modifier `sshd_config` ou le pare-feu est une action d'administrateur) et **sans** la vérification de l'accès par une nouvelle connexion (donc sans retour arrière si l'accès était coupé). Le paramètre libre `rid` entrait en plus dans des chemins de fichiers. | Les playbooks de correction sont **réservés** : nom préfixé « Posture-fix » ; la route générique refuse de les lancer (409, pour tout le monde, administrateurs compris) ; invisibles et illisibles pour un opérateur ; impossibles à créer, renommer ou modifier à la main ; seul `FixService` les lance (drapeau interne). Défense en profondeur : chaque script à filet vérifie que `rid` est hexadécimal de 16 caractères avant d'écrire quoi que ce soit. | `posture-audit.test.js` (points 1 et 1b, noms réservés) |

## Vérifié, rien à corriger (chaque ligne a son test)

| Surface | Résultat |
|---|---|
| **Les contrôles sont réellement en lecture seule** | Liste blanche d'`argv` (programme, sous-commande, fichiers, unités, clés sysctl en listes fermées), refus de tout le reste : programmes modifiants (`rm`, `tee`, `sed -i`, `dd`, `sh -c`, `curl`…), `find -exec/-delete/-fprint`, `systemctl start/stop/disable`, `sysctl -w`, `sshd -f`, `sudo` sans `-n`, `sudo -n sudo`, `sudo -n sh -c`, `awk` autre que le programme fixe, caractères de contrôle, NUL, chemins hors liste. Le catalogue **refuse de se charger** si un seul contrôle sort de la liste ; la validation est **refaite à chaque exécution**. Exécuté dans un vrai shell : un argument hostile reste du texte. |
| **Aucune lecture des empreintes de mots de passe** | `/etc/shadow` n'est lisible que par un `awk` à programme fixe qui n'imprime que le **nom** des comptes sans mot de passe ; `cat /etc/shadow`, `awk '{print $2}'` sont refusés ; toute empreinte crypt(3) qui apparaîtrait quand même est masquée avant stockage ; test : sortie « piégée » d'un `awk` détourné. |
| **Marqueurs de sortie falsifiables par l'hôte** | Marqueurs à nonce aléatoire par exécution ; un faux marqueur dans un fichier de l'hôte est du texte ordinaire ; une sortie coupée n'est jamais un succès (`rc` nul). |
| **Corrections détournables** | Aucune commande de correction ne contient de texte venu d'un utilisateur : seuls `rid` (choisi par Corvus) et `port` (entier de la fiche de l'hôte) sont des paramètres ; confirmation renforcée (`confirm: true` **et** nom exact retapé) ; contrôle réellement en échec au dernier audit ; interrupteur général des playbooks ; jamais `autoAutorise`. |
| **Retour arrière** | Minuterie détachée posée **avant** le changement ; scénario « accès coupé » : la configuration d'origine revient octet pour octet, les fichiers du filet sont nettoyés ; configuration refusée par `sshd -t` : restauration immédiate, service non rechargé. (Hôte simulé : faux sshd, vrai bash.) |
| **Application de mises à jour** | Listes fermées de commandes par gestionnaire (aucun nom de paquet, aucune option externe) ; une commande d'application n'est jamais acceptée comme commande de lecture ; un verrou par hôte (deux applications simultanées → 409) ; annulation seulement entre deux transactions ; coupure de connexion : dit, verrou libéré ; échec : l'hôte reste joignable (vérifié), aucune réparation automatique ; jamais de redémarrage (aucune commande de redémarrage dans le catalogue ni dans les scripts, testé). |
| **Rapports** | Page HTML sans script, sans ressource externe, CSP stricte ; tout texte d'hôte échappé (test avec `<script>`, `<img onerror>`) ; aucun secret, aucune adresse, aucun compte (testé sur HTML et JSON) ; champs fixes en JSON. |
| **Droits** | Lecteur lit ; opérateur audite et applique les mises à jour de **ses** hôtes ; un groupe n'est traité que si **tous** ses hôtes sont accordés (sinon 404 et rien ne part) ; administrateur de l'hôte pour profil, exceptions et corrections ; hôte non accordé = 404, jamais 403 ; aucun compte = 401 ; variantes de casse et de « / » final ; seconde barrière (routeurs montés sans `accessGuard`). |
| **Windows et « agent seul »** | Non applicables : 409 à l'audit, à l'analyse, à l'application et à la correction ; jamais dans les moyennes ; grisés dans l'interface avec leur raison. |
| **Exceptions** | Justification obligatoire (10-500 caractères, contrôles de contrôle retirés), journalisée avec son texte, administrateur seulement, visible dans les rapports ; seul un échec peut être écarté. |
| **Déni de service** | Audit d'un parc : au plus 200 hôtes, 3 audits simultanés, un seul par hôte ; sortie d'hôte bornée par commande (128 Ko) et au total (2 Mo) — une sortie de 8 Mo est traitée en moins de 5 s et le résultat reste petit ; historique borné (60 audits, 1 an) ; mises à jour : 500 paquets, sortie en direct 256 Ko ; routes d'audit et d'application au plafond **strict** du limiteur de débit. |
| **Injection d'interface** | `textContent` partout dans l'écran Conformité ; une ligne `<b>gras</b>` renvoyée par un hôte s'affiche comme texte (test dans un vrai navigateur). |

## Non testé / reste ouvert

- **Aucune vraie machine Debian, Fedora, Alpine, Arch ou SUSE** : les sorties des contrôles et des gestionnaires de paquets sont **écrites d'après la documentation** et essayées avec un hôte simulé.
- **Le retour arrière sur un vrai `sshd`** n'a pas été éprouvé (hôte simulé, vrai bash) ; la minuterie ne survit pas à un redémarrage de l'hôte.
- **`sudo -n` selon la configuration réelle** de chaque hôte (règle sudoers générée par Corvus) : non essayé.
- **Application de mises à jour sur une vraie machine** : non essayée ; la survie d'une transaction à une coupure SSH (`trap '' HUP`) n'a pas été vérifiée sur un vrai hôte.
- **Instantané avant mise à jour** : non intégré (refusé).
- Un administrateur global peut toujours **supprimer** un playbook « Posture-fix » (ce qui supprime simplement la correction ; elle sera refabriquée au prochain lancement).

## Suivi 1.4.4 — chemins prévisibles dans `/var/tmp` (gravité moyenne)

Relu après la 1.4.0 : le **filet de retour arrière** des corrections guidées (SSH, pare-feu) posait sa sauvegarde, son script de minuterie et son fichier PID dans
`/var/tmp/corvus-rb-<rid>.{bak,sh,pid}`. `/var/tmp` est un dossier **partagé** (inscriptible par tous) et le `rid` se lit dans `ps` et `/proc/*/cmdline` : un compte
local de l'hôte pouvait donc créer ces fichiers (ou des liens symboliques) **avant** root.

| Gravité | Problème | Conséquence |
|---|---|---|
| **Moyenne** | Si l'écriture du script par `tee` échouait (fichier de l'attaquant non inscriptible), le pipeline `printf \| tee` **ne faisait pas échouer l'étape** et `nohup sh "$SCR"` **exécutait en root le script de l'attaquant**. | Exécution de code en root sur l'hôte cible. |
| **Moyenne** | `cp -p` de `sshd_config` vers `$BAK` suivait un lien posé à l'avance. | Écrasement d'un fichier arbitraire par root. |
| **Moyenne** | `#disarm` faisait `kill "$PID"` en root sur un PID lu dans un fichier qu'un autre compte avait pu écrire. | Arrêt d'un processus quelconque. |
| Faible | Une pose de filet qui échouait avant tout changement était rapportée « retour arrière déjà fait » (`rolled-back`). | Message faux (rien n'avait été modifié). |

**Exposition réelle, honnêtement.** L'exploitation exige **un compte local hostile sur l'hôte cible** et une correction lancée par un administrateur pendant ce temps.
Les protections du noyau (`fs.protected_regular`, `fs.protected_symlinks`) couvrent **une partie** des cas selon la distribution, pas tous (Alpine, noyaux sans systemd).

**Correctif (1.4.4).**
- Tout le filet vit dans un **dossier privé** `/var/lib/corvus-rb-<rid>/` (`bak`, `sh`, `pid`), créé par `mkdir -m 700` **sans `-p`** (il échoue s'il existe déjà : un dossier ou un lien posé à
  l'avance n'est jamais réutilisé), puis vérifié (dossier, pas un lien, propriétaire attendu = root). Plus aucun fichier dans `/var/tmp` ni `/tmp`.
- Chaque étape **échoue fermée** : sauvegarde (puis comparée à l'original), écriture du script (statut de `tee` testé), droits, lancement de la minuterie, écriture du PID. La minuterie doit
  **tourner** (PID vivant dont la ligne de commande contient le script) avant l'étape de changement, qui le revérifie ; sinon la correction s'arrête **avant toute modification** et nettoie ce qu'elle a créé.
- Le script de minuterie n'est lancé que s'il appartient à root et n'est modifiable que par lui (`stat -c %u`, mode sans écriture pour les autres).
- **`#disarm` ne tue que ce qu'il a lancé** : PID lu dans le dossier privé, `kill` seulement si `/proc/<pid>/cmdline` contient le script ; sinon résultat « inconnu » (« désarmement du filet à vérifier »).
- Même traitement pour `fw.enable` (filet de désactivation d'ufw). Le message « lost » et l'annulation indiquent le nouveau chemin.

**Tests** (`test/posture-fixes.test.js`, chacun écrit d'abord **rouge** sur le code d'origine) : script posé à l'avance et non inscriptible (jamais exécuté) ; liens symboliques sur `.sh`, `.bak`, `.pid`
(aucune cible écrasée) ; dossier privé déjà présent (dossier, fichier, lien) ; mauvais propriétaire ; échec de `tee` ; script modifiable par d'autres ; PID falsifié (aucun `kill`, résultat « à vérifier ») ;
`fw.enable` ; aucun fichier du filet dans `/var/tmp` ni `/tmp` après succès, retour arrière ou arrêt ; cas normal et retour arrière automatique inchangés.

**Non essayé, reste ouvert.**
- **Sur un vrai hôte avec un vrai `sshd`** : jamais (hôte simulé, vrai bash) ; pas non plus avec un compte local réellement hostile ni avec un noyau et un `sudo` réels.
- Les tests de **liens symboliques** et le `mkdir -m 700` réel ne tournent que sous **Linux** (la CI) : sous Git Bash/Windows les modes POSIX ne sont pas émulés (le test retire `-m 700` et les liens sont sautés).
- La vérification de la minuterie lit `/proc/<pid>/cmdline` et utilise `stat -c` : un hôte sans l'un ou l'autre **refuse la correction** (échec fermé, rien de modifié).
- La minuterie ne survit toujours pas à un redémarrage de l'hôte.
