# Notifications

## Que recevoir ? (1.4.2)

Depuis la 1.4.2, **chaque événement du journal et chaque alerte** peut devenir une notification. Chaque compte choisit ce qu'il reçoit
dans *Réglages → Notifications → Que recevoir ?* : une case par **catégorie** (tous ses événements) et, en dépliant, une case par
**événement**. Un choix fait sur un événement l'emporte sur sa catégorie ; « Réglages par défaut » efface tous les choix (confirmation).
Les choix suivent le **compte**, pas l'appareil.

Règles, dans cet ordre :

1. **Vous ne recevez que ce que le journal vous montrerait** : un administrateur reçoit tout ; un autre compte reçoit les événements
   des hôtes qui lui sont accordés et ses propres actions sans hôte. Les droits sont revérifiés **au moment où l'appareil récupère** la
   notification : un accès retiré entre-temps, ou un compte désactivé, et elle n'est plus livrée.
2. Une **alerte critique** (rançongiciel, fichier piège…) est **toujours** envoyée : aucune case ne la coupe.
3. Un hôte dont les alertes sont **coupées** (case dans le réglage de l'hôte) n'envoie rien d'autre que ses alertes critiques et les
   séquences OSC 777 de vos propres terminaux.
4. **Vos propres actions** ne vous sont pas notifiées (vous savez déjà ce que vous venez de faire), sauf le **résultat d'une opération
   longue** (copie d'hôte à hôte, playbook, mises à jour, correction guidée, sauvegarde, prévisualisation appliquée, commande terminée).
   La case « Me notifier aussi de mes propres actions » lève cette règle.
5. **Débit borné** : un même événement pour un même hôte au plus une fois par minute ; au plus **20 notifications par minute et par
   compte**, puis une seule notification « N notification(s) de plus… » qui renvoie au journal. Les alertes critiques ne sont pas
   limitées.

Chaque appareil a sa **propre file** (50 notifications au plus, gardées 15 minutes) : deux événements rapprochés donnent deux
notifications distinctes, sur chaque appareil, au lieu de la dernière seule. Le push reste **sans contenu**.

Aussi en 1.4.2 :
- **Couper les alertes d'un hôte** : case « Recevoir les alertes et notifications de cet hôte » dans son réglage (administrateur de
  l'hôte ; badge « alertes coupées »). Ses alertes non critiques restent dans l'historique et le journal, acquittées d'office.
- **Tout acquitter** : dans la vue Journal, quand des alertes sont ouvertes (opérateur ; confirmation ; rien n'est supprimé).

Nouvel événement en 1.4.2 : **« Hôte de nouveau joignable »**, quand un hôte revient après une interruption assez longue pour avoir
levé une alerte « injoignable ».

| Catégorie | Par défaut | Événements nommés (✔ = activé par défaut) |
|---|---|---|
| Alertes | activée | 🔒 Rançongiciel ou fichier piège (critique, toujours envoyée) · ✔ Comportement inhabituel (empreinte du normal) · ✔ Hôte injoignable · ✔ Agent hors ligne · ✔ Espace disque faible sur le serveur Corvus · ✔ Échec d'un playbook · ✔ Coupe-circuit des automatisations · ✔ Autres alertes · Alerte acquittée · Alertes acquittées en bloc |
| État des hôtes | activée | ✔ Hôte de nouveau joignable |
| Connexions à Corvus | coupée | ✔ Échec de connexion à Corvus · Connexion réussie à Corvus |
| Comptes | activée | ✔ Compte créé · ✔ Compte supprimé · ✔ Droits modifiés · ✔ Compte modifié · ✔ Mot de passe changé · ✔ Double authentification réinitialisée · ✔ Double authentification activée · ✔ Clé d'accès ajoutée · ✔ Clé d'accès retirée · ✔ Jeton d'API créé ou révoqué · ✔ Premier administrateur créé · Préférences de notification modifiées · Préférences de notification remises par défaut |
| Limitation de débit | activée | ✔ Trop de requêtes (limite atteinte) |
| Serveur Corvus | activée | ✔ Redémarrage de Corvus |
| Sauvegardes | activée | ✔ Sauvegarde créée · ✔ Sauvegarde téléchargée · ✔ Sauvegarde supprimée · ✔ Restauration préparée (au prochain démarrage) |
| Hôtes (ajout, modification, suppression) | activée | ✔ Hôte ajouté · Hôte modifié · ✔ Hôte supprimé |
| Tests de connexion | coupée | ✔ Empreinte SSH d'un hôte réinitialisée · Test de connexion |
| Agents | coupée | ✔ Agent enrôlé · ✔ Agent révoqué · ✔ Signature d'agent invalide · ✔ Agent orphelin refusé · Jeton d'enrôlement créé · Agent connecté · Agent déconnecté |
| Anti-rançongiciel (réactions) | activée | *(tous ses événements, selon la catégorie)* |
| Empreinte du normal (réactions) | activée | ✔ Hôte isolé automatiquement · ✔ Processus gelé automatiquement · Comportement autorisé · Apprentissage relancé |
| Terminal | coupée | ✔ Commande terminée (séquence OSC 777) · ✔ Session Claude Code arrêtée · ✔ Session de terminal coupée · Terminal ouvert · Terminal fermé |
| Partage de terminal | coupée | ✔ Quelqu'un a rejoint un terminal partagé · Invitation au partage · Partage révoqué |
| Fichiers | coupée | ✔ Copie d'hôte à hôte terminée · ✔ Copie d'hôte à hôte échouée · Copie annulée |
| Playbooks et automatisations | coupée | ✔ Playbook terminé · ✔ Playbook en erreur · Playbook annulé · ✔ Planification manquée · ✔ Déclencheur coupé (coupe-circuit) · ✔ Webhook sortant en échec · ✔ Webhook entrant refusé · ✔ Arrêt d'urgence des automatisations · Playbook lancé |
| Mises à jour des hôtes | coupée | ✔ Mises à jour appliquées · ✔ Mises à jour annulées · Mises à jour lancées · Analyse des mises à jour |
| Conformité | coupée | ✔ Correction guidée terminée · ✔ Correction annulée : accès perdu · Audit de conformité |
| Rembobiner | coupée | *(tous ses événements, selon la catégorie)* |
| Prévisualiser | coupée | ✔ Modification prévisualisée appliquée · ✔ Application d'une prévisualisation échouée |
| Surveillance | coupée | ✔ Processus arrêté |
| Radiographie | coupée | *(tous ses événements, selon la catégorie)* |
| Docker | coupée | *(tous ses événements, selon la catégorie)* |
| Git | coupée | *(tous ses événements, selon la catégorie)* |
| Commandes sur plusieurs hôtes | coupée | *(tous ses événements, selon la catégorie)* |
| Services web | coupée | *(tous ses événements, selon la catégorie)* |
| Annuler | coupée | *(tous ses événements, selon la catégorie)* |
| Autres événements | coupée | *(tous ses événements, selon la catégorie)* |

Les catégories sans événement nommé (Git, Docker, Fichiers…) couvrent **tous** les événements de ce type que Corvus journalise.
Un événement qu'aucune catégorie ne connaît tombe dans « Autres événements » (coupée par défaut).

*Testé automatiquement (destinataires, préférences, débit, files par appareil, droits à la livraison, écran Réglages dans Chrome) ;
l'affichage n'a pas été vérifié sur un vrai téléphone.*

## Commande terminée (séquence OSC 777)

Corvus surveille la sortie des terminaux et réagit à la séquence d'échappement **OSC 777**
(`ESC ] 777 ; notify ; <titre> ; <message> BEL`), qu'émettent aussi d'autres terminaux (urxvt,
foot, Ghostty…). À chaque séquence reçue :

1. une entrée est ajoutée au **journal** ;
2. une **notification push** est envoyée aux appareils du **propriétaire du terminal** (Réglages → Notifications).

## Prérequis

- Corvus accessible en **HTTPS** (`tailscale serve`) : le push l'exige.
- **iPhone/iPad** : iOS ou iPadOS 16.4 ou plus, Corvus **installé sur l'écran d'accueil**, puis
  activation depuis l'app installée.
- **Android / desktop** : Chrome, Edge ou Firefox. Le serveur Corvus doit pouvoir joindre Internet
  pour contacter le service de push du navigateur.

## Envoyer une notification à la main

Ajoutez cette fonction dans le `~/.bashrc` (ou `~/.zshrc`) des machines cibles :

```bash
# Envoie une notification Corvus : notify "message" ["titre"]
notify() {
  local esc
  if [ -n "$TMUX" ]; then
    # tmux doit laisser passer la séquence (tmux ≥ 3.3 : set -g allow-passthrough on)
    printf '\033Ptmux;\033\033]777;notify;%s;%s\007\033\\' "${2:-$(hostname)}" "$1"
  else
    printf '\033]777;notify;%s;%s\007' "${2:-$(hostname)}" "$1"
  fi
}
```

Puis :

```bash
make -j4 && notify "Build terminé ✔" || notify "Build ÉCHOUÉ ✘"
apt full-upgrade -y; notify "Mise à jour terminée"
```

Avec tmux, ajoutez dans `~/.tmux.conf` :

```
set -g allow-passthrough on
```

## Notification automatique des commandes longues (bash)

Ce bloc notifie chaque commande qui a duré **plus de 30 secondes** :

```bash
# ~/.bashrc — notifications Corvus automatiques (≥ 30 s)
__corvus_t0=0
__corvus_cmd=''
__corvus_preexec() { [ -z "$__corvus_cmd" ] && { __corvus_t0=$SECONDS; __corvus_cmd=$BASH_COMMAND; }; }
__corvus_precmd() {
  local rc=$? dt=$((SECONDS - __corvus_t0))
  if [ -n "$__corvus_cmd" ] && [ "$dt" -ge 30 ]; then
    notify "$([ $rc -eq 0 ] && echo ✔ || echo "✘ ($rc)") ${__corvus_cmd:0:80} — ${dt}s" "$(hostname)"
  fi
  __corvus_cmd=''
}
trap '__corvus_preexec' DEBUG
PROMPT_COMMAND="__corvus_precmd${PROMPT_COMMAND:+;$PROMPT_COMMAND}"
```

Pour zsh, utilisez les hooks `preexec` et `precmd` (`autoload -Uz add-zsh-hook`) sur le même principe.

## Limites

- Corvus ne voit que la sortie des terminaux qu'il gère : la session doit exister côté serveur.
  C'est le cas tant qu'un onglet est ouvert, puis pendant `TERM_GRACE_SEC` (5 min par défaut)
  après fermeture du navigateur. Pour une commande très longue avec le téléphone en veille,
  augmentez ce délai (ex. `TERM_GRACE_SEC=86400`) ou utilisez tmux et rouvrez l'onglet.
- Le push ne transporte aucun contenu. Si la session du navigateur a expiré, la notification
  affiche un texte générique (« Nouvelle notification : ouvrez Corvus pour le détail »).
- Les files des appareils sont en mémoire : un redémarrage de Corvus oublie les notifications pas encore récupérées.
