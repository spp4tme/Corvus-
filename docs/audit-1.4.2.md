# Audit de sécurité 1.4.2 (notifications)

Audit interne court mené pendant le jalon 1.4.2, selon la règle du dépôt : **un test qui exploite le problème d'abord (rouge), puis le correctif**.
Test : `test/notifications.test.js` (« audit 1.4.2 ») ; garanties permanentes dans le même fichier, `test/second-barrier.test.js`,
`test/push-actions.test.js` et `test/ui-alerts.test.js`.

Le jalon ajoute une surface : **chaque entrée du journal** peut partir en notification. Le risque principal est donc de **montrer à un compte ce que
le journal lui cache**, ou de laisser un tiers inonder les appareils.

## Trouvé et corrigé

| Gravité | Problème | Correctif |
|---|---|---|
| Faible | Une notification restait jusqu'à 15 min dans la file d'un appareil. Un compte dont l'accès à l'hôte était **retiré**, ou qui était **désactivé**, pendant ce délai pouvait encore la lire (`GET /api/push/latest`). | Visibilité (règle du journal) et état du compte **revérifiés à la livraison** ; sinon 404. |

Corrigé aussi pendant le jalon (défaut de conception, pas une faille) : l'**emplacement unique** « dernière notification » partagé par tous les comptes et appareils. Il
filtrait bien par compte, mais deux événements rapprochés faisaient afficher le mauvais contenu, ou le texte générique « Une commande est terminée ».

## Vérifié, sans problème trouvé

- **Destinataires** : même règle que `Journal.list` (administrateur : tout ; sinon hôtes accordés, et ses propres actions sans hôte). Un hôte non accordé
  ou supprimé ne notifie pas un compte restreint ; un compte désactivé ne reçoit rien.
- **Contenu** : titre du catalogue + étiquette d'hôte + détail du journal, qui ne contient déjà **jamais** de secret (règle 7). Le push lui-même reste vide
  (`Content-Length: 0`) ; seuls les services de push des navigateurs sont contactés (inchangé).
- **File d'un autre appareil** : `?endpoint=` n'est servi que si l'abonnement appartient au compte ; sinon, la file d'un autre compte n'est jamais lue.
- **Inondation** : dédoublonnage (même événement, même hôte : 1 par minute), plafond de 20 par minute et par compte puis un résumé, files bornées
  (50 × 20 appareils au plus, 15 min), tables de suivi élaguées. Des échecs de connexion en rafale (non authentifiés) ne donnent qu'une notification
  par minute aux administrateurs. Les alertes **critiques** ne sont pas limitées : seul l'agent (authentifié par signature) peut en lever.
- **Préférences** : uniquement celles du compte connecté (aucun identifiant de compte accepté) ; clés validées contre le catalogue (`__proto__`,
  `constructor`, clés inconnues ou trop nombreuses → 400) ; objet sans prototype côté serveur ; valeurs `true`/`false`/`null` seulement ; remise par
  défaut confirmée ; changements journalisés. Seconde barrière (`roleGuard`), variantes de casse et « / » final, sans compte (401), sans en-tête
  anti-CSRF (403) testées.
- **Alertes critiques** : ni une préférence de compte, ni la coupure des alertes d'un hôte ne les fait taire (testé).

## Reste ouvert

- Les files sont en **mémoire** : un redémarrage oublie les notifications pas encore récupérées (le journal, lui, garde tout).
- Un compte qui connaît l'adresse d'abonnement push d'un autre appareil peut se l'attribuer (comportement antérieur à 1.4.2, nécessaire quand deux
  comptes se succèdent sur le même navigateur) : l'appareil d'origine ne reçoit alors plus rien. Aucune fuite de contenu (la file est filtrée par
  compte). Ces adresses sont des URL secrètes des services de push.
- La réception sur un **vrai téléphone** n'a pas été vérifiée pour cette version.
