# Sécurité et conformité (loi 09-08)

PrepCast traite des totaux de fréquentation, pas des personnes. La protection des données est intégrée
dès la conception.

## Pas de données personnelles de clients

- Les signaux de l'accueil sont des nombres (départs, arrivées, baisse en %). La note libre est limitée
  à 120 caractères et l'API refuse ce qui ressemble à un téléphone, un e-mail, un numéro de chambre ou
  une civilité suivie d'un nom (`schemas/signal.py`). Message : « La précision ne doit contenir aucun nom,
  téléphone, e-mail ni numéro de chambre. »
- Les seules données personnelles sont celles des **utilisateurs** (e-mail professionnel, rôle).
- Les journaux techniques (JSON) n'écrivent ni e-mail, ni note, ni jeton.

## Accès

- **Rôles** : accueil (signaux, journal), cuisine (service, écran, modèle en lecture, menu en lecture),
  direction (tout). Contrôlé côté API par `require_role` sur chaque route ; l'interface masque en plus
  les pages non autorisées. Matrice affichée dans Réglages.
- **Isolation des établissements** : chaque requête est filtrée par l'établissement actif, vérifié
  contre les appartenances de l'utilisateur. Un identifiant d'un autre site répond 404. Le WebSocket
  applique la même règle. Testé dans `tests/test_rbac.py`.
- **Authentification** : mots de passe Argon2 ; jeton d'accès JWT 15 min gardé en mémoire (jamais dans
  `localStorage`) ; jeton de renouvellement 7 jours en cookie httpOnly, `SameSite=Strict`, chemin
  `/api/auth`, `Secure` derrière HTTPS (`COOKIE_SECURE=true`). 5 échecs de connexion par IP et e-mail
  bloquent 5 minutes. Un compte désactivé ne peut plus renouveler sa session.
- Le WebSocket reçoit le jeton d'accès dans l'URL (les navigateurs n'envoient pas d'en-tête) : jeton
  court, et nginx ne journalise pas les chaînes de requête de `/ws`.
- **CORS** restreint à `CORS_ORIGINS`. En production, le secret JWT par défaut est refusé au démarrage.

## Rétention

Tâche quotidienne (APScheduler, 03:17) : au-delà de `RETENTION_DAYS` (90 jours), le détail des services
(signaux, décisions, stocks) est agrégé dans l'historique de consommation puis supprimé
(`services/retention.py`, testé par `tests/test_retention.py`).

## Traçabilité

Journal d'audit (`audit_logs`) : connexion, validation, correction, stock, signal, import CSV,
réentraînement, réglages, utilisateurs, remise à zéro de la démo. Il garde l'utilisateur, l'action,
l'objet et l'heure, jamais de nom de client.

## Exploitation

- Secrets dans `.env` (non versionné) ; `.env.example` ne contient que des valeurs de démonstration.
- nginx : `Content-Security-Policy` stricte (`default-src 'self'`, polices auto-hébergées),
  `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options: DENY`, `Permissions-Policy`.
- Conteneurs sans root ; la base n'est pas exposée hors du réseau Docker ; l'API écoute sur 127.0.0.1.
- Mode démo (`DEMO_MODE`) à désactiver en production : il ouvre « Rejouer le service » et la remise à zéro.
- Mode dégradé : si le modèle ou l'API ne répond pas, l'interface le dit et le chef décide seul.
- Dépendances sous licences permissives (MIT, BSD, Apache 2.0, OFL pour les polices) ; pas de GPL/AGPL.

## Points ouverts avant une mise en production

- Déclaration du traitement des comptes utilisateurs auprès de la CNDP.
- Limite de connexion en mémoire : la partager (Redis) si l'API tourne sur plusieurs processus.
- Sauvegardes chiffrées de PostgreSQL et du volume des modèles.
