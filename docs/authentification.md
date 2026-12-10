# Authentification avec Keycloak (ENF-05, GP-03)

L'application accepte trois modes, choisis par `AUTH_MODE` :

| Mode | Analystes | Usage |
|---|---|---|
| `keycloak` (défaut) | **e-mail + mot de passe** saisis dans la page de connexion, vérifiés par Keycloak | exploitation |
| `mixed` | idem, et jetons de service acceptés | scripts et outils |
| `token` | jeton délivré par `python -m scripts.create_token <analyste>` | tests automatisés uniquement |

L'intégration Wazuh (`POST /api/alerts/wazuh`) garde son propre secret (`WEBHOOK_TOKEN`) dans tous les modes.

## Fonctionnement

```
navigateur ──(1) POST /api/auth/login {email, mot de passe}──► API ──(2) grant « password »──► Keycloak (realm soc)
     ▲                                                          │  ◄── jeton d'accès (5 min) + jeton de rafraîchissement
     └──(3) Set-Cookie soc_at / soc_rt (HttpOnly, SameSite=Strict, Path=/api) ◄─┘
navigateur ──(4) requêtes /api/* (cookie + en-tête X-SOC-Client) ──► API
                                             ├─ signature vérifiée avec les clés publiques du realm (JWKS)
                                             ├─ émetteur, expiration, type (accès), destinataire (soc-investigator)
                                             ├─ jeton expiré → renouvelé avec soc_rt, cookies remplacés
                                             └─ rôles Keycloak → droits de config/analysts.yaml
```

- **Page de connexion de l'application** : l'analyste saisit son e-mail (`jdupont@lab.local`) ou son
  identifiant, et son mot de passe. Le service les transmet à Keycloak (client `soc-investigator`, « direct
  access grants ») et ne les conserve ni ne les journalise jamais. Les échecs sont journalisés
  (`login_failed`, identifiant seulement) et la protection contre la force brute de Keycloak s'applique
  (blocage après 5 échecs).
- **Jetons hors de portée du JavaScript** : les jetons Keycloak sont placés dans des cookies `HttpOnly` limités
  à `/api` ; rien n'est écrit dans `localStorage` ou `sessionStorage`. Mettre `COOKIE_SECURE=true` en HTTPS.
- **Protection CSRF** : `SameSite=Strict`, et toute requête modifiante authentifiée par cookie doit porter
  l'en-tête `X-SOC-Client: 1` (impossible à ajouter depuis un formulaire d'un autre site).
- **Rafraîchissement transparent** : quand le jeton d'accès expire, le service le renouvelle avec le jeton de
  rafraîchissement ; la session survit au rechargement de la page.
- **Déconnexion** : `POST /api/auth/logout` ferme la session Keycloak (endpoint `logout`) et efface les cookies.
- **Configuration découverte** : l'interface lit le mode sur `GET /api/auth/config` (route publique, sans
  secret) ; le champ jeton n'apparaît qu'en `AUTH_MODE=token`.

### Contrôles du service (`app/oidc.py`)

| Contrôle | Refus |
|---|---|
| Algorithme de signature asymétrique (RS, PS, ES) | `none`, HS256 (attaque par confusion avec la clé publique) |
| Signature par une clé du realm (JWKS en cache, rechargé en cas de rotation, au plus toutes les 10 s) | clé inconnue, jeton modifié |
| Émetteur = `KEYCLOAK_URL/realms/KEYCLOAK_REALM` | jeton d'un autre realm |
| Expiration (tolérance 30 s) | jeton expiré |
| Type `Bearer` | jeton d'identité (ID token) |
| Audience `soc-investigator` ou client `azp` = `soc-investigator` | jeton destiné à une autre application |
| Au moins un rôle SOC | utilisateur authentifié sans rôle : 403 |

### Rôles

Les rôles du client `soc-investigator` (et les rôles du realm de même nom) portent les noms des rôles de
`config/analysts.yaml` : `analyst`, `soc_manager`, `auditor`, `junior`. Keycloak décide **qui** est l'analyste ;
la politique du projet décide **ce qu'il peut faire** (outils, niveau d'autonomie maximal, validation, lecture de
l'audit). Plusieurs rôles se cumulent (union des outils, niveau le plus haut). L'identifiant de l'analyste dans
l'audit est le `preferred_username` Keycloak (`analyst:jdupont`). Chaque nouvelle session Keycloak est journalisée
(`session_start`, avec ses rôles).

## Mise en place

### Avec Docker

```bash
# .env
AUTH_MODE=keycloak
KEYCLOAK_URL=http://192.168.56.40:8081          # adresse vue par le navigateur (émetteur)
KEYCLOAK_INTERNAL_URL=http://keycloak:8080      # adresse vue par le service
SOC_APP_URL=http://192.168.56.40:8000           # redirections autorisées
KEYCLOAK_ADMIN_PASSWORD=<mot de passe administrateur>
SOC_DEMO_PASSWORD=<12 caractères minimum>

docker compose up -d --build                    # Keycloak démarre avec l'application
```

Le realm `config/keycloak/soc-realm.json` est importé au premier démarrage : client `soc-investigator`, rôles,
connexion par e-mail autorisée, marqueur d'audience, politique de mot de passe (12 caractères, différent de l'identifiant), protection contre la
force brute (blocage après 5 échecs), jetons d'accès de 5 minutes, et quatre comptes de démonstration
(`jdupont` analyste, `mmanager` responsable, `aaudit` auditeur, `jjunior` junior) avec le mot de passe
`SOC_DEMO_PASSWORD`. Console d'administration : `KEYCLOAK_URL/admin` (compte `admin`).

### Sans Docker

```bash
cp config/keycloak/soc-realm.json <keycloak>/data/import/
SOC_APP_URL=http://localhost:8000 SOC_DEMO_PASSWORD=<12 caractères min.> \
KC_BOOTSTRAP_ADMIN_USERNAME=admin KC_BOOTSTRAP_ADMIN_PASSWORD=<mot de passe> \
  <keycloak>/bin/kc.sh start-dev --http-port 8081 --import-realm
AUTH_MODE=keycloak KEYCLOAK_URL=http://localhost:8081 uvicorn app.api:app --port 8000
```

### Avant une exploitation réelle

- Keycloak en mode `start` (non `start-dev`) avec une base PostgreSQL et HTTPS ; `KEYCLOAK_VERIFY_TLS=true`.
- Changer les mots de passe de démonstration, activer l'OTP (action requise « Configure OTP ») pour les rôles
  `soc_manager` et `auditor`.
- Ajuster `SOC_APP_URL` (redirections autorisées) à l'adresse réelle de l'application.

## Vérification

- `tests/test_oidc.py` : jetons valides, cumul des rôles, expirés, autre realm, autre application, jeton
  d'identité, clé inconnue, sans signature, confusion HS256, sans rôle SOC, modes `keycloak` et `mixed`,
  rotation des clés, investigation et validation menées par des utilisateurs Keycloak, auditeur en lecture seule.
- `tests/test_oidc.py` (connexion) : e-mail + mot de passe, mauvais mot de passe, cookies HttpOnly, en-tête CSRF
  exigé, rafraîchissement d'un jeton expiré, déconnexion.
- `frontend/e2e/connexion-keycloak.cjs` : parcours réel avec un serveur Keycloak 26.5 et Chromium (formulaire
  e-mail + mot de passe, refus d'un mauvais mot de passe, jeton absent du stockage et cookie inaccessible au
  JavaScript, chaîne automatique jusqu'au ticket, session conservée au rechargement, déconnexion, auditeur,
  journalisation des connexions) — 14 vérifications.
