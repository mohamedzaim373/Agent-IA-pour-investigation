# Authentification avec Keycloak (ENF-05, GP-03)

L'application accepte trois modes, choisis par `AUTH_MODE` :

| Mode | Analystes | Usage |
|---|---|---|
| `token` (défaut) | jeton délivré par `python -m scripts.create_token <analyste>` | développement, tests, laboratoire sans Keycloak |
| `keycloak` | connexion Keycloak (OpenID Connect) | exploitation : identifiants, MFA et sessions gérés par Keycloak |
| `mixed` | Keycloak, et jetons de service acceptés | transition, scripts et tests automatisés |

L'intégration Wazuh (`POST /api/alerts/wazuh`) garde son propre secret (`WEBHOOK_TOKEN`) dans tous les modes.

## Fonctionnement

```
navigateur ──(1) Authorization Code + PKCE──► Keycloak (realm soc)
     │  ◄──(2) jeton d'accès JWT (5 min), rafraîchi automatiquement
     └──(3) Authorization: Bearer <JWT> ──► API (/api/*)
                                             ├─ signature vérifiée avec les clés publiques du realm (JWKS)
                                             ├─ émetteur, expiration, type (accès), destinataire (soc-investigator)
                                             └─ rôles Keycloak → droits de config/analysts.yaml
```

- **Client public + PKCE (S256)** : aucun secret dans le navigateur ni dans le code de l'interface. Le flux
  implicite et l'échange direct identifiant / mot de passe (« direct access grants ») sont désactivés.
- **Jeton en mémoire** : le jeton d'accès n'est jamais écrit dans le stockage du navigateur ; au rechargement
  de la page, la session Keycloak est restaurée sans nouvelle saisie (vérification silencieuse `check-sso`).
- **Rafraîchissement** : avant chaque requête, le jeton est renouvelé s'il expire dans moins de 30 s.
- **Déconnexion** : ferme la session de l'application et la session SSO Keycloak.
- **Configuration découverte** : l'interface lit le mode et le realm sur `GET /api/auth/config` (route
  publique, sans secret) : la même construction de l'interface sert dans tous les déploiements.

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

docker compose --profile keycloak up -d --build
```

Le realm `config/keycloak/soc-realm.json` est importé au premier démarrage : client `soc-investigator`, rôles,
marqueur d'audience, politique de mot de passe (12 caractères, différent de l'identifiant), protection contre la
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
- `frontend/e2e/connexion-keycloak.cjs` : parcours réel avec un serveur Keycloak 26.5 et Chromium (refus d'un
  mauvais mot de passe, connexion PKCE, jeton absent du stockage, investigation sous l'identité Keycloak, session
  restaurée au rechargement, déconnexion SSO, auditeur, journalisation des connexions) — 12 vérifications.
  Le rafraîchissement a été vérifié avec des jetons de 45 s : quatre jetons successifs, aucune réponse 401.
