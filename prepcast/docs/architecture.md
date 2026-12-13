# Architecture de PrepCast

## Composants

```text
 Accueil (tablette)        Cuisine (téléphone / écran)        Direction (ordinateur)
        │                            ▲                                 │
        │ signaux, effectifs         │ quantités, statuts              │ menu, coûts, modèle, bilan
        ▼                            │                                 ▼
 ┌──────────────────────── nginx (frontend React, en-têtes de sécurité) ─────────────────────────┐
 │   /            fichiers statiques (SPA)                                                        │
 │   /api/*  ──►  FastAPI  ── services métier purs (attendance, newsvendor, forecast, reporting)  │
 │   /ws/*   ──►  WebSocket par service du jour          │                                       │
 └───────────────────────────────────────────────────────┼───────────────────────────────────────┘
                                                         ▼
                                PostgreSQL 16  +  volume models_store (joblib)
```

Flux principal : l'accueil saisit un signal agrégé (« Départ de groupe : −30 ») → l'API recalcule les
clients encore attendus → le modèle de chaque plat actif donne une fourchette et une quantité →
la cuisine reçoit la mise à jour par WebSocket → le chef valide ou corrige → la décision est
enregistrée et alimente le bilan.

## Découpage du backend

| Dossier | Rôle |
|---|---|
| `app/core` | configuration, sécurité (JWT, Argon2, limite de connexions), logs JSON |
| `app/db` | base déclarative, moteur asynchrone, session |
| `app/models` | tables SQLAlchemy |
| `app/schemas` | entrées et sorties Pydantic |
| `app/api` | dépendances (utilisateur, rôles, périmètre établissement) et routes, sans logique métier |
| `app/services` | règles métier pures et testées |
| `app/ml` | historique simulé, variables, entraînement, test sur le passé, registre des modèles |

## Plan de construction

| Phase | Contenu | Critère d'acceptation |
|---|---|---|
| 1. Socle | arborescence, docker-compose, configuration, base, migrations, auth + RBAC, seed | `make up` démarre ; connexion des 3 rôles ; `test_rbac` vert |
| 2. Domaine | clients attendus, vendeur de journaux, signaux, effectifs, menu, décisions, WebSocket | `test_attendance`, `test_newsvendor` verts ; un signal POST émet un message WS |
| 3. ML | historique simulé, variables, entraînement, backtest, registre, `/ml`, `/forecast`, import CSV | `test_ml_quantiles`, `test_demo_scenario` verts ; `make train` < 30 s |
| 4. Frontend | toutes les pages, temps réel, « Rejouer le service », responsive, thème cuisine | parcours démo : crêpes 3 → 28 pièces, tout le menu se recalcule |
| 5. Qualité et docs | tests frontend, lint propre, `docs/*.md`, fiche du modèle, README avec captures | outils de qualité verts, documentation complète |

## Décisions non couvertes par le cahier des charges

Chaque fois, l'option la plus simple a été retenue.

1. **Un utilisateur = un établissement.** Le sélecteur multi-sites de la direction viendra en
   phase 4, par un compte par site ; pas de table d'appartenance multiple pour l'instant.
2. **`audit_logs.establishment_id`** ajouté au modèle prévu, pour filtrer le journal par établissement
   sans jointure et pour qu'il survive à la suppression d'un utilisateur (`user_id` passe à NULL).
3. **`model_versions.is_active`** ajouté : le registre charge la dernière version active par
   (plat, quantile) ; les anciennes versions restent consultables.
4. **Refresh token sans état** (JWT dans un cookie httpOnly, `SameSite=Strict`, chemin `/api/auth`),
   renouvelé à chaque rafraîchissement. Pas de liste de révocation : la déconnexion efface le cookie et
   un compte désactivé est refusé au rafraîchissement.
5. **Limite de connexion en mémoire** (5 échecs par IP + e-mail sur 5 min). Suffit pour un seul processus
   uvicorn ; à remplacer par un stockage partagé si l'API passe à plusieurs processus.
6. **Ressource d'un autre établissement → 404**, jamais 403, pour ne pas confirmer qu'un identifiant existe.
7. **Énumérations stockées en texte** (`native_enum=False`) : même schéma sous PostgreSQL et SQLite
   (tests), migrations plus simples.
8. **Fuseau horaire** `Africa/Casablanca` (paramètre `TIMEZONE`), base IANA embarquée via `tzdata`.
   Le jour de la semaine du service est une donnée saisie (contexte du modèle) et non déduite de la
   date, pour que la démo soit un mardi quel que soit le jour du lancement.
9. **Données de démo** : le service de démo (petit-déjeuner du Riad Hôtel Atlas) est créé à la date du
   jour. Les 180 jours d'historique simulé sont ajoutés en phase 3, avec `ml/synthetic.py`.
10. **Polices auto-hébergées** (`@fontsource`, licence OFL) plutôt que Google Fonts : aucune requête
    vers un tiers, CSP `font-src 'self'`. Vite ne les intègre pas en `data:`, sinon la CSP les bloque.
11. **Démarrage du conteneur backend** : `alembic upgrade head`, puis le seed si `SEED_DEMO=true`,
    puis uvicorn sous un utilisateur non root.
