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

1. **Multi-sites par appartenance.** Chaque utilisateur a un établissement d'attache ; la table
   `user_establishments` lui en ouvre d'autres (compte de démo `direction@groupe.prepcast.ma`).
   Le site actif voyage dans l'en-tête `X-Establishment-Id`, vérifié à chaque requête.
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
9. **Données de démo** : chaque service de démo est créé à la date du jour, avec les effectifs, le
   signal et l'horloge de la plateforme actuelle (petit-déjeuner de l'hôtel : 100 prévus, 60 servis,
   « Départ de groupe : −30 » à 09:12, horloge 09:30).
10. **Polices auto-hébergées** (`@fontsource`, licence OFL) plutôt que Google Fonts : aucune requête
    vers un tiers, CSP `font-src 'self'`. Vite ne les intègre pas en `data:`, sinon la CSP les bloque.
11. **Démarrage du conteneur backend** : `alembic upgrade head`, puis, si `SEED_DEMO=true`, le seed et
    l'entraînement de tous les plats (quelques secondes), puis uvicorn sous un utilisateur non root.
12. **Historique simulé non stocké.** Il est recalculé à l'entraînement par `ml/synthetic.py`, graine
    `segment|service|plat|ratio`, portage exact du générateur JavaScript de la plateforme (mêmes lignes).
    Seul l'historique importé en CSV est stocké (`history_records`) ; il remplace le simulé dès 30 lignes.
13. **Registre des modèles par empreinte.** Un modèle est réentraîné seulement si son empreinte change
    (graine, source, Cr, Cs, hyperparamètres, nombre de lignes). Changer Cr ou Cs relance l'entraînement
    en tâche de fond ; `make train` utilise un pool de processus (34 plats en moins de 10 s).
14. **Horloge de démonstration** (`DEMO_MODE=true`) : le service du jour garde une heure figée
    (`service_days.clock`) pour que la démo tombe toujours au même moment ; « Rejouer le service » la fait
    avancer sur 40 minutes en ~11 s. Hors mode démo, l'horloge est l'heure réelle de Casablanca.
15. **Bilan sur 28 jours** : calculé sur les jours de test du backtest de chaque plat. Une pièce de
    monnaie à graine fixe désigne les jours « avec conseil » (niveau du modèle) et « sans conseil »
    (méthode du chef simulée). Les ruptures sont converties en minutes sur une fenêtre de 45 min.
16. **Temps réel minimal** : le WebSocket n'envoie qu'un ordre « rafraîchir » (avec un message de toast) ;
    le navigateur relit la prévision par l'API. Une seule source de vérité, pas de logique dans le canal.
17. **Mode dégradé** : un plat dont le modèle échoue est renvoyé avec `status = "unavailable"` et sans
    quantité ; l'interface l'affiche et laisse décider le chef. Si l'API ne répond plus, un bandeau le dit.
18. **Frontend** : le style reprend la feuille CSS de la plateforme (`styles/theme.css`) plutôt que des
    classes Tailwind, pour rester fidèle à la maquette. Les pages à graphiques (Modèle IA, Bilan) sont
    chargées à la demande.
