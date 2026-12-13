# PrepCast

**Prévoir juste assez, à chaque service.**

PrepCast aide la cuisine des hôtels, restaurants et cafés à décider combien lancer pour la dernière
fournée d'un service. L'accueil transmet des signaux agrégés (départ d'un groupe, réservation annulée,
baisse de passage) ; un modèle prévoit pour chaque plat une fourchette de demande et une quantité à
préparer ; le chef valide ou corrige ; la direction suit les restes, les ruptures et le gain.

> Démonstrateur : établissements fictifs, historique des modèles **simulé** (preuve de concept, TRL 3).
> Voir [architecture](docs/architecture.md), [API](docs/api.md), [fiche du modèle](docs/model-card.md)
> et [sécurité](docs/security.md).

## Le scénario de démo

Riad Hôtel Atlas, petit-déjeuner, 09:30 : 100 clients prévus, 60 servis, et l'accueil a signalé à 09:12
« Départ de groupe : −30 ». Il reste **10 clients** : la cuisine prépare **3 crêpes** (fourchette 6 à 10,
niveau 9, stock 6). L'excursion est annulée : **40 clients** reviennent, tout le menu se recalcule et la
cuisine passe à **28 crêpes**, en direct sur l'écran cuisine.

| Signal actif : 3 crêpes | Excursion annulée : 28 crêpes |
|---|---|
| ![Service, signal actif](docs/img/service-signal.png) | ![Service, signal annulé](docs/img/service-annule.png) |

| Écran cuisine | Signaux de l'accueil |
|---|---|
| ![Écran cuisine](docs/img/ecran-cuisine.png) | ![Signaux](docs/img/signaux.png) |

| Modèle IA | Bilan |
|---|---|
| ![Modèle IA](docs/img/modele.png) | ![Bilan](docs/img/bilan.png) |

| Menu | Réglages | Téléphone |
|---|---|---|
| ![Menu](docs/img/menu.png) | ![Réglages](docs/img/reglages.png) | ![Téléphone](docs/img/telephone.png) |

## Les pages

| Page | Pour qui | Ce qu'elle fait |
|---|---|---|
| Service en cours | cuisine, direction | clients attendus et calcul, une carte par plat (quantité, fourchette, stock, statut de lancement), valider ou corriger, fil des signaux |
| Signaux de l'accueil | tous (saisie : accueil, direction) | effectifs, météo, contexte du modèle, signaux rapides, journal (annuler, rétablir) |
| Écran cuisine | cuisine, direction | écran sombre, chiffres géants, consigne de lancement |
| Modèle IA | cuisine, direction | test sur données passées par plat, graphique 10-90 %, importance des variables, réentraînement, import CSV |
| Menu | direction (cuisine en lecture) | plats, part par client, coût, préparation, stock de départ |
| Bilan | direction | restes, ruptures, gain net du mois, coût évité par plat, export CSV |
| Réglages | direction | coûts Cr et Cs (ratio critique), matrice d'accès, utilisateurs, remise à zéro de la démo |

Le bouton **Rejouer le service** (mode démo) fait défiler les 40 dernières minutes en accéléré : les
servis augmentent, le signal arrive à H−18 min et tout l'écran se met à jour.

## Démarrage rapide (Docker)

```bash
make up          # crée .env depuis .env.example si besoin, construit et démarre la pile
# → http://localhost:8080 (migrations, données de démo et entraînement des 34 plats au démarrage)
make down
```

Comptes de démo (mot de passe `DEMO_PASSWORD` de `.env`, par défaut `PrepCast-demo-2026`) :

| Établissement | Accueil | Cuisine | Direction |
|---|---|---|---|
| Riad Hôtel Atlas (hôtel) | `accueil@atlas.prepcast.ma` | `cuisine@atlas.prepcast.ma` | `direction@atlas.prepcast.ma` |
| Restaurant Dar Zitoun | `accueil@zitoun.prepcast.ma` | `cuisine@zitoun.prepcast.ma` | `direction@zitoun.prepcast.ma` |
| Café Majorelle | `accueil@majorelle.prepcast.ma` | `cuisine@majorelle.prepcast.ma` | `direction@majorelle.prepcast.ma` |
| Les trois sites | | | `direction@groupe.prepcast.ma` (sélecteur d'établissement) |

Établissements et données entièrement fictifs.

## Développement local

Prérequis : Python 3.12+, Node 22, PostgreSQL 16 (ou SQLite pour essayer).

```bash
cp .env.example .env     # adapter DATABASE_URL
make install             # venv backend + npm ci
make migrate seed train
make dev                 # API :8000, frontend :5173 (proxy /api et /ws)
```

| Commande | Effet |
|---|---|
| `make test` | tests backend (SQLite) et frontend |
| `TEST_DATABASE_URL=postgresql+asyncpg://… make test-back` | tests backend sur PostgreSQL |
| `make lint` | ruff, mypy (strict), eslint, prettier |
| `make train` | entraîne les modèles de tous les plats (moins de 10 s ; seuls les modèles périmés sont refaits) |

## Stack

FastAPI · SQLAlchemy 2 async · Alembic · PostgreSQL 16 · scikit-learn · React 18 · TypeScript · Vite ·
Tailwind · TanStack Query · Zustand · Recharts. Dépendances sous licences permissives (MIT, BSD, Apache 2.0, OFL pour les polices).

## Tests

- Backend (60 tests, SQLite ou PostgreSQL) : règles métier, historique simulé identique au générateur de
  la plateforme, quantiles, **scénario de démo 3 → 28**, rôles et isolation des établissements, WebSocket,
  import CSV, rétention, masquage des jetons dans les journaux.
- Frontend (12 tests Vitest) : formats fr-FR, carte plat (statuts, valider, corriger, mode dégradé),
  garde des rôles.
