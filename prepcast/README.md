# PrepCast

**Prévoir juste assez, à chaque service.**

PrepCast aide la cuisine des hôtels, restaurants et cafés à décider combien lancer pour la dernière
fournée d'un service. L'accueil transmet des signaux agrégés (départ d'un groupe, réservation annulée,
baisse de passage) ; un modèle prévoit pour chaque plat une fourchette de demande et une quantité à
préparer ; le chef valide ou corrige ; la direction suit les restes, les ruptures et le gain.

> État : **phase 1 (socle)** terminée — authentification, rôles, isolation des établissements,
> migrations, données de démo. Voir le plan dans [docs/architecture.md](docs/architecture.md).

| Connexion | Services et menus (phase 1) |
|---|---|
| ![Connexion](docs/img/phase1-login.png) | ![Services](docs/img/phase1-service.png) |

## Démarrage rapide (Docker)

```bash
make up          # crée .env depuis .env.example si besoin, construit et démarre la pile
# → http://localhost:8080
make down
```

Comptes de démo (mot de passe `DEMO_PASSWORD` de `.env`, par défaut `PrepCast-demo-2026`) :

| Établissement | Accueil | Cuisine | Direction |
|---|---|---|---|
| Riad Hôtel Atlas (hôtel) | `accueil@atlas.prepcast.ma` | `cuisine@atlas.prepcast.ma` | `direction@atlas.prepcast.ma` |
| Restaurant Dar Zitoun | `accueil@zitoun.prepcast.ma` | `cuisine@zitoun.prepcast.ma` | `direction@zitoun.prepcast.ma` |
| Café Majorelle | `accueil@majorelle.prepcast.ma` | `cuisine@majorelle.prepcast.ma` | `direction@majorelle.prepcast.ma` |

Établissements et données entièrement fictifs.

## Développement local

Prérequis : Python 3.12+, Node 22, PostgreSQL 16 (ou SQLite pour essayer).

```bash
cp .env.example .env     # adapter DATABASE_URL
make install             # venv backend + npm ci
make migrate seed
make dev                 # API :8000, frontend :5173 (proxy /api et /ws)
```

| Commande | Effet |
|---|---|
| `make test` | tests backend (SQLite) et frontend |
| `TEST_DATABASE_URL=postgresql+asyncpg://… make test-back` | tests backend sur PostgreSQL |
| `make lint` | ruff, mypy (strict), eslint, prettier |
| `make train` | entraîne les modèles de tous les plats (phase 3) |

## Stack

FastAPI · SQLAlchemy 2 async · Alembic · PostgreSQL 16 · scikit-learn · React 18 · TypeScript · Vite ·
Tailwind · TanStack Query. Dépendances sous licences permissives (MIT, BSD, Apache 2.0, OFL pour les polices).
