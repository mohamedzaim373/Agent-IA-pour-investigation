# PrepCast — commandes courantes. Le backend utilise un virtualenv dans backend/.venv.
VENV   := backend/.venv
PY     := $(abspath $(VENV))/bin/python
BACK   := cd backend &&
FRONT  := cd frontend &&

.PHONY: help install dev dev-back dev-front migrate seed train test test-back test-front lint format up down logs clean

help:  ## Liste des commandes
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

install:  ## Installe les dépendances backend (venv) et frontend
	python3 -m venv $(VENV)
	$(PY) -m pip install -e "backend[dev]"
	$(FRONT) npm ci

dev:  ## Lance backend et frontend en mode développement
	$(MAKE) -j2 dev-back dev-front

dev-back: migrate
	$(BACK) $(PY) -m uvicorn app.main:app --reload --port 8000

dev-front:
	$(FRONT) npm run dev

migrate:  ## Applique les migrations Alembic
	$(BACK) $(PY) -m alembic upgrade head

seed:  ## Charge les données de démo (idempotent)
	$(BACK) $(PY) -m scripts.seed_demo

train:  ## Entraîne les modèles de tous les plats (phase 3)
	$(BACK) $(PY) -m scripts.train_all

test: test-back test-front  ## Tous les tests

test-back:
	$(BACK) $(PY) -m pytest -q

test-front:
	$(FRONT) npm test --if-present

lint:  ## ruff, mypy, eslint, prettier
	$(BACK) $(PY) -m ruff check . && $(PY) -m ruff format --check . && $(PY) -m mypy app scripts
	$(FRONT) npx eslint . && npx prettier --check src

format:
	$(BACK) $(PY) -m ruff format . && $(PY) -m ruff check --fix .
	$(FRONT) npx prettier --write src

up:  ## Construit et démarre db + backend + frontend (http://localhost:8080)
	@test -f .env || (cp .env.example .env && echo ".env créé depuis .env.example")
	docker compose up -d --build
	@echo "PrepCast : http://localhost:8080"

down:  ## Arrête la pile
	docker compose down

logs:
	docker compose logs -f backend

clean:
	rm -rf backend/.pytest_cache backend/.mypy_cache backend/.ruff_cache frontend/dist
