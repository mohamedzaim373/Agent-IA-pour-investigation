#!/usr/bin/env bash
# Validation de bout en bout de l'application unifiée dans un vrai navigateur.
# Démarre le service sur une base neuve (laboratoire simulé), crée les jetons de démonstration,
# construit l'interface si nécessaire, puis exécute frontend/e2e/parcours-analyste.cjs et
# frontend/e2e/base-connaissances.cjs (KB_E2E=0 pour l'omettre). Les jetons ne servent qu'aux tests :
# en production la connexion se fait par e-mail + mot de passe Keycloak (frontend/e2e/connexion-keycloak.cjs).
set -euo pipefail
cd "$(dirname "$0")/.."
PORT="${PORT:-8765}"
WORK="$(mktemp -d)"
export DATA_DIR="$WORK/data" RUNS_DIR="$WORK/runs" AUTH_MODE=token SIMULATION_SEED_QUEUE=true BACKEND=simulation LLM_PROVIDER="${LLM_PROVIDER:-offline}" WEBHOOK_TOKEN=e2e PIPELINE_QUIET_S=3 PIPELINE_MAX_HOLD_S=20
[ -f app/static/index.html ] || (cd frontend && npm ci && npm run build)
ANALYST_TOKEN="$(python -m scripts.create_token jdupont | tail -1)"
AUDITOR_TOKEN="$(python -m scripts.create_token aaudit | tail -1)"
uvicorn app.api:app --port "$PORT" > "$WORK/service.log" 2>&1 &
SERVICE=$!
trap 'kill $SERVICE 2>/dev/null || true' EXIT
for _ in $(seq 1 60); do curl -sf "http://localhost:$PORT/api/health" > /dev/null && break; sleep 1; done
if [ "${ANALYST_E2E:-1}" = "1" ]; then
  BASE_URL="http://localhost:$PORT" ANALYST_TOKEN="$ANALYST_TOKEN" AUDITOR_TOKEN="$AUDITOR_TOKEN" SHOTS_DIR="$WORK" \
    node frontend/e2e/parcours-analyste.cjs
fi
# Base de connaissances, TI structurée et corrélation (index Qdrant construit ou mis à jour au démarrage)
if [ "${KB_E2E:-1}" = "1" ]; then
  BASE_URL="http://localhost:$PORT" ANALYST_TOKEN="$ANALYST_TOKEN" SHOTS_DIR="$WORK" node frontend/e2e/base-connaissances.cjs
fi
echo "Captures d'écran : $WORK/shots"
