# Application unifiée : interface de l'analyste (React) + API et agent (FastAPI) — ENF-08
# Une seule image, un seul processus, un seul port : http://<hôte>:8000

# --- Étape 1 : construction de l'interface (frontend/ -> app/static/) --------------
FROM node:22-slim AS frontend
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# --- Étape 2 : service Python --------------------------------------------------------
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .
COPY --from=frontend /build/app/static ./app/static

# Modèles de la base de connaissances (BGE + reranker, ~240 Mo) intégrés à l'image si le réseau le permet ;
# sinon ils sont téléchargés au premier démarrage, ou remplacés par les modèles sans réseau (LSA, lexical).
ARG PRELOAD_MODELS=1
ENV KB_MODELS_DIR=/app/models HF_HUB_DISABLE_PROGRESS_BARS=1
RUN if [ "$PRELOAD_MODELS" = "1" ]; then python -m rag.kb models || echo "modèles non préchargés (réseau)"; fi

# Utilisateur sans privilèges ; seules les données d'exécution sont inscriptibles.
RUN useradd --create-home --uid 1000 investigator \
    && mkdir -p /app/investigation_lab/data /app/investigation_lab/runs /app/models \
    && chown -R investigator:investigator /app/investigation_lab /app/models
USER investigator

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=120s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/api/health', timeout=4)" || exit 1

CMD ["uvicorn", "app.api:app", "--host", "0.0.0.0", "--port", "8000"]
