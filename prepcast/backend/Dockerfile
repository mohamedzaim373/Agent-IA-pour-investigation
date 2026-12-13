# --- build stage: resolve and install dependencies into a virtualenv ---
FROM python:3.12-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH
WORKDIR /src
COPY pyproject.toml ./
COPY app ./app
COPY scripts ./scripts
RUN pip install .

# --- runtime stage: no compiler, non-root user ---
FROM python:3.12-slim AS runtime
ENV PATH=/opt/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --create-home --uid 10001 prepcast
COPY --from=build /opt/venv /opt/venv
WORKDIR /app
COPY --chown=prepcast:prepcast alembic.ini ./
COPY --chown=prepcast:prepcast alembic ./alembic
COPY --chown=prepcast:prepcast app ./app
COPY --chown=prepcast:prepcast scripts ./scripts
COPY --chown=prepcast:prepcast docker-entrypoint.sh ./
RUN mkdir -p /app/models_store && chown prepcast:prepcast /app/models_store
USER prepcast
EXPOSE 8000
ENTRYPOINT ["./docker-entrypoint.sh"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
