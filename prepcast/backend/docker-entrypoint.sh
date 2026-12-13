#!/bin/sh
# Apply migrations, load the demo data if asked, then start the API.
set -e
alembic upgrade head
if [ "${SEED_DEMO:-false}" = "true" ]; then
  python -m scripts.seed_demo
fi
exec "$@"
