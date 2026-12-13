#!/bin/sh
# Apply migrations, load the demo data and train the models if asked, then start the API.
set -e
alembic upgrade head
if [ "${SEED_DEMO:-false}" = "true" ]; then
  python -m scripts.seed_demo
  # Train every dish now (a few seconds) so the first forecast answers at once.
  python -m scripts.train_all
fi
exec "$@"
