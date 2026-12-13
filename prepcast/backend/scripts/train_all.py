"""Train (or load, if up to date) the models of every dish of every establishment.

Usage: python -m scripts.train_all [--force]
"""

import argparse
import asyncio
import os
import time
from concurrent.futures import ProcessPoolExecutor

os.environ.setdefault("OMP_NUM_THREADS", "1")  # tiny datasets: threads cost more than they give

from sqlalchemy import select

from app.db.session import SessionLocal
from app.ml import registry
from app.models import Dish, Establishment, Service
from app.services.forecast_service import load_settings

CONCURRENCY = max(1, min(4, os.cpu_count() or 1))


async def _train_one(dish_id: int, force: bool, gate: asyncio.Semaphore) -> None:
    async with gate, SessionLocal() as db:
        dish = await db.get(Dish, dish_id)
        service = await db.get(Service, dish.service_id) if dish else None
        establishment = await db.get(Establishment, service.establishment_id) if service else None
        if dish is None or service is None or establishment is None:
            return
        settings = await load_settings(db, establishment.id)
        await registry.get_bundle(
            db,
            dish,
            service,
            establishment.segment.value,
            settings.cost_stockout_mad,
            settings.cost_waste_mad,
            force=force,
        )


async def main(force: bool) -> None:
    async with SessionLocal() as db:
        dish_ids = list(await db.scalars(select(Dish.id).order_by(Dish.id)))
    start = time.perf_counter()
    gate = asyncio.Semaphore(CONCURRENCY)
    with ProcessPoolExecutor(max_workers=CONCURRENCY) as pool:
        registry.set_executor(pool)
        try:
            await asyncio.gather(*(_train_one(i, force, gate) for i in dish_ids))
        finally:
            registry.set_executor(None)
    print(f"{len(dish_ids)} plats prêts en {time.perf_counter() - start:.1f} s")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--force", action="store_true", help="Réentraîne même si à jour")
    asyncio.run(main(parser.parse_args().force))
