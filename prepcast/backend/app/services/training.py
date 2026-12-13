"""Batch (re)training of the dishes of a site, outside of a request."""

import asyncio
import logging
import time

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import SessionLocal
from app.ml import registry
from app.models import Dish, Establishment, Service
from app.services.forecast_service import load_settings

logger = logging.getLogger(__name__)


async def retrain_dishes(
    db: AsyncSession, establishment: Establishment, service_id: int | None = None, *, force: bool
) -> tuple[int, float]:
    settings = await load_settings(db, establishment.id)
    query = (
        select(Dish, Service)
        .join(Service, Service.id == Dish.service_id)
        .where(Service.establishment_id == establishment.id)
    )
    if service_id is not None:
        query = query.where(Service.id == service_id)
    rows = (await db.execute(query.order_by(Service.id, Dish.id))).all()
    start = time.perf_counter()
    for dish, service in rows:
        await registry.get_bundle(
            db,
            dish,
            service,
            establishment.segment.value,
            settings.cost_stockout_mad,
            settings.cost_waste_mad,
            force=force,
        )
    return len(rows), time.perf_counter() - start


async def retrain_establishment(establishment_id: int) -> None:
    try:
        async with SessionLocal() as db:
            establishment = await db.get(Establishment, establishment_id)
            if establishment is not None:
                await retrain_dishes(db, establishment, force=False)
    except asyncio.CancelledError:
        raise
    except Exception:
        logger.exception(
            "background retraining failed", extra={"establishment_id": establishment_id}
        )
