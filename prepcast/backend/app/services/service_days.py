"""Today's service days, and the demo scenario (reset and « Rejouer le service »)."""

import asyncio
import logging
from datetime import date, datetime, time, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.session import SessionLocal
from app.ml.synthetic import js_round
from app.models import Decision, Dish, Establishment, Service, ServiceDay, Signal, Stock
from app.services.demo import (
    DEMO_EVENTS,
    DEMO_SERVICES,
    REPLAY_MINUTES,
    REPLAY_TICK_SECONDS,
    SIGNAL_LEAD_MINUTES,
    demo_group_share,
    demo_weather,
)
from app.services.realtime import notify

logger = logging.getLogger(__name__)


def _shift(value: time, minutes: int) -> time:
    return (datetime.combine(date(2000, 1, 2), value) + timedelta(minutes=minutes)).time()


def _at(day: date, value: time) -> datetime:
    return datetime.combine(day, value, tzinfo=ZoneInfo(get_settings().timezone))


async def reset_day(
    db: AsyncSession,
    day: ServiceDay,
    service: Service,
    establishment: Establishment,
    *,
    replay: bool = False,
) -> None:
    """Put a service day back to its demo state (or to the start of a replay)."""
    demo = DEMO_SERVICES.get((establishment.segment, service.name))
    for model in (Signal, Stock, Decision):
        await db.execute(delete(model).where(model.service_day_id == day.id))
    dishes = list(await db.scalars(select(Dish).where(Dish.service_id == service.id)))
    db.add_all(Stock(service_day_id=day.id, dish_id=d.id, quantity=d.start_stock) for d in dishes)
    if demo is None:
        return
    day.expected = demo.planned
    day.weekday, day.season, day.ramadan = 1, 1, False  # Tuesday, mid season
    day.group_share = demo_group_share(establishment.segment)
    day.weather = demo_weather(establishment.segment, replay_start=replay)
    if replay:
        day.clock = _shift(demo.clock, -REPLAY_MINUTES)
        day.served = js_round(demo.served * 0.55)
        return
    day.clock = demo.clock
    day.served = demo.served
    event = DEMO_EVENTS[establishment.segment]
    db.add(
        Signal(
            service_day_id=day.id,
            type=event.type,
            amount=event.amount,
            note=event.note,
            created_at=_at(day.date, _shift(demo.clock, -SIGNAL_LEAD_MINUTES)),
        )
    )


async def get_or_create_day(
    db: AsyncSession, service: Service, establishment: Establishment, on: date
) -> ServiceDay:
    day = await db.scalar(
        select(ServiceDay).where(ServiceDay.service_id == service.id, ServiceDay.date == on)
    )
    if day is not None:
        return day
    day = ServiceDay(
        service_id=service.id,
        date=on,
        expected=0,
        served=0,
        weather=0,
        weekday=on.weekday(),
        season=1,
        ramadan=False,
        group_share=0.0,
    )
    db.add(day)
    await db.flush()
    if get_settings().demo_mode and (establishment.segment, service.name) in DEMO_SERVICES:
        await reset_day(db, day, service, establishment)
    else:
        dishes = list(await db.scalars(select(Dish).where(Dish.service_id == service.id)))
        db.add_all(
            Stock(service_day_id=day.id, dish_id=d.id, quantity=d.start_stock) for d in dishes
        )
    await db.commit()
    return day


# --- « Rejouer le service » ------------------------------------------------------------

_replays: dict[int, asyncio.Task[None]] = {}


def replay_running(day_id: int) -> bool:
    task = _replays.get(day_id)
    return task is not None and not task.done()


def stop_replay(day_id: int) -> bool:
    task = _replays.pop(day_id, None)
    if task and not task.done():
        task.cancel()
        return True
    return False


def start_replay(day_id: int) -> None:
    _replays[day_id] = asyncio.create_task(_replay(day_id))


async def _replay(day_id: int) -> None:
    """The clock runs over the last 40 minutes, clients are served, the signal arrives at H-18."""
    try:
        async with SessionLocal() as db:
            day = await db.get(ServiceDay, day_id)
            service = await db.get(Service, day.service_id) if day else None
            establishment = (
                await db.get(Establishment, service.establishment_id) if service else None
            )
            if day is None or service is None or establishment is None:
                return
            demo = DEMO_SERVICES[(establishment.segment, service.name)]
            event = DEMO_EVENTS[establishment.segment]
            await reset_day(db, day, service, establishment, replay=True)
            await db.commit()
            await notify(day_id, "replay")
            start = _shift(demo.clock, -REPLAY_MINUTES)
            for minute in range(1, REPLAY_MINUTES + 1):
                await asyncio.sleep(REPLAY_TICK_SECONDS)
                day.clock = _shift(start, minute)
                day.served = js_round(
                    demo.served * 0.55 + demo.served * 0.45 * minute / REPLAY_MINUTES
                )
                toast = None
                if minute == REPLAY_MINUTES - SIGNAL_LEAD_MINUTES:
                    db.add(
                        Signal(
                            service_day_id=day.id,
                            type=event.type,
                            amount=event.amount,
                            note=event.note,
                            created_at=_at(day.date, day.clock),
                        )
                    )
                    if establishment.segment.value == "cafe":
                        day.weather = 2
                    toast = "Nouveau signal de l'accueil"
                await db.commit()
                await notify(day_id, "replay", toast)
            await notify(day_id, "replay", "Service rejoué : le tableau est à jour")
    except asyncio.CancelledError:
        await notify(day_id, "replay", "Rejeu interrompu")
        raise
    except Exception:
        logger.exception("replay failed", extra={"service_day_id": day_id})
    finally:
        _replays.pop(day_id, None)
