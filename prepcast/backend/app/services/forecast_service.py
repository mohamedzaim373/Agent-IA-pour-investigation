"""Assemble a full forecast for a service day: attendance, then for every active dish
features → models → range → quantity → status (rule 4.4)."""

import logging
import math
from dataclasses import dataclass
from datetime import datetime, time
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ml import registry
from app.ml.features import Context, build_features
from app.models import (
    Decision,
    Dish,
    Establishment,
    EstablishmentSettings,
    Service,
    ServiceDay,
    Signal,
    Stock,
)
from app.services.attendance import Attendance, SignalInput, expected_clients
from app.services.clock import minutes_between, service_time
from app.services.newsvendor import Advice, decide

logger = logging.getLogger(__name__)
FULL_BATCH_MARGIN = 1.15  # "restes évités": compared with a full batch at ratio x 1.15


@dataclass
class DishForecast:
    dish: Dish
    stock: int
    advice: Advice | None
    model_version_id: int | None
    decision: Decision | None


async def load_settings(db: AsyncSession, establishment_id: int) -> EstablishmentSettings:
    row = await db.get(EstablishmentSettings, establishment_id)
    if row is None:
        row = EstablishmentSettings(establishment_id=establishment_id)
        db.add(row)
        await db.flush()
    return row


async def day_attendance(db: AsyncSession, day: ServiceDay) -> Attendance:
    signals = await db.scalars(select(Signal).where(Signal.service_day_id == day.id))
    return expected_clients(
        day.expected,
        day.served,
        [SignalInput(s.type.value, s.amount, s.cancelled_at is not None) for s in signals],
    )


def day_context(day: ServiceDay) -> Context:
    return Context(day.weekday, day.weather, day.season, day.ramadan, day.group_share)


async def forecast_dishes(
    db: AsyncSession, day: ServiceDay, service: Service, establishment: Establishment
) -> tuple[Attendance, list[DishForecast], time]:
    settings = await load_settings(db, establishment.id)
    attendance = await day_attendance(db, day)
    now = service_time(day)
    dishes = list(
        await db.scalars(
            select(Dish)
            .where(Dish.service_id == service.id, Dish.active.is_(True))
            .order_by(Dish.id)
        )
    )
    stocks = {
        s.dish_id: s.quantity
        for s in await db.scalars(select(Stock).where(Stock.service_day_id == day.id))
    }
    decisions = {
        d.dish_id: d
        for d in await db.scalars(select(Decision).where(Decision.service_day_id == day.id))
    }
    features = build_features(attendance.expected, day_context(day))
    results: list[DishForecast] = []
    for dish in dishes:
        stock = stocks.get(dish.id, dish.start_stock)
        try:
            bundle = await registry.get_bundle(
                db,
                dish,
                service,
                establishment.segment.value,
                settings.cost_stockout_mad,
                settings.cost_waste_mad,
            )
            rates = bundle.predict_rates(features)
            advice = decide(
                rate_low=rates["q10"],
                rate_high=rates["q90"],
                rate_star=rates["qstar"],
                expected=attendance.expected,
                stock=stock,
                close_time=service.close_time,
                prep_minutes=dish.prep_minutes,
                now=now,
            )
            version_id = bundle.qstar_version_id
        except Exception:  # degraded mode: the chef decides without advice for this dish
            logger.exception("forecast failed", extra={"dish_id": dish.id})
            advice, version_id = None, None
        results.append(DishForecast(dish, stock, advice, version_id, decisions.get(dish.id)))
    return attendance, results, now


def _time(value: time) -> str:
    return value.strftime("%H:%M")


def _iso(value: datetime) -> str:
    return value.isoformat()


async def build_forecast(
    db: AsyncSession, day: ServiceDay, service: Service, establishment: Establishment
) -> dict[str, Any]:
    attendance, results, now = await forecast_dishes(db, day, service, establishment)
    dishes_out: list[dict[str, Any]] = []
    to_launch = late = pieces = 0
    avoided = 0.0
    for r in results:
        a = r.advice
        if a is not None:
            to_launch += a.status != "wait"
            late += a.status == "late"
            pieces += a.to_cook
            full = math.ceil(r.dish.ratio_per_client * FULL_BATCH_MARGIN * attendance.expected)
            avoided += max(0, full - a.level) * r.dish.unit_cost_mad
        dishes_out.append(
            {
                "dish_id": r.dish.id,
                "name": r.dish.name,
                "prep_minutes": r.dish.prep_minutes,
                "unit_cost_mad": r.dish.unit_cost_mad,
                "stock": r.stock,
                "model_available": a is not None,
                "low": a.low if a else None,
                "high": a.high if a else None,
                "level": a.level if a else None,
                "to_cook": a.to_cook if a else None,
                "status": a.status if a else "unavailable",
                "launch_before": _time(a.launch_before) if a else None,
                "model_version_id": r.model_version_id,
                "decision": (
                    {
                        "chef_qty": r.decision.chef_qty,
                        "advised_qty": r.decision.advised_qty,
                        "decided_at": _iso(r.decision.decided_at),
                    }
                    if r.decision
                    else None
                ),
            }
        )
    return {
        "service_day_id": day.id,
        "now": _time(now),
        "close_time": _time(service.close_time),
        "minutes_to_close": minutes_between(now, service.close_time),
        "attendance": {
            "planned": attendance.planned,
            "served": attendance.served,
            "remaining": attendance.remaining,
            "departures": attendance.departures,
            "arrivals": attendance.arrivals,
            "traffic_drop_pct": attendance.traffic_drop_pct,
            "expected": attendance.expected,
        },
        "kpis": {
            "dishes_to_launch": to_launch,
            "late": late,
            "total_pieces": pieces,
            "avoided_waste_mad": round(avoided, 2),
        },
        "dishes": dishes_out,
    }
