"""Monthly report (rule 4.8). Until real services have been recorded, the advice is measured
on the backtest days of every active dish: a seeded coin decides, day by day, whether the kitchen
followed the advice (model level) or its usual method (simulated chef)."""

import math
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ml import registry
from app.ml.synthetic import make_rng
from app.models import Decision, Dish, Establishment, Segment, Service, ServiceDay
from app.services.clock import local_today
from app.services.forecast_service import load_settings

REPORT_DAYS = 28
DAYS_PER_MONTH = 30
LAST_BATCH_WINDOW_MINUTES = 45  # a shortage runs the dish out over the last batch window
# Monthly cost of the front desk's input time (DH), by segment
INPUT_COST_MAD: dict[Segment, int] = {Segment.cafe: 60, Segment.restaurant: 120, Segment.hotel: 360}


@dataclass
class DishOutcome:
    name: str
    days: list[dict[str, Any]]
    monthly_avoided_mad: float


def _mean(values: list[float]) -> float:
    return sum(values) / len(values) if values else 0.0


async def dish_outcomes(db: AsyncSession, establishment: Establishment) -> list[DishOutcome]:
    settings = await load_settings(db, establishment.id)
    rows = (
        await db.execute(
            select(Dish, Service)
            .join(Service, Service.id == Dish.service_id)
            .where(Service.establishment_id == establishment.id, Dish.active.is_(True))
            .order_by(Service.open_time, Dish.id)
        )
    ).all()
    outcomes = []
    for dish, service in rows:
        bundle = await registry.get_bundle(
            db,
            dish,
            service,
            establishment.segment.value,
            settings.cost_stockout_mad,
            settings.cost_waste_mad,
        )
        report = bundle.meta["report"]
        per_day = (report["cost_chef"] - report["cost_model"]) / max(1, report["n_test"])
        outcomes.append(
            DishOutcome(dish.name, report["days"][-REPORT_DAYS:], per_day * DAYS_PER_MONTH)
        )
    return outcomes


async def advice_gap(db: AsyncSession, establishment_id: int) -> dict[str, Any]:
    since = local_today() - timedelta(days=DAYS_PER_MONTH)
    decisions = list(
        await db.scalars(
            select(Decision)
            .join(ServiceDay, ServiceDay.id == Decision.service_day_id)
            .join(Service, Service.id == ServiceDay.service_id)
            .where(Service.establishment_id == establishment_id, ServiceDay.date >= since)
        )
    )
    corrected = [d for d in decisions if d.chef_qty != d.advised_qty]
    return {
        "decisions": len(decisions),
        "corrections": len(corrected),
        "mean_gap_pieces": _mean([abs(d.chef_qty - d.advised_qty) for d in decisions]),
    }


async def build_report(db: AsyncSession, establishment: Establishment) -> dict[str, Any]:
    outcomes = await dish_outcomes(db, establishment)
    # Days are aligned on the most recent one; a dish with a shorter (imported) history only
    # counts on the days it has.
    n_days = max((len(o.days) for o in outcomes), default=0)
    coin = make_rng(f"bilan|{establishment.segment.value}")
    days: list[dict[str, Any]] = []
    for i in range(n_days):
        with_advice = coin() < 0.5
        leftovers, stockout = [], []
        for o in outcomes:
            index = len(o.days) - n_days + i
            if index < 0:
                continue
            d = o.days[index]
            cooked = d["level"] if with_advice else d["chef"]
            actual, expected = d["actual"], max(1, d["expected"])
            leftovers.append(max(0, cooked - actual) / expected * 100)
            short = max(0, actual - cooked)
            stockout.append(LAST_BATCH_WINDOW_MINUTES * short / actual if actual else 0.0)
        days.append(
            {
                "day": i + 1,
                "with_advice": with_advice,
                "leftovers_per_100": round(_mean(leftovers), 2),
                "stockout_minutes": round(_mean(stockout), 2),
            }
        )
    with_days = [d for d in days if d["with_advice"]]
    without = [d for d in days if not d["with_advice"]]
    left_with = _mean([d["leftovers_per_100"] for d in with_days])
    left_without = _mean([d["leftovers_per_100"] for d in without])
    reduction = 1 - left_with / left_without if left_without else 0.0

    per_dish: list[dict[str, Any]] = sorted(
        ({"name": o.name, "avoided_mad": round(o.monthly_avoided_mad)} for o in outcomes),
        key=lambda x: -int(x["avoided_mad"]),
    )
    avoided = sum(int(x["avoided_mad"]) for x in per_dish)
    percent = math.floor(reduction * 100 + 0.5)
    input_cost = INPUT_COST_MAD[establishment.segment]
    return {
        "establishment": establishment.name,
        "title": f"Les restes baissent de {percent} % les jours avec conseil",
        "leftovers_reduction": reduction,
        "kpis": {
            "net_gain_mad": avoided - input_cost - establishment.plan_price_mad,
            "avoided_mad": avoided,
            "input_cost_mad": input_cost,
            "subscription_mad": establishment.plan_price_mad,
            "leftovers_per_100_with": round(left_with, 2),
            "leftovers_per_100_without": round(left_without, 2),
            "stockout_minutes_with": round(_mean([d["stockout_minutes"] for d in with_days]), 2),
            "stockout_minutes_without": round(_mean([d["stockout_minutes"] for d in without]), 2),
        },
        "advice_gap": await advice_gap(db, establishment.id),
        "days": days,
        "dishes": per_dish,
    }


def report_csv(report: dict[str, Any]) -> str:
    lines = ["jour;conseil;restes_pour_100;minutes_rupture"]
    for d in report["days"]:
        lines.append(
            f"{d['day']};{'oui' if d['with_advice'] else 'non'};"
            f"{str(d['leftovers_per_100']).replace('.', ',')};"
            f"{str(d['stockout_minutes']).replace('.', ',')}"
        )
    lines += ["", "plat;cout_evite_dh_par_mois"]
    lines += [f"{d['name']};{d['avoided_mad']}" for d in report["dishes"]]
    return "\n".join(lines) + "\n"
