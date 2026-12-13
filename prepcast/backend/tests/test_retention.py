from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AuditLog, Decision, ServiceDay, Signal, SignalType, Stock
from app.services.clock import local_today
from app.services.retention import purge


async def test_details_older_than_90_days_are_deleted(
    db: AsyncSession, demo_ids: dict[str, int]
) -> None:
    today = local_today()
    old = ServiceDay(
        service_id=demo_ids["breakfast_service_id"],
        date=today - timedelta(days=91),
        expected=80,
        served=50,
        weekday=0,
    )
    db.add(old)
    await db.flush()
    db.add(Signal(service_day_id=old.id, type=SignalType.departure, amount=5, note=""))
    dish_id = await db.scalar(select(Stock.dish_id).limit(1))
    db.add(Stock(service_day_id=old.id, dish_id=dish_id, quantity=3))
    db.add(
        Decision(
            service_day_id=old.id,
            dish_id=dish_id,
            advised_qty=3,
            chef_qty=4,
            low=1,
            high=5,
            level=3,
        )
    )
    db.add(
        AuditLog(
            establishment_id=demo_ids["atlas_id"],
            action="x",
            entity="y",
            at=datetime.now(UTC) - timedelta(days=95),
        )
    )
    await db.commit()

    recent_signals = await db.scalar(
        select(func.count()).select_from(Signal).where(Signal.service_day_id != old.id)
    )
    counts = await purge(db, today, 90)
    assert counts == {"signals": 1, "stocks": 1, "decisions": 1, "audit_logs": 1}

    # Totals stay; recent detail is untouched.
    kept = await db.get(ServiceDay, old.id)
    assert kept is not None and kept.expected == 80
    assert await db.scalar(select(func.count()).select_from(Signal)) == recent_signals
