"""Retention (law 09-08): after 90 days, the detail of a service day is deleted; only its
aggregated totals (planned, served, context) remain. Old audit entries are deleted too."""

from datetime import UTC, date, datetime, time, timedelta

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AuditLog, Decision, ServiceDay, Signal, Stock


async def purge(db: AsyncSession, today: date, days: int = 90) -> dict[str, int]:
    cutoff = today - timedelta(days=days)
    old_days = select(ServiceDay.id).where(ServiceDay.date < cutoff).scalar_subquery()
    counts = {}
    for name, model in (("signals", Signal), ("stocks", Stock), ("decisions", Decision)):
        result = await db.execute(delete(model).where(model.service_day_id.in_(old_days)))
        counts[name] = result.rowcount or 0  # type: ignore[attr-defined]
    result = await db.execute(
        delete(AuditLog).where(AuditLog.at < datetime.combine(cutoff, time(), tzinfo=UTC))
    )
    counts["audit_logs"] = result.rowcount or 0  # type: ignore[attr-defined]
    await db.commit()
    return counts
