"""Front desk: headcounts, model context and aggregated signals of a service day."""

from fastapi import APIRouter, status
from sqlalchemy import delete, select

from app.api.deps import (
    AnyRole,
    DbSession,
    FrontOrManager,
    get_scoped_service_day,
    get_scoped_signal,
)
from app.api.presenters import service_day_out, signal_out
from app.models import Decision, Signal
from app.schemas.service_day import ServiceDayOut, ServiceDayUpdate
from app.schemas.signal import SignalCreate, SignalOut
from app.services import audit
from app.services.clock import service_datetime
from app.services.realtime import notify

router = APIRouter(tags=["signals"])


@router.get("/service-days/{service_day_id}", response_model=ServiceDayOut)
async def get_day(service_day_id: int, actor: AnyRole, db: DbSession) -> ServiceDayOut:
    day, service = await get_scoped_service_day(db, actor, service_day_id)
    return await service_day_out(db, day, service)


@router.patch("/service-days/{service_day_id}", response_model=ServiceDayOut)
async def update_day(
    service_day_id: int, payload: ServiceDayUpdate, actor: FrontOrManager, db: DbSession
) -> ServiceDayOut:
    day, service = await get_scoped_service_day(db, actor, service_day_id)
    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(day, field, value)
    await audit.record(db, actor, "service_day.update", "service_day", day.id)
    await db.commit()
    await notify(day.id, "service_day")
    return await service_day_out(db, day, service)


@router.get("/service-days/{service_day_id}/signals", response_model=list[SignalOut])
async def list_signals(service_day_id: int, actor: AnyRole, db: DbSession) -> list[SignalOut]:
    day, _ = await get_scoped_service_day(db, actor, service_day_id)
    rows = await db.scalars(
        select(Signal).where(Signal.service_day_id == day.id).order_by(Signal.created_at, Signal.id)
    )
    return [signal_out(s) for s in rows]


@router.post(
    "/service-days/{service_day_id}/signals",
    response_model=SignalOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_signal(
    service_day_id: int, payload: SignalCreate, actor: FrontOrManager, db: DbSession
) -> SignalOut:
    day, _ = await get_scoped_service_day(db, actor, service_day_id)
    signal = Signal(
        service_day_id=day.id,
        type=payload.type,
        amount=payload.amount,
        note=payload.note,
        created_at=service_datetime(day),
    )
    db.add(signal)
    await db.flush()
    await audit.record(db, actor, "signal.create", "signal", signal.id)
    await db.commit()
    await notify(day.id, "signal", "Nouveau signal de l'accueil : la cuisine est à jour")
    return signal_out(signal)


async def _set_cancelled(
    signal_id: int, actor: FrontOrManager, db: DbSession, *, cancelled: bool
) -> SignalOut:
    signal = await get_scoped_signal(db, actor, signal_id)
    day, _ = await get_scoped_service_day(db, actor, signal.service_day_id)
    signal.cancelled_at = service_datetime(day) if cancelled else None
    # The previous validations no longer match the new attendance.
    await db.execute(delete(Decision).where(Decision.service_day_id == day.id))
    await audit.record(
        db, actor, "signal.cancel" if cancelled else "signal.restore", "signal", signal.id
    )
    await db.commit()
    await notify(
        day.id,
        "signal",
        "Signal annulé : tout le menu est recalculé"
        if cancelled
        else "Signal rétabli : tout le menu est recalculé",
    )
    return signal_out(signal)


@router.delete("/signals/{signal_id}", response_model=SignalOut)
async def cancel_signal(signal_id: int, actor: FrontOrManager, db: DbSession) -> SignalOut:
    """Cancel a signal (kept in the log, struck through)."""
    return await _set_cancelled(signal_id, actor, db, cancelled=True)


@router.post("/signals/{signal_id}/restore", response_model=SignalOut)
async def restore_signal(signal_id: int, actor: FrontOrManager, db: DbSession) -> SignalOut:
    return await _set_cancelled(signal_id, actor, db, cancelled=False)
