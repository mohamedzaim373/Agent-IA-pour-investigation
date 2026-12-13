"""Demo mode only: replay the end of a service, reset the demo."""

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from app.api.deps import NOT_FOUND, AnyRole, DbSession, Manager, get_scoped_service_day
from app.core.config import get_settings
from app.models import Establishment, Service, ServiceDay
from app.services import audit
from app.services.clock import local_today
from app.services.demo import DEMO_SERVICES
from app.services.realtime import notify
from app.services.service_days import replay_running, reset_day, start_replay, stop_replay

router = APIRouter(tags=["demo"])


def _require_demo() -> None:
    if not get_settings().demo_mode:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Mode démo désactivé.")


@router.post("/service-days/{service_day_id}/replay")
async def replay(service_day_id: int, actor: AnyRole, db: DbSession) -> dict[str, bool]:
    """Start « Rejouer le service », or stop it if it is running."""
    _require_demo()
    day, service = await get_scoped_service_day(db, actor, service_day_id)
    establishment = await db.get(Establishment, service.establishment_id)
    if establishment is None or (establishment.segment, service.name) not in DEMO_SERVICES:
        raise NOT_FOUND
    if replay_running(day.id):
        stop_replay(day.id)
        return {"running": False}
    start_replay(day.id)
    return {"running": True}


@router.post("/demo/reset", status_code=status.HTTP_204_NO_CONTENT)
async def reset(actor: Manager, db: DbSession) -> None:
    _require_demo()
    establishment = await db.get(Establishment, actor.establishment_id)
    if establishment is None:
        raise NOT_FOUND
    rows = (
        await db.execute(
            select(ServiceDay, Service)
            .join(Service, Service.id == ServiceDay.service_id)
            .where(Service.establishment_id == establishment.id, ServiceDay.date == local_today())
        )
    ).all()
    for day, service in rows:
        stop_replay(day.id)
        await reset_day(db, day, service, establishment)
    await audit.record(db, actor, "demo.reset", "establishment", establishment.id)
    await db.commit()
    for day, _ in rows:
        await notify(day.id, "reset", "Démo remise à zéro")
