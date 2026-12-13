from fastapi import APIRouter
from sqlalchemy import select

from app.api.deps import NOT_FOUND, AnyRole, DbSession, get_scoped_service
from app.api.presenters import service_day_out
from app.models import Dish, Establishment, Service
from app.schemas.dish import DishOut
from app.schemas.service import ServiceOut
from app.schemas.service_day import ServiceDayOut
from app.services.clock import local_today
from app.services.service_days import get_or_create_day

router = APIRouter(prefix="/services", tags=["services"])


@router.get("", response_model=list[ServiceOut])
async def list_services(actor: AnyRole, db: DbSession) -> list[Service]:
    rows = await db.scalars(
        select(Service)
        .where(Service.establishment_id == actor.establishment_id)
        .order_by(Service.open_time)
    )
    return list(rows)


@router.get("/{service_id}", response_model=ServiceOut)
async def get_service(service_id: int, actor: AnyRole, db: DbSession) -> Service:
    return await get_scoped_service(db, actor, service_id)


@router.get("/{service_id}/dishes", response_model=list[DishOut])
async def list_dishes(service_id: int, actor: AnyRole, db: DbSession) -> list[Dish]:
    service = await get_scoped_service(db, actor, service_id)
    rows = await db.scalars(select(Dish).where(Dish.service_id == service.id).order_by(Dish.id))
    return list(rows)


@router.get("/{service_id}/today", response_model=ServiceDayOut)
async def today(service_id: int, actor: AnyRole, db: DbSession) -> ServiceDayOut:
    """Today's occurrence of the service (created on first access), with clock and attendance."""
    service = await get_scoped_service(db, actor, service_id)
    establishment = await db.get(Establishment, service.establishment_id)
    if establishment is None:
        raise NOT_FOUND
    day = await get_or_create_day(db, service, establishment, local_today())
    return await service_day_out(db, day, service)
