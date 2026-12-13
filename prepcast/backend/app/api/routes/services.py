from fastapi import APIRouter
from sqlalchemy import select

from app.api.deps import AnyRole, DbSession, get_scoped_service
from app.models import Dish, Service
from app.schemas.dish import DishOut
from app.schemas.service import ServiceOut

router = APIRouter(prefix="/services", tags=["services"])


@router.get("", response_model=list[ServiceOut])
async def list_services(user: AnyRole, db: DbSession) -> list[Service]:
    rows = await db.scalars(
        select(Service)
        .where(Service.establishment_id == user.establishment_id)
        .order_by(Service.open_time)
    )
    return list(rows)


@router.get("/{service_id}", response_model=ServiceOut)
async def get_service(service_id: int, user: AnyRole, db: DbSession) -> Service:
    return await get_scoped_service(db, user, service_id)


@router.get("/{service_id}/dishes", response_model=list[DishOut])
async def list_dishes(service_id: int, user: AnyRole, db: DbSession) -> list[Dish]:
    service = await get_scoped_service(db, user, service_id)
    rows = await db.scalars(select(Dish).where(Dish.service_id == service.id).order_by(Dish.id))
    return list(rows)
