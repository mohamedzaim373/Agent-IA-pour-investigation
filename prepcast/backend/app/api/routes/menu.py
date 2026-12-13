"""Menu editing (direction). Editing a dish's ratio changes its simulated history, hence its
models: the registry retrains it on the next forecast."""

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import func, select

from app.api.deps import DbSession, Manager, get_scoped_dish, get_scoped_service
from app.models import Dish
from app.schemas.dish import DishCreate, DishOut, DishUpdate
from app.services import audit

router = APIRouter(tags=["menu"])

DUPLICATE = HTTPException(
    status_code=status.HTTP_409_CONFLICT, detail="Un plat porte déjà ce nom dans ce service."
)


async def _name_taken(
    db: DbSession, service_id: int, name: str, exclude: int | None = None
) -> bool:
    query = select(Dish.id).where(
        Dish.service_id == service_id, func.lower(Dish.name) == name.strip().lower()
    )
    if exclude is not None:
        query = query.where(Dish.id != exclude)
    return await db.scalar(query) is not None


@router.post("/services/{service_id}/dishes", response_model=DishOut, status_code=201)
async def create_dish(service_id: int, payload: DishCreate, actor: Manager, db: DbSession) -> Dish:
    service = await get_scoped_service(db, actor, service_id)
    if await _name_taken(db, service.id, payload.name):
        raise DUPLICATE
    dish = Dish(service_id=service.id, **{**payload.model_dump(), "name": payload.name.strip()})
    db.add(dish)
    await db.flush()
    await audit.record(db, actor, "dish.create", "dish", dish.id)
    await db.commit()
    return dish


@router.patch("/dishes/{dish_id}", response_model=DishOut)
async def update_dish(dish_id: int, payload: DishUpdate, actor: Manager, db: DbSession) -> Dish:
    dish, service = await get_scoped_dish(db, actor, dish_id)
    changes = payload.model_dump(exclude_unset=True)
    if "name" in changes:
        changes["name"] = changes["name"].strip()
        if await _name_taken(db, service.id, changes["name"], exclude=dish.id):
            raise DUPLICATE
    for field, value in changes.items():
        setattr(dish, field, value)
    await audit.record(db, actor, "dish.update", "dish", dish.id)
    await db.commit()
    return dish


@router.delete("/dishes/{dish_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_dish(dish_id: int, actor: Manager, db: DbSession) -> None:
    dish, _ = await get_scoped_dish(db, actor, dish_id)
    await audit.record(db, actor, "dish.delete", "dish", dish.id)
    await db.delete(dish)
    await db.commit()
