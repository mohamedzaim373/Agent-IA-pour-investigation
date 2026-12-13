"""Kitchen actions: stock in place, validate or correct the advice."""

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import delete, select

from app.api.deps import NOT_FOUND, DbSession, KitchenOrManager, get_scoped_service_day
from app.models import Decision, Dish, Establishment, ServiceDay, Stock
from app.schemas.decision import DecisionCreate, StockUpdate
from app.services import audit
from app.services.forecast_service import DishForecast, forecast_dishes
from app.services.realtime import notify

router = APIRouter(prefix="/service-days/{service_day_id}", tags=["decisions"])


async def _forecasts(
    db: DbSession, actor: KitchenOrManager, service_day_id: int
) -> tuple[ServiceDay, list[DishForecast]]:
    day, service = await get_scoped_service_day(db, actor, service_day_id)
    establishment = await db.get(Establishment, service.establishment_id)
    if establishment is None:
        raise NOT_FOUND
    _, results, _ = await forecast_dishes(db, day, service, establishment)
    return day, results


async def _save(db: DbSession, day: ServiceDay, f: DishForecast, chef_qty: int | None) -> None:
    if f.advice is None and chef_qty is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Pas de conseil disponible pour {f.dish.name} : saisissez la quantité du chef.",
        )
    advised = f.advice.to_cook if f.advice else 0
    await db.execute(
        delete(Decision).where(Decision.service_day_id == day.id, Decision.dish_id == f.dish.id)
    )
    db.add(
        Decision(
            service_day_id=day.id,
            dish_id=f.dish.id,
            advised_qty=advised,
            chef_qty=advised if chef_qty is None else chef_qty,
            low=f.advice.low if f.advice else 0,
            high=f.advice.high if f.advice else 0,
            level=f.advice.level if f.advice else 0,
            model_version_id=f.model_version_id,
        )
    )


@router.post("/decisions", status_code=status.HTTP_204_NO_CONTENT)
async def decide_dish(
    service_day_id: int, payload: DecisionCreate, actor: KitchenOrManager, db: DbSession
) -> None:
    """Validate the advice (no chef_qty) or correct it (chef_qty)."""
    day, results = await _forecasts(db, actor, service_day_id)
    target = next((f for f in results if f.dish.id == payload.dish_id), None)
    if target is None:
        raise NOT_FOUND
    await _save(db, day, target, payload.chef_qty)
    action = "decision.validate" if payload.chef_qty is None else "decision.correct"
    await audit.record(db, actor, action, "dish", target.dish.id)
    await db.commit()
    await notify(day.id, "decision")


@router.post("/decisions/all", status_code=status.HTTP_204_NO_CONTENT)
async def validate_menu(service_day_id: int, actor: KitchenOrManager, db: DbSession) -> None:
    day, results = await _forecasts(db, actor, service_day_id)
    for f in results:
        if f.advice is not None:
            await _save(db, day, f, None)
    await audit.record(db, actor, "decision.validate_all", "service_day", day.id)
    await db.commit()
    await notify(day.id, "decision", "Tout le menu est validé")


@router.put("/stocks/{dish_id}", status_code=status.HTTP_204_NO_CONTENT)
async def set_stock(
    service_day_id: int, dish_id: int, payload: StockUpdate, actor: KitchenOrManager, db: DbSession
) -> None:
    day, service = await get_scoped_service_day(db, actor, service_day_id)
    dish = await db.scalar(select(Dish).where(Dish.id == dish_id, Dish.service_id == service.id))
    if dish is None:
        raise NOT_FOUND
    stock = await db.get(Stock, (day.id, dish.id))
    if stock is None:
        db.add(Stock(service_day_id=day.id, dish_id=dish.id, quantity=payload.quantity))
    else:
        stock.quantity = payload.quantity
    # A new stock makes the previous validation of this dish obsolete.
    await db.execute(
        delete(Decision).where(Decision.service_day_id == day.id, Decision.dish_id == dish.id)
    )
    await db.commit()
    await notify(day.id, "stock")
