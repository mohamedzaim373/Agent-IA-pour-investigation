from typing import Any

from fastapi import APIRouter

from app.api.deps import NOT_FOUND, DbSession, KitchenOrManager, get_scoped_service_day
from app.models import Establishment
from app.schemas.forecast import ForecastOut
from app.services.forecast_service import build_forecast

router = APIRouter(prefix="/forecast", tags=["forecast"])


@router.get("/{service_day_id}", response_model=ForecastOut)
async def forecast(service_day_id: int, actor: KitchenOrManager, db: DbSession) -> dict[str, Any]:
    """Every active dish of the service at once, with attendance and KPIs."""
    day, service = await get_scoped_service_day(db, actor, service_day_id)
    establishment = await db.get(Establishment, service.establishment_id)
    if establishment is None:
        raise NOT_FOUND
    result = await build_forecast(db, day, service, establishment)
    await db.commit()
    return result
