from typing import Any

from fastapi import APIRouter, HTTPException, UploadFile, status
from sqlalchemy import select

from app.api.deps import (
    NOT_FOUND,
    DbSession,
    KitchenOrManager,
    Manager,
    get_scoped_dish,
    get_scoped_service,
)
from app.ml import registry
from app.ml.features import FEATURE_LABELS_FR, FEATURES
from app.models import Dish, Establishment, Service
from app.schemas.ml import (
    DishSummaryOut,
    ImportErrorOut,
    ImportOut,
    ModelReportOut,
    TrainOut,
    TrainRequest,
)
from app.services import audit
from app.services.csv_import import import_history
from app.services.forecast_service import load_settings
from app.services.training import retrain_dishes

router = APIRouter(prefix="/ml", tags=["ml"])
MAX_UPLOAD_BYTES = 5 * 1024 * 1024


async def _bundle(
    db: DbSession, establishment: Establishment, dish: Dish, service: Service
) -> registry.ModelBundle:
    settings = await load_settings(db, establishment.id)
    return await registry.get_bundle(
        db,
        dish,
        service,
        establishment.segment.value,
        settings.cost_stockout_mad,
        settings.cost_waste_mad,
    )


async def _establishment(db: DbSession, establishment_id: int) -> Establishment:
    establishment = await db.get(Establishment, establishment_id)
    if establishment is None:
        raise NOT_FOUND
    return establishment


@router.get("/dishes/{dish_id}/report", response_model=ModelReportOut)
async def dish_report(dish_id: int, actor: KitchenOrManager, db: DbSession) -> dict[str, Any]:
    dish, service = await get_scoped_dish(db, actor, dish_id)
    bundle = await _bundle(db, await _establishment(db, actor.establishment_id), dish, service)
    meta, report = bundle.meta, bundle.meta["report"]
    importances = sorted(
        (
            {"feature": f, "label": FEATURE_LABELS_FR[f], "share": meta["importances"].get(f, 0.0)}
            for f in FEATURES
        ),
        key=lambda x: -x["share"],
    )
    return {
        "dish_id": dish.id,
        "dish_name": dish.name,
        "source": meta["source"],
        "n_rows": meta["n_rows"],
        "n_test": report["n_test"],
        "seconds": meta["seconds"],
        "trained_at": meta["trained_at"],
        "q_star": meta["q_star"],
        **{
            k: report[k]
            for k in (
                "cost_model",
                "cost_chef",
                "cost_gap_pct",
                "mae_model",
                "mae_baseline",
                "coverage",
                "waste_model",
                "short_model",
                "waste_chef",
                "short_chef",
            )
        },
        "importances": importances,
        "points": [
            {k: d[k] for k in ("day", "actual", "median", "low", "high")} for d in report["days"]
        ],
    }


@router.get("/services/{service_id}/summary", response_model=list[DishSummaryOut])
async def service_summary(
    service_id: int, actor: KitchenOrManager, db: DbSession
) -> list[dict[str, Any]]:
    service = await get_scoped_service(db, actor, service_id)
    establishment = await _establishment(db, actor.establishment_id)
    dishes = await db.scalars(
        select(Dish).where(Dish.service_id == service.id, Dish.active.is_(True)).order_by(Dish.id)
    )
    out = []
    for dish in dishes:
        bundle = await _bundle(db, establishment, dish, service)
        report = bundle.meta["report"]
        out.append(
            {
                "dish_id": dish.id,
                "name": dish.name,
                "source": bundle.meta["source"],
                "mae_model": report["mae_model"],
                "coverage": report["coverage"],
                "cost_gap_pct": report["cost_gap_pct"],
            }
        )
    return out


@router.post("/train", response_model=TrainOut)
async def train(payload: TrainRequest, actor: Manager, db: DbSession) -> TrainOut:
    establishment = await _establishment(db, actor.establishment_id)
    if payload.service_id is not None:
        await get_scoped_service(db, actor, payload.service_id)
    trained, seconds = await retrain_dishes(db, establishment, payload.service_id, force=True)
    await audit.record(db, actor, "ml.train", "service", payload.service_id)
    await db.commit()
    return TrainOut(trained=trained, seconds=round(seconds, 2))


@router.post("/import-csv", response_model=ImportOut)
async def import_csv(file: UploadFile, actor: Manager, db: DbSession) -> ImportOut:
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Fichier trop volumineux (5 Mo au plus).",
        )
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=400, detail="Le fichier doit être encodé en UTF-8."
        ) from exc
    establishment = await _establishment(db, actor.establishment_id)
    result = await import_history(db, establishment.id, text)
    services = {
        s.id: s
        for s in await db.scalars(
            select(Service).where(Service.establishment_id == establishment.id)
        )
    }
    for dish in result.imported:
        await _bundle(db, establishment, dish, services[dish.service_id])
        await audit.record(db, actor, "ml.import_csv", "dish", dish.id)
    await db.commit()
    return ImportOut(
        lines=result.lines,
        valid=result.valid,
        retrained=[d.name for d in result.imported],
        too_few_rows=result.too_few_rows,
        errors=[ImportErrorOut(line=n, message=m) for n, m in result.errors[:200]],
    )
