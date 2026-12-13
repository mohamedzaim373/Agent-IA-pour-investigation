from typing import Any

from fastapi import APIRouter
from fastapi.responses import Response

from app.api.deps import NOT_FOUND, DbSession, Manager
from app.models import Establishment
from app.services import audit
from app.services.reporting import build_report, report_csv

router = APIRouter(prefix="/reports", tags=["reports"])


async def _report(db: DbSession, establishment_id: int) -> dict[str, Any]:
    establishment = await db.get(Establishment, establishment_id)
    if establishment is None:
        raise NOT_FOUND
    report = await build_report(db, establishment)
    await db.commit()
    return report


@router.get("/summary")
async def summary(actor: Manager, db: DbSession) -> dict[str, Any]:
    """Report of the last 4 weeks: leftovers, stockouts, avoided cost and net gain."""
    return await _report(db, actor.establishment_id)


@router.get("/export.csv")
async def export_csv(actor: Manager, db: DbSession) -> Response:
    report = await _report(db, actor.establishment_id)
    await audit.record(db, actor, "report.export", "establishment", actor.establishment_id)
    await db.commit()
    return Response(
        content="﻿" + report_csv(report),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="prepcast-bilan.csv"'},
    )
