"""FastAPI application: CORS, routers, error handlers and the background scheduler."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes import (
    auth,
    decisions,
    demo,
    establishments,
    forecast,
    menu,
    ml,
    reports,
    services,
    signals,
    ws,
)
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.db.session import SessionLocal
from app.services.clock import local_today
from app.services.retention import purge

logger = logging.getLogger(__name__)


async def retention_job() -> None:
    async with SessionLocal() as db:
        counts = await purge(db, local_today(), get_settings().retention_days)
    logger.info("retention purge", extra=counts)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    configure_logging()
    scheduler: AsyncIOScheduler | None = None
    if get_settings().scheduler_enabled:
        scheduler = AsyncIOScheduler(timezone=get_settings().timezone)
        scheduler.add_job(retention_job, "cron", hour=3, minute=17, id="retention")
        scheduler.start()
    yield
    if scheduler:
        scheduler.shutdown(wait=False)


def _validation_message(exc: RequestValidationError) -> str:
    for error in exc.errors():
        message = str(error.get("msg", ""))
        if message.startswith("Value error, "):
            return message.removeprefix("Value error, ")
    return "Certaines valeurs saisies sont invalides."


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="PrepCast API",
        description="Prévoir juste assez, à chaque service.",
        version="1.0.0",
        lifespan=lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-Establishment-Id"],
    )

    @app.exception_handler(RequestValidationError)
    async def validation_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={
                "detail": _validation_message(exc),
                "errors": [{"loc": e["loc"], "msg": e["msg"]} for e in exc.errors()],
            },
        )

    for module in (
        auth,
        establishments,
        services,
        signals,
        forecast,
        decisions,
        menu,
        ml,
        reports,
        demo,
    ):
        app.include_router(module.router, prefix="/api")
    app.include_router(ws.router)

    @app.get("/api/health", tags=["health"])
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    return app


app = create_app()
