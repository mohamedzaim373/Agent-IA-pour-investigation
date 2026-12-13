"""Test fixtures. Uses SQLite by default; set TEST_DATABASE_URL to run against PostgreSQL."""

import os
import tempfile

os.environ.setdefault("ENVIRONMENT", "test")
os.environ["SCHEDULER_ENABLED"] = "false"
os.environ["BACKGROUND_JOBS"] = "false"
os.environ["DEMO_MODE"] = "true"
os.environ["MODEL_DIR"] = tempfile.mkdtemp(prefix="prepcast-models-")
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ["DATABASE_URL"] = os.environ.get(
    "TEST_DATABASE_URL", "sqlite+aiosqlite:///./.pytest_prepcast.db"
)

from collections.abc import AsyncIterator

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.security import login_limiter
from app.db.base import Base
from app.db.session import SessionLocal, engine
from app.main import app
from scripts.seed_demo import seed


@pytest.fixture(scope="session")
async def demo_ids() -> AsyncIterator[dict[str, int]]:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    async with SessionLocal() as session:
        ids = await seed(session)
    yield ids
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest.fixture
async def db(demo_ids: dict[str, int]) -> AsyncIterator[AsyncSession]:
    async with SessionLocal() as session:
        yield session


@pytest.fixture
async def client(demo_ids: dict[str, int]) -> AsyncIterator[AsyncClient]:
    login_limiter.reset()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


async def login(client: AsyncClient, email: str, password: str | None = None) -> dict[str, str]:
    """Log in and return the Authorization header."""
    response = await client.post(
        "/api/auth/login",
        json={"email": email, "password": password or get_settings().demo_password},
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def dish(forecast: dict, name: str) -> dict:
    return next(d for d in forecast["dishes"] if d["name"] == name)
