"""Shared fixtures. Database tests need TEST_DATABASE_URL naming a database whose name contains p31_test.

Without it, database-backed tests are skipped and the unit and adversarial tests still run.
"""

import os

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import create_async_engine

from app.main import create_app
from tests.support import key_for, make_settings


@pytest.fixture(scope="session")
def db_url() -> str:
    url = os.getenv("TEST_DATABASE_URL", "")
    if not url:
        pytest.skip("TEST_DATABASE_URL is not set; database-backed tests were not run")
    if "p31_test" not in url:
        raise RuntimeError("TEST_DATABASE_URL must name a database containing p31_test")
    return url


async def reset_database(url: str) -> None:
    engine = create_async_engine(url)
    async with engine.begin() as conn:
        await conn.execute(sa.text("DROP TABLE IF EXISTS audit_events, assessments, idempotency_records CASCADE"))
    await engine.dispose()


@pytest.fixture
async def app(db_url):
    await reset_database(db_url)
    application = create_app(make_settings(db_url))
    async with application.router.lifespan_context(application):
        yield application


@pytest.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as http:
        yield http


@pytest.fixture
def analyst_acme() -> dict:
    return {"X-API-Key": key_for("analyst-acme")}


@pytest.fixture
def analyst_globex() -> dict:
    return {"X-API-Key": key_for("analyst-globex")}


@pytest.fixture
def viewer_acme() -> dict:
    return {"X-API-Key": key_for("viewer-acme")}


@pytest.fixture
def operator_acme() -> dict:
    return {"X-API-Key": key_for("operator-acme")}
