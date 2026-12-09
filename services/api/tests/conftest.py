"""Test fixtures. Tests run against PostgreSQL (RT_TEST_DATABASE_URL, default local redteam_test) so RLS and
triggers are exercised; set RT_TEST_DATABASE_URL=sqlite:///... to run without PostgreSQL (RLS tests skip).
The only network target is the intentionally vulnerable lab app bound to 127.0.0.1."""
from __future__ import annotations

import os
import socket
import tempfile
import threading
import time
from collections.abc import Iterator
from typing import Any

import pytest

_TMP = tempfile.mkdtemp(prefix="rt-test-")
os.environ.update({
    "RT_ENVIRONMENT": "test",
    "RT_DATABASE_URL": os.environ.get("RT_TEST_DATABASE_URL",
                                      "postgresql+psycopg://redteam:redteam@localhost:5432/redteam_test"),
    "RT_COOKIE_SECURE": "false",
    "RT_STORAGE_LOCAL_PATH": os.path.join(_TMP, "objects"),
    "RT_EXECUTION_MODE": "sync",
    "RT_REDIS_URL": "",
    "RT_LLM_PROVIDER": "none",
    "RT_API_RATE_LIMIT_PER_MINUTE": "100000",
    "RT_MASTER_KEY": "test-master-key-0123456789abcdef0123456789",
    "RT_SIGNING_KEY": "test-signing-key-0123456789abcdef012345678",
    "RT_SCANNER_KEY": "test-scanner-key-0123456789abcdef012345678",
})

from redteam.config import get_settings  # noqa: E402

get_settings.cache_clear()

from sqlalchemy import text  # noqa: E402

from redteam.db import models  # noqa: E402,F401
from redteam.db.base import Base, get_engine, session_factory  # noqa: E402


def _prepare_db() -> None:
    engine = get_engine()
    if engine.dialect.name == "sqlite":
        Base.metadata.create_all(engine)
        return
    with engine.connect() as conn:
        exists = conn.execute(text("SELECT to_regclass('public.alembic_version')")).scalar()
    if not exists:
        from alembic import command
        from alembic.config import Config

        cfg = Config(os.path.join(os.path.dirname(__file__), "..", "alembic.ini"))
        cfg.set_main_option("script_location", os.path.join(os.path.dirname(__file__), "..", "alembic"))
        command.upgrade(cfg, "head")


_prepare_db()


def truncate_all() -> None:
    engine = get_engine()
    tables = [t.name for t in reversed(Base.metadata.sorted_tables) if t.name not in ("roles", "permissions",
                                                                                       "role_permissions")]
    with engine.begin() as conn:
        if engine.dialect.name == "postgresql":
            conn.execute(text(f"TRUNCATE {', '.join(tables)} RESTART IDENTITY CASCADE"))
        else:
            for t in tables:
                conn.execute(text(f"DELETE FROM {t}"))


@pytest.fixture(autouse=True)
def clean_db() -> Iterator[None]:
    truncate_all()
    from redteam.net.control import ControlChannel

    ControlChannel._local.clear()
    yield


@pytest.fixture
def is_postgres() -> bool:
    return get_engine().dialect.name == "postgresql"


@pytest.fixture
def db():
    s = session_factory()()
    s.info["rt_tenant"] = ("", True)
    try:
        yield s
        s.commit()
    finally:
        s.close()


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class LabServer:
    def __init__(self) -> None:
        import uvicorn

        from redteam.lab.vulnerable_app import LabState, build_app

        self.state = LabState()
        self.requests: list[str] = []
        app = build_app(self.state)
        requests = self.requests

        async def recorder(scope, receive, send):
            if scope["type"] == "http":
                requests.append(f"{scope['method']} {scope['path']}")
            await app(scope, receive, send)

        self.port = _free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.server = uvicorn.Server(uvicorn.Config(recorder, host="127.0.0.1", port=self.port, log_level="error", server_header=False,
                                                    lifespan="off"))
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def start(self) -> LabServer:
        self.thread.start()
        for _ in range(100):
            if self.server.started:
                return self
            time.sleep(0.05)
        raise RuntimeError("lab server failed to start")

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5)


@pytest.fixture
def lab() -> Iterator[LabServer]:
    server = LabServer().start()
    yield server
    server.stop()


@pytest.fixture
def app():
    from redteam.api.main import create_app

    return create_app()


class Api:
    """Thin client that keeps cookies and sends the CSRF header like the web portal does."""

    def __init__(self, app) -> None:
        from fastapi.testclient import TestClient

        self.c = TestClient(app)
        self.c.__enter__()
        self.org_id: str = ""

    def _h(self) -> dict[str, str]:
        tok = self.c.cookies.get("rt_csrf")
        return {"X-CSRF-Token": tok} if tok else {}

    def get(self, path: str, **kw: Any):
        return self.c.get(path.replace("{org}", self.org_id), **kw)

    def post(self, path: str, json: Any = None, headers: dict[str, str] | None = None, **kw: Any):
        return self.c.post(path.replace("{org}", self.org_id), json=json, headers={**self._h(), **(headers or {})},
                           **kw)

    def patch(self, path: str, json: Any = None):
        return self.c.patch(path.replace("{org}", self.org_id), json=json, headers=self._h())

    def delete(self, path: str):
        return self.c.delete(path.replace("{org}", self.org_id), headers=self._h())

    def register(self, email: str, org: str = "Acme Security", password: str = "Sup3r-Secret-Pass!") -> dict:
        r = self.post("/api/v1/auth/register", {"email": email, "password": password, "full_name": "Test User",
                                                 "organization_name": org})
        assert r.status_code == 201, r.text
        self.org_id = r.json()["memberships"][0]["org_id"]
        return r.json()


@pytest.fixture
def api(app) -> Api:
    return Api(app)


@pytest.fixture
def make_api(app):
    return lambda: Api(app)


@pytest.fixture(autouse=True)
def _reset_rate_limiters() -> Iterator[None]:
    """The auth limiter is process-wide; tests register many users from the same client address."""
    from redteam.api.deps import limiter

    limiter._hits.clear()
    yield
