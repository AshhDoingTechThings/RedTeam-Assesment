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
