from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, DateTime, MetaData, create_engine, event, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from redteam.config import get_settings

JSONType = JSON().with_variant(JSONB(), "postgresql")

NAMING = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING)
    type_annotation_map = {dict[str, Any]: JSONType, list[Any]: JSONType, datetime: DateTime(timezone=True)}


class IdMixin:
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)


_engine: Engine | None = None
_SessionLocal: sessionmaker[Session] | None = None


def get_engine() -> Engine:
    global _engine, _SessionLocal
    if _engine is None:
        settings = get_settings()
        kwargs: dict[str, Any] = {"pool_pre_ping": True, "future": True}
        if settings.is_sqlite:
            kwargs["connect_args"] = {"check_same_thread": False}
        _engine = create_engine(settings.database_url, **kwargs)
        if settings.is_sqlite:
            @event.listens_for(_engine, "connect")
            def _fk_on(dbapi_conn, _):  # pragma: no cover - sqlite only
                dbapi_conn.execute("PRAGMA foreign_keys=ON")
        _SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False, autoflush=False)
    return _engine


def reset_engine() -> None:
    """Used by tests after changing settings."""
    global _engine, _SessionLocal
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _SessionLocal = None


def session_factory() -> sessionmaker[Session]:
    get_engine()
    assert _SessionLocal is not None
    return _SessionLocal


def _apply_tenant(connection: Any, org: str, bypass: bool) -> None:
    connection.execute(text("SELECT set_config('app.current_org', :org, true)"), {"org": org})
    connection.execute(text("SELECT set_config('app.bypass_rls', :b, true)"), {"b": "on" if bypass else "off"})


def set_tenant_context(db: Session, org_id: uuid.UUID | None, bypass: bool = False) -> None:
    """Set the PostgreSQL row-level-security context for this session.

    The context is stored on the session and re-applied at the start of every transaction (set_config with
    is_local=true only lasts one transaction). RLS is defence in depth: every query is already filtered by
    organization in the service layer.
    """
    db.info["rt_tenant"] = (str(org_id) if org_id else "", bypass)
    bind = db.get_bind()
    if bind.dialect.name != "postgresql":
        return
    if db.in_transaction():
        _apply_tenant(db.connection(), *db.info["rt_tenant"])


@event.listens_for(Session, "after_begin")
def _reapply_tenant(session: Session, transaction: Any, connection: Any) -> None:
    ctx = session.info.get("rt_tenant")
    if ctx is not None and connection.dialect.name == "postgresql":
        _apply_tenant(connection, *ctx)


@contextmanager
def system_session() -> Iterator[Session]:
    """Session for trusted background work (workers, schedulers). Bypasses RLS explicitly and audibly."""
    db = session_factory()()
    try:
        db.info["rt_tenant"] = ("", True)
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
