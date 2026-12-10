"""
Database Module for CyberTrace AI.

Uses a single SQLite file (backend/cybertrace.db by default): no server, no
username or password. Tables are created automatically on first start.
Set DATABASE_URL in backend/.env to point at another database if needed.
"""

from collections.abc import Generator
from datetime import datetime, timezone

from sqlalchemy import DateTime, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.types import TypeDecorator

from app.core.config import settings

_is_sqlite = settings.database_url.startswith("sqlite")

engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,
    # FastAPI serves requests from a thread pool; SQLite must allow that.
    connect_args={"check_same_thread": False, "timeout": 30} if _is_sqlite else {},
)

if _is_sqlite:
    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_connection, _record):
        cur = dbapi_connection.cursor()
        cur.execute("PRAGMA foreign_keys=ON")      # enforce relations + ON DELETE CASCADE
        cur.execute("PRAGMA journal_mode=WAL")     # readers don't block the writer
        cur.close()

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class UTCDateTime(TypeDecorator):
    """Timestamp stored as naive UTC, always returned as timezone-aware UTC."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is not None and value.tzinfo is not None:
            value = value.astimezone(timezone.utc).replace(tzinfo=None)
        return value

    def process_result_value(self, value, dialect):
        if value is not None and value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value


class Base(DeclarativeBase):
    """Declarative base class for all SQLAlchemy database models."""
    pass


def init_db() -> None:
    """Create any missing tables. Safe to call on every start."""
    import app.models  # noqa: F401  (registers every model on Base.metadata)
    from sqlalchemy import inspect

    Base.metadata.create_all(bind=engine)
    # Add columns introduced after a database file was first created.
    existing = {c["name"] for c in inspect(engine).get_columns("investigations")}
    if "organization" not in existing:
        with engine.begin() as conn:
            conn.exec_driver_sql("ALTER TABLE investigations ADD COLUMN organization VARCHAR(150)")


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency providing one database session per request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


__all__ = ["Base", "SessionLocal", "UTCDateTime", "engine", "get_db", "init_db", "datetime"]
