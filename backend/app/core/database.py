"""
Database Module for CyberTrace AI.
Initializes SQLAlchemy engine, session factory, base model, and DB session dependency.
"""

from collections.abc import Generator
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from app.core.config import settings

# Create SQLAlchemy engine with pool_pre_ping enabled for reliable connections
engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,
)

# Configure session factory
SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
)


class Base(DeclarativeBase):
    """Declarative base class for all SQLAlchemy database models."""
    pass


def get_db() -> Generator[Session, None, None]:
    """
    FastAPI dependency that provides a transactional database session per request.
    Ensures proper session closure upon completion.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

