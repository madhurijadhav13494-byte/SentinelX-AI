from collections.abc import Generator
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings


class Base(DeclarativeBase):
    """Declarative base class for all SQLAlchemy ORM models."""


def normalize_database_url(database_url: str) -> str:
    """Ensure PostgreSQL URLs use the psycopg v3 SQLAlchemy dialect."""
    if database_url.startswith("postgresql://"):
        return database_url.replace("postgresql://", "postgresql+psycopg://", 1)
    return database_url


def create_db_engine(database_url: str | None = None) -> Engine | None:
    """Create a SQLAlchemy engine for the configured database URL."""
    url = database_url if database_url is not None else get_settings().database_url
    if not url:
        return None
    return create_engine(
        normalize_database_url(url),
        pool_pre_ping=True,
        connect_args={"connect_timeout": 3} if url.startswith("postgres") else {},
    )


def get_db() -> Generator[Session, None, None]:
    """Yield a SQLAlchemy database session for FastAPI dependencies."""
    engine = create_db_engine()
    if engine is None:
        raise RuntimeError("DATABASE_URL is not configured")
    session_factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    db = session_factory()
    try:
        yield db
    finally:
        db.close()


def ping_database(database_url: str | None = None) -> bool:
    """Verify database connectivity via SQLAlchemy."""
    engine = create_db_engine(database_url)
    if engine is None:
        return False
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    finally:
        engine.dispose()
