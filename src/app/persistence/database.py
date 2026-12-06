"""SQLAlchemy 2.0 database engine and session factory with SQLite WAL & PostgreSQL support."""

from collections.abc import Generator
from pathlib import Path
from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import Settings, get_settings


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""


def create_db_engine(settings: Settings | None = None) -> Engine:
    """Create a SQLAlchemy engine tuned for SQLite WAL or PostgreSQL pooling."""
    cfg = settings or get_settings()
    is_sqlite = cfg.database_url.startswith("sqlite")

    connect_args: dict[str, object] = {}
    engine_kwargs: dict[str, object] = {
        "echo": cfg.db_echo,
        "future": True,
        "pool_pre_ping": True,
    }

    if is_sqlite:
        db_file_str = cfg.database_url.replace("sqlite:///", "", 1)
        if db_file_str and db_file_str != ":memory:":
            Path(db_file_str).parent.mkdir(parents=True, exist_ok=True)
        connect_args["check_same_thread"] = False
        engine_kwargs["connect_args"] = connect_args
    else:
        engine_kwargs["pool_size"] = 10
        engine_kwargs["max_overflow"] = 20

    engine = create_engine(cfg.database_url, **engine_kwargs)

    if is_sqlite:
        busy_timeout = cfg.sqlite_busy_timeout_ms

        @event.listens_for(engine, "connect")
        def _configure_sqlite_pragmas(dbapi_conn, _connection_record) -> None:
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA synchronous=NORMAL;")
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.execute("PRAGMA temp_store=MEMORY;")
            cursor.execute("PRAGMA cache_size=-64000;")
            cursor.execute("PRAGMA mmap_size=268435456;")
            cursor.execute(f"PRAGMA busy_timeout={busy_timeout};")
            cursor.close()

    return engine


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a session factory bound to the given engine."""
    return sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )


def init_db(engine: Engine) -> None:
    """Create all tables if they do not yet exist."""
    import app.persistence.models  # noqa: F401

    Base.metadata.create_all(bind=engine)


def get_db_session(session_factory: sessionmaker[Session]) -> Generator[Session, None, None]:
    """Yield a database session and ensure closure."""
    session = session_factory()
    try:
        yield session
    finally:
        session.close()
