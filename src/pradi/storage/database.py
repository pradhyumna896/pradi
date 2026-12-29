"""Safe SQLite engine creation, schema initialization, and status checks."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, create_engine, event, func, inspect, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from pradi.core.config import resolve_database_path
from pradi.core.exceptions import StorageError
from pradi.storage.models import Base, IncidentRecord, ScanRecord


def _configure_sqlite_connection(dbapi_connection: Any, _connection_record: Any) -> None:
    """Enable foreign keys and sane journaling on every SQLite connection."""
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
    finally:
        cursor.close()


def create_db_engine(db_path: Path | None = None) -> Engine:
    """Create a SQLAlchemy engine pointing at the resolved SQLite path."""
    path = resolve_database_path(db_path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(path.parent, 0o700)
    except OSError as exc:
        raise StorageError(
            f"Unable to prepare database directory '{path.parent}': {exc}",
            hint="Check directory permissions or set PRADI_HOME to a writable path.",
        ) from exc

    engine = create_engine(f"sqlite:///{path}", future=True)
    event.listen(engine, "connect", _configure_sqlite_connection)
    return engine


def init_database(db_path: Path | None = None) -> tuple[Engine, Path]:
    """Initialize PRADI's SQLite schema safely without overwriting existing data."""
    path = resolve_database_path(db_path)
    engine = create_db_engine(path)
    try:
        Base.metadata.create_all(engine)
        if path.exists():
            os.chmod(path, 0o600)
    except (SQLAlchemyError, OSError) as exc:
        engine.dispose()
        raise StorageError(
            f"Failed to initialize SQLite database at '{path}': {exc}",
            hint="Ensure the file is a valid writable SQLite database.",
        ) from exc
    return engine, path


def get_database_status(db_path: Path | None = None) -> dict[str, Any]:
    """Report SQLite database health and row counts without modifying existing data."""
    path = resolve_database_path(db_path)
    if not path.exists():
        return {
            "path": str(path),
            "exists": False,
            "initialized": False,
            "size_bytes": 0,
            "scan_count": 0,
            "incident_count": 0,
            "status_message": "Not initialized yet (will be created on first scan).",
        }

    engine = create_engine(f"sqlite:///{path}", future=True)
    try:
        size_bytes = path.stat().st_size
        inspector = inspect(engine)
        tables = set(inspector.get_table_names())
        required_tables = {"scans", "incidents", "diagnostics", "remediations"}
        initialized = required_tables.issubset(tables)

        scan_count = 0
        incident_count = 0
        if initialized:
            with Session(engine) as session:
                scan_count = session.scalar(select(func.count()).select_from(ScanRecord)) or 0
                incident_count = (
                    session.scalar(select(func.count()).select_from(IncidentRecord)) or 0
                )

        return {
            "path": str(path),
            "exists": True,
            "initialized": initialized,
            "size_bytes": size_bytes,
            "scan_count": scan_count,
            "incident_count": incident_count,
            "status_message": "Healthy" if initialized else "File exists; schema incomplete.",
        }
    except (SQLAlchemyError, OSError) as exc:
        return {
            "path": str(path),
            "exists": True,
            "initialized": False,
            "size_bytes": 0,
            "scan_count": 0,
            "incident_count": 0,
            "status_message": f"Error inspecting database: {exc}",
        }
    finally:
        engine.dispose()
