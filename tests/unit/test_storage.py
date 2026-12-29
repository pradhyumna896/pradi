"""Unit tests for SQLite initialization safety, persistence, and retrieval."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from pradi.collectors.system import run_health_scan
from pradi.core.config import PradiConfig
from pradi.storage.database import get_database_status, init_database
from pradi.storage.repository import (
    get_scan_by_id,
    list_incidents,
    list_scans,
    next_scan_id,
    save_incident,
    save_scan_report,
)


def test_init_database_is_non_destructive_and_sets_permissions(pradi_home: Path) -> None:
    db_path = pradi_home / "pradi.db"
    engine, created_path = init_database(db_path)
    try:
        assert created_path == db_path
        mode = stat.S_IMODE(os.stat(db_path).st_mode)
        assert mode == 0o600

        cfg = PradiConfig()
        cfg.diagnostics.include_processes = False
        scan_id = next_scan_id(engine)
        assert scan_id == "SCAN-0001"
        report = run_health_scan(cfg, scan_id=scan_id)
        save_scan_report(engine, report)
    finally:
        engine.dispose()

    # Re-initializing must preserve existing records.
    engine2, _ = init_database(db_path)
    try:
        scans = list_scans(engine2)
        assert len(scans) == 1
        assert scans[0].scan_id == "SCAN-0001"
        assert get_scan_by_id(engine2, "scan-0001") is not None
        assert next_scan_id(engine2) == "SCAN-0002"
    finally:
        engine2.dispose()

    status = get_database_status(db_path)
    assert status["initialized"] is True
    assert status["scan_count"] == 1


def test_incident_persistence_and_search(pradi_home: Path) -> None:
    engine, _ = init_database(pradi_home / "pradi.db")
    try:
        inc = save_incident(
            engine,
            source="app.log",
            severity="HIGH",
            category="CONNECTION_REFUSED",
            title="Database connection refused on port 5432",
            evidence=["ERROR: Connection refused to 127.0.0.1:5432"],
            confidence="medium",
        )
        assert inc.incident_id == "PRADI-0001"

        found = list_incidents(engine, query="5432")
        assert len(found) == 1
        assert found[0].category == "CONNECTION_REFUSED"

        missing = list_incidents(engine, query="nonexistent-term")
        assert missing == []
    finally:
        engine.dispose()
