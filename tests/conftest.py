"""Shared pytest fixtures isolating all PRADI config and database files."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture
def pradi_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point PRADI_HOME at a disposable per-test directory."""
    home = tmp_path / "pradi_home"
    home.mkdir()
    monkeypatch.setenv("PRADI_HOME", str(home))
    monkeypatch.delenv("PRADI_LOCAL_ONLY", raising=False)
    monkeypatch.delenv("PRADI_AI_API_KEY", raising=False)
    return home
