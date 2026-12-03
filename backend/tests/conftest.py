"""Isolated database and synthetic repository fixtures for Wythe tests."""

from __future__ import annotations

import gc
import sys
from collections.abc import Generator
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]
for _plugin_src in sorted((_REPO_ROOT / "plugins").glob("*/src")):
    if str(_plugin_src) not in sys.path:
        sys.path.insert(0, str(_plugin_src))
from sqlalchemy.orm import Session

from app.db.session import get_session_factory
from app.main import initialize_database
from app.services.investigation_service import clear_scan_reuse_cache


@pytest.hookimpl(wrapper=True)
def pytest_runtest_call(item: pytest.Item) -> Generator[None, None, None]:
    """Keep automatic garbage collection out of each test body.

    Many tests bound an algorithm with a wall-clock guard (25 ms to 1.5 s): a blowup would
    take seconds. With about 500k live objects in the test session, one full collection
    costs about 100 ms locally and about 300 ms on shared CI runners. Landing inside a timed
    call, it failed the 10k compaction guard (576 ms vs 500 ms) in the v0.2.10 publish job
    and the CP-SAT DAG guard (215 and 280 ms vs 50 ms) in PR #149. Collection still runs
    between tests, and an explicit gc.collect() still works. Retire this if the guards move
    to operation counts instead of wall-clock time.
    """
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        return (yield)
    finally:
        if was_enabled:
            gc.enable()


@pytest.fixture
def isolated_db_url(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Generator[str, None, None]:
    """Point Wythe at a per-test SQLite database so live local state is untouched."""
    db_file = tmp_path / "test_wythe.db"
    db_url = f"sqlite:///{db_file}"
    monkeypatch.setenv("WYTHE_DATABASE_URL", db_url)
    monkeypatch.delenv("TRUTH_ATLAS_DATABASE_URL", raising=False)
    monkeypatch.delenv("WYTHE_STATE_DIR", raising=False)
    monkeypatch.delenv("TRUTH_ATLAS_STATE_DIR", raising=False)
    clear_scan_reuse_cache()
    get_session_factory.cache_clear()
    initialize_database(db_url)
    try:
        yield db_url
    finally:
        clear_scan_reuse_cache()
        get_session_factory.cache_clear()


@pytest.fixture
def db_session(isolated_db_url: str) -> Generator[Session, None, None]:
    """Yield a seeded SQLAlchemy session against the isolated test database."""
    factory = get_session_factory(isolated_db_url)
    session = factory()
    try:
        yield session
    finally:
        session.close()
