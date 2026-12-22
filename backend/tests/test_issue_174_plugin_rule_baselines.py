"""Gate baselines accept rules declared by an installed plugin (#174)."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session

from alembic import command
from app.adapters.base import RawCandidateFinding
from app.adapters.plugin_registry import PluginRuleSpec, WythePluginSpec
from app.db.schema_upgrades import (
    allow_plugin_rule_baselines,
    require_builtin_rule_baselines,
)
from app.db.session import build_engine, get_session_factory
from app.main import create_app, initialize_database
from app.schemas.atlas import RatchetCaptureRequest, TargetProjectCreate
from app.services import scanner_service
from app.services.governance_service import (
    capture_ratchet_baselines,
    get_target_by_slug,
    list_ratchet_baselines,
    register_target,
)
from app.services.portable_config_service import (
    build_portable_bundle,
    sync_portable_bundle_from_disk,
)
from app.services.scanner_service import run_target_scan

_MODELS = (
    "from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column\n"
    "class Base(DeclarativeBase): pass\n"
    "class Parcel(Base):\n"
    "    __tablename__ = 'parcels'\n"
    "    id: Mapped[int] = mapped_column(primary_key=True)\n"
)


def _label_plugin(findings: int) -> WythePluginSpec:
    label = RawCandidateFinding(
        rule_code="LBL-001",
        node_id=None,
        source_file="backend/app/models.py",
        line=5,
        title="Label missing",
        detail="The parcel has no label.",
        remediation="Add one.",
    )
    return WythePluginSpec(
        name="labels",
        kind="stratum_inspector",
        origin="entry_point",
        rules=(
            PluginRuleSpec(
                rule_code="LBL-001",
                tier="truth",
                title="Label missing",
                severity="blocking",
                blocks_gate=True,
            ),
        ),
        post_scan_hook=lambda _root, _report: {"findings": [label] * findings},
    )


def _register(session: Session, root: Path, slug: str = "parcels") -> Path:
    repo = root / slug
    (repo / "backend" / "app").mkdir(parents=True)
    (repo / "backend" / "app" / "models.py").write_text(_MODELS, encoding="utf-8")
    register_target(session, TargetProjectCreate(slug=slug, name=slug, repo_path=str(repo)))
    return repo


@pytest.mark.parametrize("findings", [0, 2])
def test_saving_baselines_keeps_a_plugin_rule(
    db_session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, findings: int
) -> None:
    monkeypatch.setattr(
        scanner_service, "discover_plugins", lambda **_kw: [_label_plugin(findings)]
    )
    _register(db_session, tmp_path)
    with TestClient(create_app()) as client:
        saved = client.post("/api/v1/scans/parcels/baselines", json={"recorded_by": "operator"})
        assert saved.status_code == 200, saved.text
        ceilings = {row["rule_code"]: row["max_allowed_count"] for row in saved.json()}
        assert ceilings["LBL-001"] == findings
        gate = client.get("/api/v1/scans/parcels").json()["gate"]
    row = next(r for r in gate["rule_counts"] if r["rule_code"] == "LBL-001")
    assert (row["observed_count"], row["baseline_max"]) == (findings, findings)
    assert row["status"] == ("ratcheted" if findings else "pass")


def test_a_plugin_rule_baseline_survives_export_and_import(
    db_session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The machine that imports a bundle may not have the plugin installed."""
    monkeypatch.setattr(scanner_service, "discover_plugins", lambda **_kw: [_label_plugin(2)])
    _register(db_session, tmp_path, "here")
    _register(db_session, tmp_path, "there")
    here, there = (get_target_by_slug(db_session, slug) for slug in ("here", "there"))
    assert here is not None and there is not None
    report = run_target_scan(db_session, here, strict_gate=True, persist_snapshot=False)
    capture_ratchet_baselines(
        db_session, here.id, report, RatchetCaptureRequest(recorded_by="operator")
    )
    bundle = build_portable_bundle(db_session, here)
    monkeypatch.setattr(scanner_service, "discover_plugins", lambda **_kw: [])
    receipt = sync_portable_bundle_from_disk(db_session, there, bundle=bundle)
    ceilings = {b.rule_code: b.max_allowed_count for b in list_ratchet_baselines(db_session, there.id)}
    assert ceilings["LBL-001"] == 2
    assert receipt.baselines_synced == len(ceilings) == len(bundle.ratchet_baselines)


# The table exactly as releases up to 0.2.11 create it.
_OLD_BASELINES = """
CREATE TABLE atlas_ratchet_baselines (
	id INTEGER NOT NULL,
	target_id INTEGER NOT NULL,
	rule_code VARCHAR(32) NOT NULL,
	max_allowed_count INTEGER NOT NULL,
	recorded_commit VARCHAR(64) NOT NULL,
	recorded_by VARCHAR(64) NOT NULL,
	recorded_at DATETIME NOT NULL,
	note TEXT NOT NULL,
	PRIMARY KEY (id),
	CONSTRAINT uq_ratchet_target_rule UNIQUE (target_id, rule_code),
	FOREIGN KEY(target_id) REFERENCES atlas_targets (id) ON DELETE CASCADE,
	FOREIGN KEY(rule_code) REFERENCES atlas_rule_policies (rule_code) ON DELETE CASCADE
);
CREATE INDEX ix_atlas_ratchet_baselines_target_id ON atlas_ratchet_baselines (target_id);
INSERT INTO atlas_ratchet_baselines VALUES
	(7, 1, 'MANIP-001', 3, 'abc', 'operator', '2026-12-01 00:00:00.000000', 'first'),
	(9, 1, 'DISP-004', 0, 'def', 'operator', '2026-12-02 00:00:00.000000', '');
"""


@pytest.fixture
def old_db(isolated_db_url: str) -> Iterator[Path]:
    path = Path(isolated_db_url.removeprefix("sqlite:///"))
    with sqlite3.connect(path) as raw:
        raw.executescript("DROP TABLE atlas_ratchet_baselines;" + _OLD_BASELINES)
    get_session_factory.cache_clear()
    yield path


def _rows(path: Path) -> list[tuple]:
    with sqlite3.connect(path) as raw:
        return raw.execute("SELECT * FROM atlas_ratchet_baselines ORDER BY id").fetchall()


def _shape(path: Path) -> tuple[set[str], set[str]]:
    """(tables that baselines point to, their indexes)"""
    with sqlite3.connect(path) as raw:
        links = raw.execute("PRAGMA foreign_key_list(atlas_ratchet_baselines)").fetchall()
        indexes = raw.execute("PRAGMA index_list(atlas_ratchet_baselines)").fetchall()
        assert raw.execute("PRAGMA foreign_key_check").fetchall() == []
        assert raw.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    return {row[2] for row in links}, {row[1] for row in indexes}


def _add_plugin_baseline(path: Path) -> None:
    with sqlite3.connect(path) as raw:
        raw.execute("PRAGMA foreign_keys=ON")
        raw.execute(
            "INSERT INTO atlas_ratchet_baselines VALUES (10, 1, 'LBL-001', 2, 'abc', 'operator', "
            "'2026-12-03 00:00:00.000000', '')"
        )


def test_starting_on_an_existing_database_lifts_the_limit_and_keeps_every_baseline(
    old_db: Path,
) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        _add_plugin_baseline(old_db)
    saved, (_, indexes) = _rows(old_db), _shape(old_db)
    initialize_database()
    assert _rows(old_db) == saved
    assert _shape(old_db) == ({"atlas_targets"}, indexes)
    _add_plugin_baseline(old_db)
    initialize_database()  # a second start changes nothing
    assert len(_rows(old_db)) == 3
    with sqlite3.connect(old_db) as raw:  # a removed project still takes its baselines along
        raw.execute("PRAGMA foreign_keys=ON")
        raw.execute("DELETE FROM atlas_targets WHERE id = 1")
    assert _rows(old_db) == []


def test_a_failed_change_leaves_the_old_table_as_it_was(
    old_db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    saved, shape = _rows(old_db), _shape(old_db)
    monkeypatch.setattr("app.db.schema_upgrades.CreateIndex", lambda _index: text("not sql"))
    with pytest.raises(Exception, match="syntax error"):
        initialize_database()
    assert (_rows(old_db), _shape(old_db)) == (saved, shape)
    with sqlite3.connect(old_db) as raw:
        assert not raw.execute(
            "SELECT name FROM sqlite_master WHERE name LIKE '%rebuilt%'"
        ).fetchall()


def test_going_back_restores_the_limit_but_never_deletes_a_baseline(old_db: Path) -> None:
    saved, shape = _rows(old_db), _shape(old_db)
    engine = build_engine(f"sqlite:///{old_db}")
    with engine.begin() as conn:
        assert allow_plugin_rule_baselines(conn) is True
        assert allow_plugin_rule_baselines(conn) is False
    _add_plugin_baseline(old_db)
    with pytest.raises(RuntimeError, match="LBL-001"), engine.begin() as conn:
        require_builtin_rule_baselines(conn)
    assert len(_rows(old_db)) == 3
    with sqlite3.connect(old_db) as raw:
        raw.execute("DELETE FROM atlas_ratchet_baselines WHERE rule_code = 'LBL-001'")
    with engine.begin() as conn:
        assert require_builtin_rule_baselines(conn) is True
    assert (_rows(old_db), _shape(old_db)) == (saved, shape)
    engine.dispose()


def test_the_alembic_revision_goes_up_down_and_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "alembic.db"
    monkeypatch.setenv("WYTHE_DATABASE_URL", f"sqlite:///{path}")
    backend = Path(__file__).resolve().parents[1]
    config = Config(str(backend / "alembic.ini"))
    config.set_main_option("script_location", str(backend / "alembic"))
    both = {"atlas_targets", "atlas_rule_policies"}
    command.upgrade(config, "20261112_0006")
    assert _shape(path)[0] == both
    command.upgrade(config, "head")
    assert _shape(path)[0] == {"atlas_targets"}
    command.downgrade(config, "20261112_0006")
    assert _shape(path)[0] == both
    command.upgrade(config, "head")
    assert _shape(path)[0] == {"atlas_targets"}
