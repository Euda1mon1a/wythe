"""Tests for #157 CP-SAT bound/live-status fixes and #158 Solver Kit Follow & OTel correlation."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "plugins" / "wythe-plugin-solver-chronicle" / "src"))

from pydantic import ValidationError

from app.db.session import get_session_factory
from app.main import initialize_database
from app.models import TargetProject
from app.schemas.atlas import ChronicleTimeline, UiFocusStatePayload
from app.services.scanner_service import run_target_scan
from app.services.ui_focus_service import explain_ui_focus, record_ui_focus
from app.services.viewport_service import reset_viewport_bus
from wythe_plugin_solver_chronicle.cli import run_watch_solver_cli
from wythe_plugin_solver_chronicle.log_parser import (
    IncrementalSolverLogParser,
    describe_solver_progress,
    parse_solve_log_text,
)
from wythe_plugin_solver_chronicle.otel_correlator import (
    build_validated_jaeger_url,
    load_correlated_trace_bundle,
)
from wythe_plugin_solver_chronicle.synthesizer import synthesize_solver_chronicle


@pytest.fixture(autouse=True)
def _isolated_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    state_dir = tmp_path / "wythe_state"
    state_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("WYTHE_STATE_DIR", str(state_dir))
    reset_viewport_bus()
    initialize_database()
    yield
    reset_viewport_bus()


def _make_mini_solver_repo(repo_dir: Path) -> Path:
    (repo_dir / "backend" / "app" / "solvers").mkdir(parents=True)
    (repo_dir / "backend" / "app" / "api").mkdir(parents=True)
    (repo_dir / "artifacts").mkdir(parents=True)
    (repo_dir / "backend" / "schema.sql").write_text(
        "CREATE TABLE dispatch_slots (id SERIAL PRIMARY KEY, weight INTEGER NOT NULL);\n"
        "CREATE TABLE audit_events (id SERIAL PRIMARY KEY, kind TEXT NOT NULL);\n",
        encoding="utf-8",
    )
    (repo_dir / "backend" / "app" / "solvers" / "route_solver.py").write_text(
        "def solve_dispatch(db, cp_model):\n"
        '    rows = db.execute("SELECT id, weight FROM dispatch_slots")\n'
        "    model = cp_model.CpModel()\n"
        "    x = model.NewBoolVar('x')\n"
        "    model.Maximize(x)\n"
        "    solver = cp_model.CpSolver()\n"
        "    return solver.Solve(model)\n",
        encoding="utf-8",
    )
    (repo_dir / "backend" / "app" / "api" / "routes.py").write_text(
        "def post_dispatch_run():\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    env = {
        "GIT_AUTHOR_NAME": "Euda1mon1a",
        "GIT_AUTHOR_EMAIL": "214782221+Euda1mon1a@users.noreply.github.com",
        "GIT_COMMITTER_NAME": "Euda1mon1a",
        "GIT_COMMITTER_EMAIL": "214782221+Euda1mon1a@users.noreply.github.com",
        "PATH": os.environ.get("PATH", "/usr/bin:/bin:/opt/homebrew/bin"),
    }
    subprocess.run(["git", "init", "-q"], cwd=repo_dir, check=True, env=env)
    subprocess.run(["git", "add", "."], cwd=repo_dir, check=True, env=env)
    subprocess.run(
        ["git", "commit", "-q", "-m", "Init mini solver repo"],
        cwd=repo_dir,
        check=True,
        env=env,
    )
    return repo_dir


def test_157_max_min_bounds_empty_next_and_multi_run_reset() -> None:
    max_log = (
        "Starting CP-SAT solver v9.11\n"
        "Initial optimization model 'max_dispatch':\n"
        "Starting search at 0.05s with 8 workers.\n"
        "#1 0.43s best:261465 next:[261466, 261477] graph_cst_lns\n"
        "#Bound 0.55s best:261465 next:[261466, 261468] rins_lns\n"
        "#Bound 0.61s best:261465 next:[] reduced_costs\n"
        "CpSolverResponse summary:\n"
        "status: OPTIMAL\n"
        "objective: 261465\n"
        "best_bound: 261465\n"
        "walltime: 0.61\n"
    )
    sess_max = parse_solve_log_text(max_log)
    assert sess_max.optimization_direction == "maximize"
    assert sess_max.incumbents[0].best_bound == 261477.0
    assert sess_max.incumbents[0].line_no == 4
    assert [u.best_bound for u in sess_max.bound_updates] == [261477.0, 261468.0, 261465.0]
    assert sess_max.has_complete_response_summary is True

    # Sequential solver resets search state cleanly while keeping per-run history
    multi_log = (
        max_log
        + "Starting CP-SAT solver v9.11\n"
        "Initial optimization model 'min_polish':\n"
        "Starting search at 0.01s with 4 workers.\n"
        "#1 0.04s best:50 next:[12,49] quick_restart\n"
        "CpSolverResponse summary:\n"
        "status: FEASIBLE\n"
        "objective: 50\n"
        "best_bound: 12\n"
        "walltime: 0.12\n"
    )
    sess_multi = parse_solve_log_text(multi_log)
    assert len(sess_multi.solver_runs) == 2
    assert sess_multi.solver_runs[0].model_name == "max_dispatch"
    assert sess_multi.solver_runs[0].optimization_direction == "maximize"
    assert sess_multi.solver_runs[1].model_name == "min_polish"
    assert sess_multi.solver_runs[1].optimization_direction == "minimize"
    assert len(sess_multi.incumbents) == 1
    assert sess_multi.incumbents[0].best_bound == 12.0


def test_157_live_incomplete_search_stays_pending(tmp_path: Path) -> None:
    repo = _make_mini_solver_repo(tmp_path / "live_repo")
    factory = get_session_factory()
    with factory() as db:
        target = TargetProject(
            slug="live-repo",
            name="live-repo",
            repo_path=str(repo),
            stack_profile_slug="fastapi-sqlalchemy-nextjs",
            backend_subdir="backend",
            is_active=True,
        )
        db.add(target)
        db.commit()
        report = run_target_scan(db, target, strict_gate=True, persist_snapshot=False)

    partial_log = (
        "Starting CP-SAT solver v9.11\n"
        "Initial optimization model 'max_dispatch':\n"
        "Starting presolve at 0.01s\n"
        "Starting search at 0.03s with 8 workers.\n"
        "#1 0.25s best:140 next:[141, 200] default_lp\n"
    )
    parser = IncrementalSolverLogParser()
    parser.feed_lines(partial_log.splitlines())
    snap = parser.snapshot()
    assert parser.has_complete_response_summary() is False
    hl, vs = describe_solver_progress(snap)
    assert "Still searching" in hl
    assert "Unverified" in vs
    syn = synthesize_solver_chronicle(repo, report, session=snap, is_live_stream=True)
    assert syn.status_headline is not None and "Still searching" in syn.status_headline
    assert [f.status for f in syn.frames[3:]] == ["pending", "pending", "pending"]
    assert "converged" not in syn.frames[3].caption.lower()


def test_158_kit_follow_otel_redaction_and_ui_focus_roundtrip(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = _make_mini_solver_repo(tmp_path / "kit_repo")
    factory = get_session_factory()
    with factory() as db:
        db.add(
            TargetProject(
                slug="kit-repo",
                name="kit-repo",
                repo_path=str(repo),
                stack_profile_slug="fastapi-sqlalchemy-nextjs",
                backend_subdir="backend",
                is_active=True,
            )
        )
        db.commit()
    kit_file = repo / "artifacts" / "kit.json"
    kit_file.write_text(
        json.dumps(
            {
                "kit_name": "dispatch-kit",
                "action_label": "Follow a solve",
                "stages": [
                    {
                        "stage_id": "load",
                        "label": "Load dispatch slots",
                        "tier": "truth",
                        "truth_tables": ["dispatch_slots"],
                        "log_markers": ["Loaded %d dispatch slots"],
                    },
                    {
                        "stage_id": "solve",
                        "label": "CP-SAT dispatch solve",
                        "tier": "manipulate",
                        "source_paths": ["backend/app/solvers/route_solver.py"],
                        "symbol_hints": ["solve_dispatch", "NonExistentHelper"],
                        "log_markers": ["Starting CP-SAT solver"],
                        "otel_span_names": ["solve_dispatch"],
                        "verifies_stage": True,
                    },
                    {
                        "stage_id": "publish",
                        "label": "Return dispatch response",
                        "tier": "display",
                        "source_paths": ["backend/app/api/routes.py"],
                        "log_markers": ["Saved dispatch run"],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    trace_file = repo / "artifacts" / "otel.json"
    trace_file.write_text(
        json.dumps(
            {
                "resourceSpans": [
                    {
                        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "dispatch-api"}}]},
                        "scopeSpans": [
                            {
                                "spans": [
                                    {
                                        "traceId": "0123456789abcdef0123456789abcdef",
                                        "spanId": "1111222233334444",
                                        "name": "solve_dispatch",
                                        "startTimeUnixNano": 1700000000000000000,
                                        "endTimeUnixNano": 1700000000500000000,
                                        "attributes": [
                                            {"key": "wythe.run_id", "value": {"stringValue": "run-A"}},
                                            {"key": "authorization", "value": {"stringValue": "Bearer supersecret123"}},
                                            {"key": "db.statement", "value": {"stringValue": "SELECT * FROM users WHERE ssn = '123-45-6789'"}},
                                        ],
                                    },
                                    {
                                        "traceId": "fedcba9876543210fedcba9876543210",
                                        "spanId": "9999888877776666",
                                        "name": "unrelated_run",
                                        "attributes": [{"key": "wythe.run_id", "value": {"stringValue": "run-B"}}],
                                    },
                                ]
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    log_file = repo / "artifacts" / "run.log"
    log_file.write_text(
        "12:00:01 Loaded 42 dispatch slots\n"
        "Starting CP-SAT solver v9.11\n"
        "#1 0.05s best:1 next:[2, 4] default_lp\n"
        "CpSolverResponse summary:\n"
        "status: OPTIMAL\n"
        "objective: 4\n"
        "best_bound: 4\n"
        "walltime: 0.09\n"
        "12:00:02 Saved dispatch run\n",
        encoding="utf-8",
    )

    bundle = load_correlated_trace_bundle(
        trace_file,
        repo_root=repo,
        run_id="run-A",
        jaeger_base_url="http://localhost:16686",
    )
    assert bundle.trace_id == "0123456789abcdef0123456789abcdef"
    assert len(bundle.spans) == 1
    assert bundle.spans[0].redacted_attributes["authorization"] == "[REDACTED]"
    assert "123-45-6789" not in bundle.spans[0].redacted_attributes["db.statement"]
    assert build_validated_jaeger_url("javascript:alert(1)", bundle.trace_id) is None

    with pytest.raises(ValidationError):
        ChronicleTimeline(
            timeline_id="tl-bad-url",
            target_slug="kit-repo",
            jaeger_trace_url="javascript:alert(1)",
        )

    rc = run_watch_solver_cli(
        [
            "--target",
            str(repo),
            "--kit",
            "artifacts/kit.json",
            "--log",
            "artifacts/run.log",
            "--otel-trace",
            "artifacts/otel.json",
            "--run-id",
            "run-A",
            "--jaeger-url",
            "http://localhost:16686",
            "--server-url",
            "http://127.0.0.1:8799",
            "--json",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["kit_name"] == "dispatch-kit"
    assert out["action_label"] == "Follow a solve"
    assert out["input_mode"] == "mixed_trace_log"
    assert out["jaeger_trace_url"] == "http://localhost:16686/trace/0123456789abcdef0123456789abcdef"
    assert out["permalink"].startswith("http://127.0.0.1:8799/")
    assert [f["phase_key"] for f in out["chronicle_frames"]] == ["load", "solve", "publish"]
    assert all(f["status"] == "ok" for f in out["chronicle_frames"])
    assert all(f["focus_node_ids"] for f in out["chronicle_frames"])
    assert not any(f.get("unresolved_stage_key") for f in out["chronicle_frames"])

    factory = get_session_factory()
    with factory() as db:
        record_ui_focus(
            UiFocusStatePayload(
                active_slug=out["target_slug"],
                session_id="sess-kit-1",
                chronicle_timeline_id=out["timeline_id"],
                chronicle_phase_index=1,
            ),
            db_session=db,
        )
        explained = explain_ui_focus(db, target_override=out["target_slug"], session_id="sess-kit-1")
    assert explained.chronicle_timeline_id == out["timeline_id"]
    assert explained.chronicle_phase_index == 1
