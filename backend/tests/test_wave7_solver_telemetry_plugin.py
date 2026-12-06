"""Wave 7 (#87): `wythe-plugin-solver-telemetry` Z=2 Solver Interior & parity tests."""

from __future__ import annotations

import importlib.metadata
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "plugins" / "wythe-plugin-solver-chronicle" / "src"))
sys.path.insert(0, str(REPO_ROOT / "plugins" / "wythe-plugin-solver-telemetry" / "src"))

from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.adapters.plugin_registry import ENTRY_POINT_GROUP, discover_plugins
from app.db.session import get_session_factory
from app.main import create_app, initialize_database
from app.models import TargetProject
from app.schemas.atlas import SolverTrajectoryKeyframe, UiFocusStatePayload
from app.services import investigation_service
from app.services.investigation_service import clear_scan_reuse_cache, get_scan_cache_stats
from app.services.mcp_service import MCP_SLM_TOOLS, MCP_TOOLS, dispatch_mcp_request
from app.services.scanner_service import run_target_scan
from app.services.ui_focus_service import explain_ui_focus, record_ui_focus
from app.services.viewport_service import get_viewport_state, reset_viewport_bus
from wythe_plugin_solver_chronicle.cli import run_watch_solver_cli
from wythe_plugin_solver_chronicle.forensics import inspect_repo_solver_ast
from wythe_plugin_solver_chronicle.log_parser import (
    IncrementalSolverLogParser,
    parse_solve_log_text,
)
from wythe_plugin_solver_chronicle.synthesizer import synthesize_solver_chronicle
from wythe_plugin_solver_telemetry import (
    WYTHE_PLUGIN,
    SolverTelemetryPlugin,
    build_solver_interior_telemetry,
    parse_telemetry_jsonl_lines,
    register_wythe_plugin,
)


@pytest.fixture(autouse=True)
def _isolated_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    state_dir = tmp_path / "wythe_state"
    state_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("WYTHE_STATE_DIR", str(state_dir))
    monkeypatch.delenv("WYTHE_DATABASE_URL", raising=False)
    clear_scan_reuse_cache()
    get_session_factory.cache_clear()
    reset_viewport_bus()
    initialize_database()
    yield
    clear_scan_reuse_cache()
    get_session_factory.cache_clear()
    reset_viewport_bus()


def _make_repo(repo_dir: Path) -> Path:
    (repo_dir / "backend" / "app" / "solvers").mkdir(parents=True)
    (repo_dir / "artifacts").mkdir(parents=True)
    (repo_dir / "backend" / "schema.sql").write_text(
        "CREATE TABLE work_shifts (id SERIAL PRIMARY KEY, weight INTEGER NOT NULL);\n",
        encoding="utf-8",
    )
    (repo_dir / "backend" / "app" / "solvers" / "shift_solver.py").write_text(
        "def solve_shifts(db, cp_model):\n"
        '    db.execute("SELECT id, weight FROM work_shifts")\n'
        "    model = cp_model.CpModel()\n"
        "    x = model.NewBoolVar('x')\n"
        "    model.Add(x == 1).WithName('require_shift')\n"
        "    model.Maximize(x)\n"
        "    solver = cp_model.CpSolver()\n"
        "    return solver.Solve(model)\n",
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
    subprocess.run(["git", "commit", "-q", "-m", "Init telemetry test repo"], cwd=repo_dir, check=True, env=env)
    return repo_dir


def test_87_entry_point_plugin_and_core_spine_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    plugin = register_wythe_plugin()
    assert isinstance(plugin, SolverTelemetryPlugin)
    assert plugin is WYTHE_PLUGIN
    assert plugin.name == "solver-telemetry"
    assert plugin.supported_zooms == (2,)
    assert [v.key for v in plugin.views] == ["solver-interior-z2"]
    assert len(MCP_TOOLS) == 11
    assert len(json.dumps(MCP_SLM_TOOLS, separators=(",", ":")).encode("utf-8")) < 2000

    class _FakeEp:
        name = "solver-telemetry"
        value = "wythe_plugin_solver_telemetry:register_wythe_plugin"
        group = ENTRY_POINT_GROUP
        dist = None

        @staticmethod
        def load() -> object:
            return register_wythe_plugin

    monkeypatch.setattr(
        importlib.metadata,
        "entry_points",
        lambda **_kw: [_FakeEp()] if _kw.get("group") == ENTRY_POINT_GROUP else [],
    )
    discovered = discover_plugins(include_builtins=False, include_entry_points=True, strict_plugins=True)
    assert [s.name for s in discovered] == ["solver-telemetry"]


def test_87_maximization_stationary_best_vs_minimization_opposite_bound() -> None:
    max_log = (
        "Starting CP-SAT solver v9.11\n"
        "Initial optimization model 'max_plan':\n"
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
    tel_max = build_solver_interior_telemetry(session=parse_solve_log_text(max_log))
    assert tel_max.telemetry_tier == "stock_log"
    assert tel_max.bricks == []
    assert tel_max.optimization_direction == "maximize"
    assert tel_max.optimal_proved is True
    assert tel_max.automated_security_audit is False
    # Step 0: start, Step 1: 0.43s incumbent (moved), Step 2: 0.55s bound (stationary), Step 3: 0.61s proof (stationary)
    kfs = tel_max.keyframes
    assert [k.event_kind for k in kfs] == ["search_start", "incumbent", "bound_tightening", "optimal_proof"]
    assert all(k.source_label for k in kfs)
    assert [k.source_line for k in kfs[1:]] == [4, 5, 6]
    assert kfs[1].source_label == "line 4: #1 0.43s best:261465 via graph_cst_lns"
    assert kfs[1].schedule_moved is True
    assert kfs[1].incumbent_objective == 261465.0
    assert kfs[1].best_bound == 261477.0
    assert kfs[2].schedule_moved is False
    assert (kfs[2].basin_u, kfs[2].basin_v, kfs[2].energy_level) == (kfs[1].basin_u, kfs[1].basin_v, kfs[1].energy_level)
    assert kfs[2].best_bound == 261468.0
    assert kfs[3].schedule_moved is False
    assert (kfs[3].basin_u, kfs[3].basin_v, kfs[3].energy_level) == (kfs[1].basin_u, kfs[1].basin_v, kfs[1].energy_level)
    assert kfs[3].best_bound == 261465.0
    assert kfs[3].gap_abs == 0.0

    min_log = (
        "Starting CP-SAT solver v9.11\n"
        "Initial optimization model 'min_cost':\n"
        "Starting search at 0.02s with 8 workers.\n"
        "#1 0.06s best:180 next:[90,179] quick_restart\n"
        "#2 0.11s best:120 next:[105,119] rins_lns\n"
        "#Bound 0.14s best:120 next:[120,119] default_lp\n"
        "CpSolverResponse summary:\n"
        "status: OPTIMAL\n"
        "objective: 120\n"
        "best_bound: 120\n"
        "walltime: 0.15\n"
    )
    tel_min = build_solver_interior_telemetry(session=parse_solve_log_text(min_log))
    assert tel_min.telemetry_tier == "stock_log"
    assert tel_min.bricks == []
    assert tel_min.optimization_direction == "minimize"
    assert all(k.source_label for k in tel_min.keyframes)
    assert [k.source_line for k in tel_min.keyframes[1:4]] == [4, 5, 6]
    assert [k.best_bound for k in tel_min.keyframes[1:]] == [90.0, 105.0, 120.0]
    assert tel_min.keyframes[-1].schedule_moved is False
    assert (tel_min.keyframes[-1].basin_u, tel_min.keyframes[-1].basin_v) == (
        tel_min.keyframes[2].basin_u,
        tel_min.keyframes[2].basin_v,
    )


def test_87_tier2_tier3_frustration_cpp_rates_chronicle_integration_and_parity(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path / "tel_repo")
    jsonl_events = [
        {
            "event": "frustration_transfer",
            "wall_time": 0.2,
            "worker": "rins_lns",
            "telemetry_tier": "python_callback",
            "lns_accepted": 4,
            "lns_trials": 12,
            "bricks": [
                {"brick_id": "cst_a", "label": "Capacity A", "energy": 14.0, "delta_energy": -4.0, "soft_slack_violation": 2.0},
                {"brick_id": "cst_b", "label": "Fairness B", "energy": 22.0, "delta_energy": 6.0, "soft_slack_violation": 5.0},
            ],
            "frustration_transfers": [
                {"from_brick_id": "cst_a", "to_brick_id": "cst_b", "delta_from": -4.0, "delta_to": 6.0, "coupling_weight": 1.5}
            ],
        },
        {
            "event": "cpp_sample",
            "wall_time": 0.25,
            "worker": "default_lp",
            "telemetry_tier": "cpp_instrumentation",
            "conflicts_hz": 3.5,
            "branches_hz": 12.0,
            "macro_spins": {"cst_a": 0.8, "cst_b": -0.9},
        },
    ]
    bundle = parse_telemetry_jsonl_lines(jsonl_events)
    assert bundle.telemetry_tier == "cpp_instrumentation"
    assert bundle.soft_slack_detected is True
    assert bundle.bricks["cst_a"].macro_spin == 0.8
    assert bundle.bricks["cst_b"].macro_spin == -0.9
    assert len(bundle.transfers) == 1
    assert bundle.transfers[0].delta_from < 0 and bundle.transfers[0].delta_to > 0

    raw_log = (
        "Starting CP-SAT solver v9.11\n"
        "Initial optimization model 'shift_plan':\n"
        "Starting search at 0.02s with 4 workers.\n"
        "#1 0.15s best:95 next:[96, 100] graph_cst_lns\n"
        + "\n".join(json.dumps(e) for e in jsonl_events)
        + "\nCpSolverResponse summary:\nstatus: INFEASIBLE\nwalltime: 0.40\n"
    )
    (repo / "artifacts" / "solve.log").write_text(raw_log, encoding="utf-8")

    factory = get_session_factory()
    with factory() as db:
        target = TargetProject(
            slug="tel-repo",
            name="tel-repo",
            repo_path=str(repo),
            stack_profile_slug="fastapi-sqlalchemy-nextjs",
            backend_subdir="backend",
            is_active=True,
        )
        db.add(target)
        db.commit()
        report = run_target_scan(db, target, strict_gate=True, persist_snapshot=False)

        # Chronicle attaches solver_telemetry to [4.Search]
        syn = synthesize_solver_chronicle(repo, report, session=parse_solve_log_text(raw_log))
        tel_attached = syn.frames[3].solver_telemetry
        assert tel_attached is not None
        assert tel_attached.telemetry_tier == "cpp_instrumentation"
        assert tel_attached.automated_security_audit is False
        assert any(w.conflicts_hz == 3.5 for w in tel_attached.workers)

        # Standard 1: wythe_focus_camera -> #interior=1&sstep=2 -> ui-focus
        cam_res = dispatch_mcp_request(
            db,
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "wythe_focus_camera",
                    "arguments": {
                        "target": "tel-repo",
                        "solver_interior": True,
                        "solver_step": 2,
                    },
                },
            },
            slice_mode="full",
        )
        assert cam_res is not None and cam_res["result"]["isError"] is False
        vp = get_viewport_state("tel-repo")
        assert vp.latest is not None
        assert vp.latest.command.solver_interior is True
        assert vp.latest.command.solver_step == 2
        assert "interior=1" in vp.latest.permalink and "sstep=2" in vp.latest.permalink

        record_ui_focus(
            UiFocusStatePayload(
                active_slug="tel-repo",
                session_id="sess-87",
                solver_interior=True,
                solver_step=2,
            ),
            db_session=db,
        )
        explained = explain_ui_focus(db, target_override="tel-repo", session_id="sess-87")
        assert explained.solver_interior is True
        assert explained.solver_step == 2


def test_87_combined_log_and_telemetry_jsonl_per_keyframe_and_no_phantom_runs(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = _make_repo(tmp_path / "combined_repo")
    log_text = (
        "Starting CP-SAT solver v9.11\n"
        "Initial optimization model 'shift_plan':\n"
        "Starting search at 0.02s with 4 workers.\n"
        "#1 0.12s best:100 next:[101, 150] quick_restart\n"
        "#2 0.24s best:135 next:[136, 145] rins_lns\n"
        "#Bound 0.30s best:135 next:[135, 134] default_lp\n"
        "CpSolverResponse summary:\n"
        "status: OPTIMAL\n"
        "objective: 135\n"
        "best_bound: 135\n"
        "walltime: 0.31\n"
    )
    snap_events = [
        {
            "event": "incumbent_snapshot",
            "telemetry_tier": "python_callback",
            "solution_index": 1,
            "wall_time": 0.121,
            "objective": 100,
            "best_bound": 150,
            "worker": "portfolio",
            "changed_choices": ["slot_01: unassigned -> staff_a"],
            "forced_ripples": ["slot_02: forced cooldown (staff_a)"],
            "bricks": [
                {"brick_id": "rule_cap", "label": "Capacity rule", "energy": 20.0, "delta_energy": -5.0, "soft_slack_violation": 1.0},
                {"brick_id": "rule_fair", "label": "Fairness rule", "energy": 12.0, "delta_energy": 0.0, "soft_slack_violation": 0.0},
            ],
            "frustration_transfers": [],
        },
        {
            "event": "solution_snapshot",
            "telemetry_tier": "python_callback",
            "solution_index": 2,
            "wall_time": 0.242,
            "objective": 135,
            "best_bound": 145,
            "worker": "portfolio",
            "changed_choices": ["slot_03: staff_b -> staff_c"],
            "forced_ripples": ["slot_04: forced rest (staff_c)"],
            "bricks": [
                {"brick_id": "rule_cap", "label": "Capacity rule", "energy": 10.0, "delta_energy": -10.0, "soft_slack_violation": 0.0},
                {"brick_id": "rule_fair", "label": "Fairness rule", "energy": 18.0, "delta_energy": 6.0, "soft_slack_violation": 3.0},
            ],
            "frustration_transfers": [
                {"from_brick_id": "rule_cap", "to_brick_id": "rule_fair", "delta_from": -10.0, "delta_to": 6.0, "coupling_weight": 1.0}
            ],
        },
    ]
    log_file = repo / "artifacts" / "solve.log"
    jsonl_file = repo / "artifacts" / "telemetry.jsonl"
    log_file.write_text(log_text, encoding="utf-8")
    jsonl_file.write_text("\n".join(json.dumps(e) for e in snap_events) + "\n", encoding="utf-8")

    # 1. Feeding JSONL before --log must NOT flush a phantom Run #1 or duplicate IncumbentSteps.
    pre_parser = IncrementalSolverLogParser()
    for e in snap_events:
        pre_parser.feed_telemetry_jsonl_line(json.dumps(e))
    pre_parser.feed_lines(log_text.splitlines())
    pre_snap = pre_parser.snapshot()
    assert len(pre_snap.solver_runs) == 1
    assert len(pre_snap.incumbents) == 2
    assert all(inc.source == "solve_log" for inc in pre_snap.incumbents)
    assert len(pre_snap.telemetry_events) == 2

    # 2. Epistemic honesty: even with AST constraint_builders present, stock_log emits bricks == [].
    factory = get_session_factory()
    with factory() as db:
        target = TargetProject(
            slug="combined-repo",
            name="combined-repo",
            repo_path=str(repo),
            stack_profile_slug="fastapi-sqlalchemy-nextjs",
            backend_subdir="backend",
            is_active=True,
        )
        db.add(target)
        db.commit()
        report = run_target_scan(db, target, strict_gate=True, persist_snapshot=False)
        ast_prof = inspect_repo_solver_ast(repo, report)
        assert ast_prof.constraint_builders
        stock_tel = build_solver_interior_telemetry(
            session=parse_solve_log_text(log_text),
            ast_profile=ast_prof,
        )
        assert stock_tel.telemetry_tier == "stock_log"
        assert stock_tel.bricks == []

    # 3. CLI `--log` + `--telemetry-jsonl` attaches per-keyframe choices/ripples/bricks/transfers cleanly.
    rc = run_watch_solver_cli(
        [
            "--target",
            str(repo),
            "--log",
            "artifacts/solve.log",
            "--telemetry-jsonl",
            "artifacts/telemetry.jsonl",
            "--json",
        ]
    )
    assert rc == 0
    cli_out = json.loads(capsys.readouterr().out)
    search_frame = cli_out["chronicle_frames"][3]
    tel = search_frame["solver_telemetry"]
    assert tel["telemetry_tier"] == "python_callback"
    kfs = tel["keyframes"]
    assert [k["event_kind"] for k in kfs] == ["search_start", "incumbent", "incumbent", "optimal_proof"]
    assert kfs[1]["source_line"] == 4
    assert kfs[1]["source_label"] == "line 4: #1 0.12s best:100 via quick_restart"
    assert kfs[1]["changed_choices"] == ["slot_01: unassigned -> staff_a"]
    assert kfs[1]["forced_ripples"] == ["slot_02: forced cooldown (staff_a)"]
    assert [b["brick_id"] for b in kfs[1]["bricks"]] == ["rule_cap", "rule_fair"]
    assert kfs[1]["frustration_transfers"] == []

    assert kfs[2]["source_line"] == 5
    assert kfs[2]["changed_choices"] == ["slot_03: staff_b -> staff_c"]
    assert kfs[2]["forced_ripples"] == ["slot_04: forced rest (staff_c)"]
    assert kfs[2]["bricks"][1]["delta_energy"] == 6.0
    assert len(kfs[2]["frustration_transfers"]) == 1
    assert kfs[3]["schedule_moved"] is False
    assert kfs[3]["changed_choices"] == []
    assert [b["energy"] for b in tel["bricks"]] == [10.0, 18.0]
    assert len(tel["frustration_transfers"]) == 1

    # 4. Nearest (wall_time, objective) matching when solution_index is omitted + JSONL-only fallback.
    no_idx_events = [{k: v for k, v in e.items() if k != "solution_index"} for e in snap_events]
    tel_near = build_solver_interior_telemetry(
        session=parse_solve_log_text(log_text),
        telemetry_bundle=parse_telemetry_jsonl_lines(no_idx_events),
    )
    assert tel_near.keyframes[1].changed_choices == ["slot_01: unassigned -> staff_a"]
    assert tel_near.keyframes[2].changed_choices == ["slot_03: staff_b -> staff_c"]

    jsonl_only = IncrementalSolverLogParser()
    for e in snap_events:
        jsonl_only.feed_telemetry_jsonl_line(json.dumps(e))
    jsonl_snap = jsonl_only.snapshot()
    assert len(jsonl_snap.incumbents) == 2
    assert jsonl_snap.incumbents[0].source == "telemetry_jsonl"

    with pytest.raises(ValidationError):
        SolverTrajectoryKeyframe(
            step_index=0,
            event_kind="incumbent",
            wall_time_sec=0.1,
            source_line=True,  # type: ignore[arg-type]
        )
    with pytest.raises(ValidationError):
        SolverTrajectoryKeyframe(
            step_index=0,
            event_kind="incumbent",
            wall_time_sec=0.1,
            changed_choices=["<script>alert(1)</script>"],
        )


def test_87_get_scan_hits_cache_and_invalidates_on_repo_edit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _make_repo(tmp_path / "cached_scan_repo")
    scan_calls = 0
    orig_scan = investigation_service.run_target_scan

    def _counted_scan(*args: Any, **kwargs: Any) -> Any:
        nonlocal scan_calls
        scan_calls += 1
        return orig_scan(*args, **kwargs)

    monkeypatch.setattr(investigation_service, "run_target_scan", _counted_scan)
    app = create_app()
    with TestClient(app) as client:
        reg = client.post(
            "/api/v1/targets",
            json={
                "slug": "cached-scan",
                "name": "Cached Scan",
                "repo_path": str(repo),
                "stack_profile_slug": "fastapi-sqlalchemy-nextjs",
                "backend_subdir": "backend",
            },
        )
        assert reg.status_code in (200, 201), reg.text

        clear_scan_reuse_cache()
        first = client.get("/api/v1/scans/cached-scan?strict=true")
        assert first.status_code == 200
        assert scan_calls == 1
        assert get_scan_cache_stats() == {"hits": 0, "misses": 1}
        assert client.get("/api/v1/scans/cached-scan/history").json() == []

        second = client.get("/api/v1/scans/cached-scan?strict=true")
        assert second.status_code == 200
        assert scan_calls == 1
        assert second.json()["content_digest"] == first.json()["content_digest"]
        assert get_scan_cache_stats()["hits"] >= 1
        assert client.get("/api/v1/scans/cached-scan/history").json() == []

        # Persist snapshot, evict in-memory LRU, and verify GET hydrates from persisted snapshot.
        assert client.post("/api/v1/scans/cached-scan?strict=true").status_code == 200
        calls_before_hydrate = scan_calls
        clear_scan_reuse_cache()
        hydrated = client.get("/api/v1/scans/cached-scan?strict=true")
        assert hydrated.status_code == 200
        assert scan_calls == calls_before_hydrate

        # Edit a source file in the repository -> cache invalidates immediately.
        (repo / "backend" / "app" / "solvers" / "shift_solver.py").write_text(
            "def solve_shifts(db, cp_model):\n"
            '    db.execute("SELECT id, weight FROM work_shifts")\n'
            "    model = cp_model.CpModel()\n"
            "    x = model.NewBoolVar('x')\n"
            "    y = model.NewBoolVar('y')\n"
            "    model.Add(x + y == 1).WithName('require_pair')\n"
            "    model.Maximize(x + y)\n"
            "    solver = cp_model.CpSolver()\n"
            "    return solver.Solve(model)\n",
            encoding="utf-8",
        )
        after_edit = client.get("/api/v1/scans/cached-scan?strict=true")
        assert after_edit.status_code == 200
        assert scan_calls == calls_before_hydrate + 1
        assert after_edit.json()["content_digest"] != first.json()["content_digest"]

        # Browser GET (strict=false) reuses strict=true cache and persisted strict=true snapshot with 0 rescans.
        assert client.post("/api/v1/scans/cached-scan?strict=true").status_code == 200
        calls_after_strict_post = scan_calls
        browser_get_warm = client.get("/api/v1/scans/cached-scan")
        assert browser_get_warm.status_code == 200
        assert scan_calls == calls_after_strict_post

        clear_scan_reuse_cache()
        browser_get_hydrated = client.get("/api/v1/scans/cached-scan")
        assert browser_get_hydrated.status_code == 200
        assert scan_calls == calls_after_strict_post
        assert browser_get_hydrated.json()["content_digest"] == browser_get_warm.json()["content_digest"]


def test_87_analyzer_contract_signature_memoizes_and_invalidates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import app as app_pkg

    repo = _make_repo(tmp_path / "memo_sig_repo")
    discover_calls = 0
    orig_discover = investigation_service.discover_plugins

    def _counted_discover(*args: Any, **kwargs: Any) -> Any:
        nonlocal discover_calls
        discover_calls += 1
        return orig_discover(*args, **kwargs)

    monkeypatch.setattr(investigation_service, "discover_plugins", _counted_discover)
    clear_scan_reuse_cache()

    sig1 = investigation_service._compute_analyzer_contract_signature(repo_root=repo)
    sig2 = investigation_service._compute_analyzer_contract_signature(repo_root=repo)
    assert sig1 == sig2
    assert discover_calls == 1

    # clear_scan_reuse_cache() clears memoized plugin discovery.
    clear_scan_reuse_cache()
    sig3 = investigation_service._compute_analyzer_contract_signature(repo_root=repo)
    assert sig3 == sig1
    assert discover_calls == 2

    # app.__version__ change busts cache & updates signature.
    monkeypatch.setattr(app_pkg, "__version__", "99.0.0-test")
    sig_ver = investigation_service._compute_analyzer_contract_signature(repo_root=repo)
    assert sig_ver[0] == "99.0.0-test"
    assert discover_calls == 3

    # WYTHE_DISABLED_PLUGINS (configured_disabled_plugins()) busts cache.
    monkeypatch.setenv("WYTHE_DISABLED_PLUGINS", "solver-telemetry")
    investigation_service._compute_analyzer_contract_signature(repo_root=repo)
    assert discover_calls == 4

    # allow_local_plugins / local_plugin_modules change busts cache.
    mod_file = repo / "local_plug.py"
    mod_file.write_text("WYTHE_PLUGIN = []\n", encoding="utf-8")
    sig_loc = investigation_service._compute_analyzer_contract_signature(
        allow_local_plugins=True,
        local_plugin_modules=[str(mod_file)],
        repo_root=repo,
    )
    assert sig_loc[3] is True
    assert discover_calls == 5
