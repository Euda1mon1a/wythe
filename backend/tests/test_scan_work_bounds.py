"""Scan cost bounds, counted as work (directories, Git processes, parses) and never as time."""

from __future__ import annotations

import ast
import gc
import importlib
import importlib.metadata
import io
import json
import os
import random
import re
import subprocess
import sys
import sysconfig
import weakref
from collections import Counter
from functools import partial
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy.orm import Session

from app import cli
from app.adapters import autodetect, python_policy_consumption, ts_workspace
from app.adapters.plugin_registry import ENTRY_POINT_GROUP
from app.adapters.postgres_sqlalchemy import PostgresSqlAlchemyAdapter
from app.adapters.python_fastapi import PythonFastApiAdapter
from app.adapters.redis_ephemeral import augment_redis_ephemeral_lineage
from app.adapters.ts_reachability import collect_graph_files
from app.core import safe_git
from app.core.scan_memo import scan_memo, scan_memo_scope
from app.schemas.atlas import TargetProjectCreate
from app.services.governance_service import get_target_by_slug, register_target
from app.services.scanner_service import run_target_scan

_VENDOR_DIRS = ("node_modules", ".git", ".venv")


def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _git(root: Path, *args: str, when: int = 1_700_000_000, check: bool = True) -> int:
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "courier",
        "GIT_AUTHOR_EMAIL": "courier@example.com",
        "GIT_COMMITTER_NAME": "courier",
        "GIT_COMMITTER_EMAIL": "courier@example.com",
        "GIT_AUTHOR_DATE": f"{when} +0000",
        "GIT_COMMITTER_DATE": f"{when} +0000",
    }
    return subprocess.run(
        ["git", *args], cwd=root, env=env, check=check, capture_output=True
    ).returncode


def _add_vendor_trees(root: Path, *parents: str, vendors: tuple[str, ...] = _VENDOR_DIRS) -> None:
    """Plant matching files at every depth of directories a scan has to ignore."""
    for parent in parents:
        for vendor in vendors:
            for rel in ("index.ts", "pkg/deep/module.py", "pkg/deep/worker.service", "pkg/app/api/x.ts"):
                _write(root, f"{parent}/{vendor}/{rel}", "redis.set('vendor:key', 1)\n")


def _record_directories(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record each directory listed through `os.scandir`, which `os.walk` and `rglob` both use."""
    entered: list[str] = []
    real_scandir = os.scandir

    def spy(path: object = "."):  # type: ignore[no-untyped-def]
        entered.append(os.fspath(path))  # type: ignore[arg-type]
        return real_scandir(path)  # type: ignore[call-overload]

    monkeypatch.setattr(os, "scandir", spy)
    return entered


def _inside_vendor(paths: list[str]) -> list[str]:
    return [p for p in paths if set(Path(p).parts) & set(_VENDOR_DIRS)]


# --- Directory walks ---------------------------------------------------------------------------


def test_service_source_count_never_enters_vendor_directories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for i in range(3):
        _write(tmp_path, f"couriers/route_{i}.py", "x = 1\n")
    _write(tmp_path, ".docker/entry.py", "x = 1\n")
    _write(tmp_path, ".cache/skipped.py", "x = 1\n")
    _write(tmp_path, "deploy/Info.plist", "<plist/>\n")
    (tmp_path / "couriers" / "alias.py").symlink_to(tmp_path / "couriers" / "route_0.py")
    (tmp_path / "linked").symlink_to(tmp_path / "couriers", target_is_directory=True)
    _add_vendor_trees(tmp_path, ".", "couriers/web")

    entered = _record_directories(monkeypatch)
    assert autodetect._count_python_service_sources(tmp_path) == (4, False)
    assert entered and _inside_vendor(entered) == []

    _write(tmp_path, "deploy/courier.service", "[Service]\n")
    assert autodetect._count_python_service_sources(tmp_path) == (4, True)


def test_source_probes_never_enter_vendor_directories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path, "web/src/lib/parcels.ts", "export const parcels = [];\n")
    _write(tmp_path, "web/src/__tests__/parcels.ts", "export {};\n")
    _add_vendor_trees(tmp_path, "web", "web/src/lib")

    entered = _record_directories(monkeypatch)
    assert autodetect._has_dir_sources(tmp_path / "web", {".ts"})
    assert not autodetect._has_dir_sources(tmp_path / "web", {".svelte"})
    assert not autodetect._has_python_backend_source_evidence(tmp_path, "")
    assert _inside_vendor(entered) == []


def test_frontend_module_list_never_enters_node_modules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path.resolve()
    page = _write(root, "web/src/lib/parcels.ts", "export const parcels = [];\n")
    _write(root, "web/src/__tests__/parcels.ts", "export {};\n")
    _write(root, "web/src/lib/parcels.test.ts", "export {};\n")
    (root / "web/src/lib/alias.ts").symlink_to(page)
    _add_vendor_trees(root, "web", "web/src/lib", vendors=("node_modules",))

    entered = _record_directories(monkeypatch)
    # A link to a file resolves to its target, as before.
    assert collect_graph_files(root / "web") == [page, page]
    assert entered and _inside_vendor(entered) == []


def test_redis_pass_never_enters_vendor_directories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path.resolve()
    _write(root, "backend/schema.sql", "CREATE TABLE parcels (id INTEGER PRIMARY KEY);\n")
    _write(
        root,
        "backend/app/services/parcel_cache.py",
        "import redis\n\n"
        "redis_client = redis.Redis()\n\n"
        "def remember(parcel_id):\n"
        "    redis_client.set(f'parcel:{parcel_id}', 1)\n"
        "    return redis_client.get(f'parcel:{parcel_id}')\n",
    )
    _add_vendor_trees(root, "backend", "backend/app/services", vendors=("node_modules", ".git"))
    truth = PostgresSqlAlchemyAdapter().extract(root, "backend")
    manip = PythonFastApiAdapter().extract(root, "backend", truth)

    entered = _record_directories(monkeypatch)
    augment_redis_ephemeral_lineage(root, "backend", truth, manip)
    assert _inside_vendor(entered) == []
    assert [n.label for n in truth.nodes if n.subkind == "cache_store"] == ["redis:parcel:*"]


# --- Git history --------------------------------------------------------------------------------


def _migration(n: int) -> str:
    return (
        f"revision = 'r{n}'\n"
        f"down_revision = {repr(f'r{n - 1}') if n else None}\n\n"
        "from alembic import op\n\n"
        "def upgrade():\n"
        f"    op.execute('CREATE TABLE parcels_{n} (id INTEGER PRIMARY KEY)')\n"
    )


def _truth_git_calls(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[int, list[str]]:
    """Git processes started by the truth adapter, and its notes."""
    calls = 0
    real = safe_git.run_safe_git

    def spy(*args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        nonlocal calls
        calls += 1
        return real(*args, **kwargs)  # type: ignore[arg-type]

    with monkeypatch.context() as m:
        m.setattr(safe_git, "run_safe_git", spy)
        notes = PostgresSqlAlchemyAdapter().extract(root, "backend").notes
    return calls, notes


def test_git_process_count_does_not_grow_with_migrations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    counts: dict[int, int] = {}
    for size in (3, 12):
        root = (tmp_path / f"repo{size}").resolve()
        _write(root, "backend/schema.sql", "CREATE TABLE parcels (id INTEGER PRIMARY KEY);\n")
        _git(root, "init", "-q", "-b", "main")
        _git(root, "add", "-A")
        _git(root, "commit", "-q", "-m", "schema")
        for n in range(size):
            _write(root, f"backend/alembic/versions/r{n}_parcels.py", _migration(n))
            _git(root, "add", "-A")
            _git(root, "commit", "-q", "-m", f"r{n}", when=1_700_000_000 + (n + 1) * 86_400)
        _write(root, "backend/alembic/versions/r99_uncommitted.py", _migration(99))
        counts[size], notes = _truth_git_calls(root, monkeypatch)
        assert any(f"last changed {size} day(s) before the newest DDL migration" in n for n in notes)
    assert counts[3] == counts[12] <= 2


def test_no_git_history_means_no_age_note(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path.resolve()
    _write(root, "backend/schema.sql", "CREATE TABLE parcels (id INTEGER PRIMARY KEY);\n")
    for n in range(3):
        _write(root, f"backend/alembic/versions/r{n}_parcels.py", _migration(n))
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(root.parent))
    calls, notes = _truth_git_calls(root, monkeypatch)
    assert not any("last changed" in n for n in notes)
    assert calls <= 2
    _git(root, "init", "-q", "-b", "main")  # a repository without a first commit
    calls, notes = _truth_git_calls(root, monkeypatch)
    assert not any("last changed" in n for n in notes)
    assert calls <= 2


@pytest.mark.parametrize("seed", range(8))
def test_batched_commit_epochs_match_git_log_per_path(tmp_path: Path, seed: int) -> None:
    """Random histories with merges, `-s ours`, deletes and renames give `git log -1` answers."""
    from app.adapters.postgres_sqlalchemy import _git_last_commit_epoch, _git_last_commit_epochs

    rnd = random.Random(seed)
    root = tmp_path.resolve()
    prefix = rnd.choice(["", "svc/"])
    files = [f"{prefix}versions/r{i}.py" for i in range(rnd.choice([3, 11]))]
    files += [f"{prefix}schema.sql", f"{prefix}od[d].py"]
    _git(root, "init", "-q", "-b", "main")
    branches, clock = ["main"], 1_700_000_000
    for step in range(9):
        clock += rnd.randint(-50, 400)
        roll = rnd.random()
        if step and roll < 0.25:
            branches.append(f"b{step}")
            _git(root, "checkout", "-q", "-b", branches[-1])
        elif step and roll < 0.4:
            _git(root, "checkout", "-q", rnd.choice(branches))
        elif len(branches) > 1 and roll < 0.65:
            how = rnd.choice([("-X", "ours"), ("-X", "theirs"), ("-s", "ours")])
            merge = ("merge", "-q", "--no-ff", *how, "-m", "merge", rnd.choice(branches))
            if _git(root, *merge, when=clock, check=False):
                _git(root, "merge", "--abort", check=False)
            continue
        for rel in rnd.sample(files, rnd.randint(1, 3)):
            path = root / rel
            action = rnd.random()
            if action < 0.15 and path.exists():
                path.unlink()
            elif action < 0.3 and path.exists():
                moved = root / rnd.choice(files)
                moved.parent.mkdir(parents=True, exist_ok=True)
                path.rename(moved)
            else:
                _write(root, rel, str(rnd.randint(0, 3)))
        _git(root, "add", "-A")
        _git(root, "commit", "-q", "--allow-empty", "-m", "step", when=clock)
    _write(root, f"{prefix}versions/uncommitted.py", "x")
    wanted = [*files, f"{prefix}versions/uncommitted.py", f"{prefix}versions/never.py"]
    for base in {root, root / prefix}:
        rels = [w.removeprefix(prefix) if base != root else w for w in wanted]
        expected = {
            rel: epoch
            for rel in rels
            if (epoch := _git_last_commit_epoch(base, rel)) is not None
        }
        assert expected
        assert _git_last_commit_epochs(base, rels) == expected


# --- Policy flow ---------------------------------------------------------------------------------


def test_merging_values_that_add_nothing_returns_the_same_object() -> None:
    val = python_policy_consumption._Val
    limit = val(cols=frozenset({"max_parcels"}), consts=frozenset({"DAY_CAP"}), from_query=True)
    same = val(cols=frozenset({"max_parcels"}), consts=frozenset({"DAY_CAP"}), from_query=True)
    part = val(cols=frozenset({"max_parcels"}))
    assert limit.merge(limit) is limit
    assert limit.merge(same) is limit
    assert limit.merge(part) is limit
    assert limit.merge(val()) is limit
    assert part.merge(limit) is limit
    assert val().merge(limit) is limit


def test_merge_shortcuts_keep_the_field_by_field_union() -> None:
    val = python_policy_consumption._Val
    rnd = random.Random(3)

    def pick(*names: str) -> frozenset[str]:
        return frozenset(n for n in names if rnd.random() < 0.4)

    def make() -> python_policy_consumption._Val:
        return val(
            row=rnd.random() < 0.3,
            existence_only=rnd.random() < 0.3,
            cols=pick("max_parcels", "max_weight"),
            consts=pick("DAY_CAP"),
            num_lits=pick("40"),
            overwrite_line=rnd.choice([0, 0, 4, 9]),
            tuple_cols=rnd.choice([(), (), ("max_parcels",)]),
            dynamic=rnd.random() < 0.3,
        )

    for _ in range(3000):
        a, b, keep = make(), make(), rnd.random() < 0.5
        assert a.merge(b, keep_num_lits=keep) == val(
            row=a.row or b.row,
            existence_only=a.existence_only or b.existence_only,
            cols=a.cols | b.cols,
            consts=a.consts | b.consts,
            num_lits=(a.num_lits | b.num_lits) if keep else frozenset(),
            overwrite_line=b.overwrite_line or a.overwrite_line,
            dynamic=a.dynamic or b.dynamic,
        )


def _policy_repo(root: Path, tables: int) -> Path:
    ddl = [
        f"CREATE TABLE courier_limits_{t} (id INTEGER PRIMARY KEY, max_parcels INTEGER NOT NULL);\n"
        for t in range(tables)
    ]
    _write(root, "backend/schema.sql", "".join(ddl))
    readers = [
        f"def read_limit_{t}(db):\n"
        f"    row = db.execute('SELECT id, max_parcels FROM courier_limits_{t}').first()\n"
        "    return row.max_parcels\n\n"
        for t in range(tables)
    ]
    _write(root, "backend/app/__init__.py", "")
    return _write(root, "backend/app/services/limits.py", "".join(readers))


def _parse_counter(monkeypatch: pytest.MonkeyPatch) -> Counter[str]:
    counts: Counter[str] = Counter()
    real_parse = ast.parse

    def spy(source: object, *args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        text = source.decode("utf-8", "replace") if isinstance(source, bytes) else source
        if isinstance(text, str):
            counts[text] += 1
        return real_parse(source, *args, **kwargs)  # type: ignore[call-overload]

    monkeypatch.setattr(ast, "parse", spy)
    return counts


def test_parse_count_of_a_module_does_not_grow_with_the_tables_it_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parses: dict[int, int] = {}
    for tables in (2, 8):
        root = (tmp_path / f"repo{tables}").resolve()
        module = _policy_repo(root, tables)
        truth = PostgresSqlAlchemyAdapter().extract(root, "backend")
        with monkeypatch.context() as m:
            counts = _parse_counter(m)
            manip = PythonFastApiAdapter().extract(root, "backend", truth)
        parses[tables] = counts[module.read_text(encoding="utf-8")]
        states = [e.policy_field_consumption for e in manip.edges if e.kind == "reads_truth"]
        assert len(states) == tables
        assert all(s is not None and s.consumed_columns == ["max_parcels"] for s in states)
    assert parses[2] == parses[8]


def test_only_helpers_a_scope_can_reach_are_evaluated(monkeypatch: pytest.MonkeyPatch) -> None:
    """Helpers nobody asks about cost nothing; the answer through a helper is unchanged."""
    built = 0
    real_init = python_policy_consumption._FlowRunner.__init__

    def spy(self: object, **kwargs: object) -> None:
        nonlocal built
        built += 1
        real_init(self, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(python_policy_consumption._FlowRunner, "__init__", spy)

    def runs(unrelated: int) -> int:
        nonlocal built
        built = 0
        extra = "".join(
            f"def unrelated_{i}(parcel, courier):\n    return parcel.weight\n\n"
            for i in range(unrelated)
        )
        source = (
            "def cap_of(policy):\n"
            "    return policy.max_parcels\n\n"
            "def enforce(db):\n"
            "    row = db.execute('SELECT max_parcels FROM courier_limits').first()\n"
            "    return cap_of(row)\n\n" + extra
        )
        result = python_policy_consumption.analyze_module_policy_table_read(
            source,
            table_label="courier_limits",
            table_columns=["id", "max_parcels"],
            policy_columns=["max_parcels"],
            active_scopes=["enforce"],
            write_scopes=set(),
            func_calls={"enforce": frozenset({"cap_of"})},
            model_symbols=set(),
            sql_table_names={"courier_limits"},
        )
        assert [sorted(a.consumed_columns) for a in result] == [["max_parcels"]]
        return built

    assert runs(0) == runs(30)


# --- One scan, one inspection -------------------------------------------------------------------


def _solver_repo(root: Path) -> Path:
    _write(
        root,
        "backend/schema.sql",
        "CREATE TABLE courier_limits (id INTEGER PRIMARY KEY, max_parcels INTEGER NOT NULL);\n",
    )
    _write(root, "backend/app/__init__.py", "")
    _write(root, "frontend/package.json", '{"dependencies": {"next": "15.0.0"}}\n')
    _write(root, "frontend/src/app/page.tsx", "export default function Page() { return <main/>; }\n")
    return _write(root, "backend/app/solvers/courier_solver.py", _solver_source("assign"))


def _solver_source(var_name: str) -> str:
    return (
        "from ortools.sat.python import cp_model\n\n"
        "def plan_couriers(db):\n"
        "    rows = db.execute('SELECT id, max_parcels FROM courier_limits').fetchall()\n"
        "    model = cp_model.CpModel()\n"
        f"    {var_name} = [model.NewBoolVar(f'{var_name}_{{i}}') for i in range(3)]\n"
        f"    model.Add(sum({var_name}) <= rows[0][1])\n"
        f"    model.Maximize(sum({var_name}))\n"
        "    solver = cp_model.CpSolver()\n"
        "    return solver.Solve(model)\n"
    )


def _install_plugins(monkeypatch: pytest.MonkeyPatch, **modules: str) -> None:
    """Make exactly these plugins discoverable, whatever this environment has installed."""

    class Dist:
        version = "0.1.0"

        def locate_file(self, path: str) -> Path:
            return Path(sysconfig.get_path("purelib")) / path

    eps = [
        SimpleNamespace(
            name=name.replace("_", "-"),
            value=f"{module}:register_wythe_plugin",
            group=ENTRY_POINT_GROUP,
            dist=Dist(),
            load=partial(getattr, importlib.import_module(module), "register_wythe_plugin"),
        )
        for name, module in modules.items()
    ]
    monkeypatch.setattr(
        importlib.metadata,
        "entry_points",
        lambda **kw: eps if kw.get("group") == ENTRY_POINT_GROUP else [],
    )


def test_plugin_hooks_share_one_inspection_per_scan_and_none_across_scans(
    tmp_path: Path, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    from wythe_plugin_agent_harness import plugin as harness_plugin
    from wythe_plugin_cpsat import ast_extractor

    _install_plugins(
        monkeypatch, cpsat="wythe_plugin_cpsat", agent_harness="wythe_plugin_agent_harness"
    )
    root = (tmp_path / "couriers").resolve()
    solver = _solver_repo(root)
    register_target(
        db_session,
        TargetProjectCreate(slug="couriers", name="Couriers", repo_path=str(root), created_by="test"),
    )
    target = get_target_by_slug(db_session, "couriers")
    assert target is not None

    seen: list[str] = []
    real_module = ast_extractor._analyze_module_ast
    real_inspect = harness_plugin.inspect_python_files

    def spy_module(tree: ast.Module, rel_path: str):  # type: ignore[no-untyped-def]
        if rel_path.endswith("courier_solver.py"):
            seen.append(ast.unparse(tree))
        return real_module(tree, rel_path)

    harness_runs: list[Path] = []

    def spy_inspect(repo_root: Path):  # type: ignore[no-untyped-def]
        harness_runs.append(repo_root)
        return real_inspect(repo_root)

    monkeypatch.setattr(ast_extractor, "_analyze_module_ast", spy_module)
    monkeypatch.setattr(harness_plugin, "inspect_python_files", spy_inspect)

    first = run_target_scan(db_session, target, persist_snapshot=False)
    assert len(seen) == 1 and "assign_" in seen[0]
    assert len(harness_runs) == 1
    outcomes = {r.name: r.outcome for r in first.plugin_runs}
    assert (outcomes["cpsat"], outcomes["agent-harness"]) == ("ran", "ran")

    solver.write_text(_solver_source("dispatch"), encoding="utf-8")
    run_target_scan(db_session, target, persist_snapshot=False)
    assert len(seen) == 2 and "dispatch_" in seen[1]
    assert len(harness_runs) == 2


def test_scan_memo_keeps_results_only_inside_its_own_scan() -> None:
    calls: list[str] = []

    def compute(tag: str):  # type: ignore[no-untyped-def]
        calls.append(tag)
        return object()

    assert scan_memo("k", lambda: compute("a")) is not scan_memo("k", lambda: compute("b"))
    with scan_memo_scope():
        outer = scan_memo("k", lambda: compute("c"))
        assert scan_memo("k", lambda: compute("never")) is outer
        with scan_memo_scope():
            assert scan_memo("k", lambda: compute("d")) is not outer
        assert scan_memo("k", lambda: compute("never")) is outer
        with pytest.raises(OSError):
            scan_memo("bad", lambda: Path("/nonexistent/parcel").read_bytes())
        assert scan_memo("bad", lambda: 7) == 7
    assert scan_memo("k", lambda: compute("e")) is not outer
    assert calls == ["a", "b", "c", "d", "e"]


# --- Contained reads ----------------------------------------------------------------------------


def test_contained_read_checks_each_component_once_and_still_refuses_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = (tmp_path / "repo").resolve()
    page = _write(root, "web/src/lib/parcels.ts", "export {};\n")
    _write(tmp_path, "outside/secret.ts", "secret\n")
    (root / "web/linked").symlink_to(tmp_path / "outside", target_is_directory=True)
    (root / "web/loop").symlink_to(root / "web/loop")
    (root / "web/alias.ts").symlink_to(page)

    looked_at: Counter[str] = Counter()
    real_lstat, real_stat = os.lstat, os.stat

    def spy_lstat(path: object, **kwargs: object):  # type: ignore[no-untyped-def]
        looked_at[os.fspath(path)] += 1  # type: ignore[arg-type]
        return real_lstat(path, **kwargs)  # type: ignore[call-overload]

    def spy_stat(path: object, **kwargs: object):  # type: ignore[no-untyped-def]
        if not isinstance(path, int):
            looked_at[os.fspath(path)] += 1  # type: ignore[arg-type]
        return real_stat(path, **kwargs)  # type: ignore[call-overload]

    with monkeypatch.context() as m:
        m.setattr(os, "lstat", spy_lstat)
        m.setattr(os, "stat", spy_stat)
        assert ts_workspace.safe_read_repo_bytes(page, root) == b"export {};\n"
    below_root = {p: n for p, n in looked_at.items() if p.startswith(f"{root}/")}
    assert below_root == {
        f"{root}/web": 1,
        f"{root}/web/src": 1,
        f"{root}/web/src/lib": 1,
        str(page): 1,
    }

    assert ts_workspace.safe_resolve_contained_path(page, root) == page
    assert ts_workspace.safe_resolve_contained_path(root / "web/new/x.ts", root) == root / "web/new/x.ts"
    assert ts_workspace.safe_resolve_contained_path(root / "web/src/../src/lib", root) == page.parent
    for refused in ("web/linked/secret.ts", "web/alias.ts", "web/loop/x.ts", "../outside/secret.ts"):
        assert ts_workspace.safe_resolve_contained_path(root / refused, root) is None
        with pytest.raises(OSError):
            ts_workspace.safe_read_repo_bytes(root / refused, root)


def test_list_walks_visit_the_nodes_of_ast_walk_in_order() -> None:
    from app.core.ast_walk import child_nodes, walk_nodes

    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    nodes = list(ast.walk(tree))
    walked = walk_nodes(tree)
    assert len(walked) == len(nodes)
    assert all(a is b for a, b in zip(walked, nodes, strict=True))
    for node in nodes:
        assert child_nodes(node) == list(ast.iter_child_nodes(node))


def test_an_import_is_probed_once_per_scan_and_again_in_the_next(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path.resolve()
    candidate = root / "web/src/lib/parcels"
    page = _write(root, "web/src/lib/parcels.ts", "export {};\n")
    looked_at = 0
    real_lstat = os.lstat

    def spy(path: object, **kwargs: object):  # type: ignore[no-untyped-def]
        nonlocal looked_at
        looked_at += 1
        return real_lstat(path, **kwargs)  # type: ignore[call-overload]

    monkeypatch.setattr(os, "lstat", spy)
    with scan_memo_scope():
        assert ts_workspace.probe_ts_candidate(candidate, root) == page
        after_first = looked_at
        for _ in range(20):
            assert ts_workspace.probe_ts_candidate(candidate, root) == page
        assert looked_at == after_first
    page.rename(page.with_suffix(".tsx"))
    with scan_memo_scope():
        assert ts_workspace.probe_ts_candidate(candidate, root) == page.with_suffix(".tsx")
    page.with_suffix(".tsx").rename(page.with_suffix(".txt"))
    assert ts_workspace.probe_ts_candidate(candidate, root) is None


# --- Frontend and plugins -----------------------------------------------------------------------


def test_one_file_is_parsed_once_for_both_mount_and_method_checks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pytest.importorskip("tree_sitter")
    from app.adapters import typescript_nextjs

    parsed: list[bytes] = []
    real = typescript_nextjs._get_parser

    class Spy:
        def __init__(self, lang: str) -> None:
            self._parser = real(lang)

        def parse(self, raw: bytes) -> object:
            parsed.append(raw)
            return self._parser.parse(raw)

    monkeypatch.setattr(typescript_nextjs, "_get_parser", Spy)
    source = (
        "const BASE = '/parcels';\n"
        "export const load = (m: string) => fetch(`${BASE}/open`, { method: m });\n"
        "export const add = () => fetch('/couriers', { method: 'POST' });\n"
    )
    calls = typescript_nextjs._extract_ts_http_calls(source)
    assert calls == [("DYNAMIC", "/parcels/open", 2), ("POST", "/couriers", 3)]
    assert len(parsed) == 1


def test_solver_inspector_drops_the_trees_it_cannot_use(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Holding the syntax tree of every module at once is what filled memory."""
    from wythe_plugin_solver_chronicle import forensics

    root = tmp_path.resolve()
    plain = [f"backend/app/courier_{i}.py" for i in range(12)]
    for rel in plain:
        _write(root, rel, "def deliver(parcel):\n    return parcel.weight\n")
    used = "backend/app/limits.py"
    _write(root, used, "RATE = 0.5\n\ndef cap():\n    return int(RATE)\n")

    alive: list[weakref.ref[ast.AST]] = []
    peak = 0
    real_parse = ast.parse

    def spy(*args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        nonlocal peak
        gc.collect()
        peak = max(peak, sum(ref() is not None for ref in alive))
        tree = real_parse(*args, **kwargs)  # type: ignore[call-overload]
        alive.append(weakref.ref(tree))
        return tree

    monkeypatch.setattr(ast, "parse", spy)
    nodes = [
        SimpleNamespace(id=f"m:{rel}", tier="manipulate", subkind="service", source_file=rel, columns=[])
        for rel in [used, *plain]
    ]
    report = SimpleNamespace(nodes=nodes, edges=[], findings=[])
    profile = forensics.inspect_repo_solver_ast(root, report)  # type: ignore[arg-type]
    assert len(alive) == 13
    assert "RATE" in repr(profile)
    assert peak <= 2


def test_solver_badges_read_the_edge_list_once(tmp_path: Path) -> None:
    from wythe_plugin_cpsat.plugin import WYTHE_PLUGIN

    class Edges(list):  # type: ignore[type-arg]
        passes = 0

        def __iter__(self):  # type: ignore[no-untyped-def]
            self.passes += 1
            return super().__iter__()

    root = tmp_path.resolve()
    _solver_repo(root)
    solver_file = "backend/app/solvers/courier_solver.py"
    nodes = [SimpleNamespace(id="solver", tier="manipulate", subkind="solver", source_file=solver_file)]
    nodes += [
        SimpleNamespace(id=f"job{i}", tier="manipulate", subkind="solver", source_file=f"backend/app/job{i}.py")
        for i in range(10)
    ]
    edges = Edges(
        [
            SimpleNamespace(source_id="job3", target_id="solver", kind="calls_helper"),
            SimpleNamespace(source_id="job4", target_id="solver", kind="reads_truth"),
        ]
    )
    report = SimpleNamespace(nodes=nodes, edges=edges)
    badges = WYTHE_PLUGIN.summarize_zoom1_badges(root, report)  # type: ignore[arg-type]
    assert set(badges) == {"solver", "job3"}
    assert badges["job3"] == badges["solver"]
    assert edges.passes == 1


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("a // note\nb", "a        \nb"),
        ("a /* x\ny */ b", "a     \n     b"),
        ("'// kept' // gone", "'// kept'        "),
        ('"\\"/* kept" /*', '"\\"/* kept"   '),
        ("`a\n// kept` /*/ x */", "`a\n// kept`         "),
        ("'open // kept", "'open // kept"),
        ("x = 1 / 2 / 3", "x = 1 / 2 / 3"),
        ("'trailing\\", "'trailing\\"),
    ],
)
def test_harness_comment_blanking_keeps_strings_and_offsets(source: str, expected: str) -> None:
    from wythe_plugin_agent_harness.ts_inspector import blank_ts_comments

    assert blank_ts_comments(source) == expected


# --- Progress lines -----------------------------------------------------------------------------

_PHASE_LINE = re.compile(r"wythe (scan|gate|diff): \[ *\d+\.\ds\] ([a-z ]+)")
_SCAN_PHASES = [
    "loading plugins",
    "reading the data tier",
    "reading the backend",
    "running backend plugins",
    "reading the frontend",
    "linking the tiers",
    "checking the evidence",
    "applying the gate",
    "running report plugins",
    "adding plugin badges",
]


def _phases(err: str, cmd: str) -> list[str]:
    lines = [line for line in err.splitlines() if not line.startswith("WARNING: ")]
    matches = [_PHASE_LINE.fullmatch(line) for line in lines]
    assert all(m is not None and m.group(1) == cmd for m in matches), err
    return [m.group(2) for m in matches if m is not None]


def test_cli_names_each_phase_on_stderr_and_leaves_stdout_alone(
    tmp_path: Path, isolated_db_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    root = (tmp_path / "couriers").resolve()
    page = _solver_repo(root).parent.parent / "__init__.py"
    _git(root, "init", "-q", "-b", "main")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "couriers")
    capsys.readouterr()

    saved = tmp_path / "report.json"
    assert cli.main(["scan", str(root), "--json", str(saved)]) == 0
    out, err = capsys.readouterr()
    assert _phases(err, "scan") == ["detecting the stack", *_SCAN_PHASES]
    assert "wythe scan: [" not in out
    assert json.loads(saved.read_text(encoding="utf-8"))["target_slug"] == "couriers"

    cli.main(["gate", str(root)])
    out, err = capsys.readouterr()
    assert _phases(err, "gate")[:2] == ["detecting the stack", "loading plugins"]
    assert "wythe gate: [" not in out

    page.write_text("LIMIT = 3\n", encoding="utf-8")
    cli.main(["diff", str(root), "--base", "HEAD"])
    out, err = capsys.readouterr()
    assert _phases(err, "diff") == [
        "detecting the stack",
        *_SCAN_PHASES,
        "scanning the base revision",
        *_SCAN_PHASES,
        "comparing with the base revision",
    ]
    assert "wythe diff: [" not in out


def test_library_scans_stay_silent(
    tmp_path: Path, db_session: Session, capsys: pytest.CaptureFixture[str]
) -> None:
    from app.core.scan_progress import scan_phase_listener

    root = (tmp_path / "couriers").resolve()
    _solver_repo(root)
    register_target(
        db_session,
        TargetProjectCreate(slug="couriers", name="Couriers", repo_path=str(root), created_by="test"),
    )
    target = get_target_by_slug(db_session, "couriers")
    assert target is not None
    capsys.readouterr()
    heard: list[str] = []
    with scan_phase_listener(heard.append):
        run_target_scan(db_session, target, persist_snapshot=False)
    assert heard == _SCAN_PHASES
    run_target_scan(db_session, target, persist_snapshot=False)
    assert heard == _SCAN_PHASES
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("stream", ["missing", "closed"])
def test_progress_without_a_usable_stderr_neither_fails_nor_reaches_stdout(
    stream: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    show = cli._phase_printer("scan")
    assert show is not None
    closed = io.StringIO()
    closed.close()
    with monkeypatch.context() as m:
        m.setattr(sys, "stderr", None if stream == "missing" else closed)
        show("reading the backend")
    assert capsys.readouterr().out == ""
    assert cli._phase_printer("serve") is None


def test_cli_scans_restore_the_collector_settings() -> None:
    before = gc.get_threshold()
    with pytest.raises(KeyError), cli._infrequent_gc():
        assert gc.get_threshold()[0] > before[0]
        raise KeyError("parcel")
    assert gc.get_threshold() == before
