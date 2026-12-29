"""Overlapping scan requests share one scan, and the viewer can see it running (#159)."""

from __future__ import annotations

import asyncio
import subprocess
import threading
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.adapters.base import RawCandidateFinding
from app.adapters.plugin_registry import (
    PluginRuleSpec,
    PluginViewSpec,
    WythePluginSpec,
    collect_enabled_plugin_views,
)
from app.api.routes import rulings as rulings_routes
from app.api.routes import scans as scans_routes
from app.core.clock import utc_now
from app.db.session import get_session_factory
from app.main import create_app
from app.models import RatchetBaseline
from app.schemas.atlas import (
    AuditRulingCreate,
    OnDeviceEngineStatus,
    TargetProjectCreate,
)
from app.services import (
    investigation_service,
    mcp_service,
    on_device_llm_service,
    scanner_service,
)
from app.services.governance_service import (
    get_target_by_slug,
    record_audit_ruling,
    register_target,
)
from app.services.investigation_service import get_or_run_cached_scan, get_scan_cache_stats

_WAIT = 30.0


def _write_parcel_repo(root: Path) -> Path:
    (root / "backend" / "app").mkdir(parents=True)
    (root / "frontend" / "src" / "app").mkdir(parents=True)
    (root / "backend" / "app" / "models.py").write_text(
        "from sqlalchemy import Column, Integer\n"
        "from sqlalchemy.orm import declarative_base\n"
        "Base = declarative_base()\n\n"
        "class Parcel(Base):\n"
        "    __tablename__ = 'parcels'\n"
        "    id = Column(Integer, primary_key=True)\n",
        encoding="utf-8",
    )
    (root / "backend" / "app" / "routes.py").write_text(
        "from fastapi import APIRouter\n"
        "from app.models import Parcel\n"
        "router = APIRouter()\n\n"
        "@router.get('/api/v1/parcels')\n"
        "def list_parcels(db):\n"
        "    return db.query(Parcel).all()\n",
        encoding="utf-8",
    )
    # The second call has no backend route, so the scan has a blocking finding to ratchet.
    (root / "frontend" / "src" / "app" / "page.tsx").write_text(
        "export default function Page() {\n"
        "  void fetch('/api/v1/parcels');\n"
        "  void fetch('/api/v1/couriers');\n"
        "  return <main>Parcels</main>;\n"
        "}\n",
        encoding="utf-8",
    )
    return root


class _SlowScan:
    """Stand in for `run_target_scan`: counts calls and holds each one until `release` is set."""

    def __init__(self) -> None:
        self.real = scanner_service.run_target_scan
        self.calls: list[dict[str, Any]] = []
        self.entered = threading.Semaphore(0)
        self.joined = threading.Semaphore(0)
        self.release = threading.Event()
        self.errors: list[BaseException] = []
        self.inside: Callable[[Session, Any], None] | None = None

    def __call__(self, session: Session, target: Any, **kwargs: Any) -> Any:
        self.calls.append({"slug": target.slug, "session": id(session), **kwargs})
        self.entered.release()
        assert self.release.wait(_WAIT)
        if self.inside is not None:
            self.inside(session, target)
        if self.errors:
            raise self.errors.pop(0)
        return self.real(session, target, **kwargs)

    def wait_entered(self) -> None:
        assert self.entered.acquire(timeout=_WAIT), "no scan started"

    def wait_joined(self, count: int) -> None:
        """Wait until `count` requests are attached. Without sharing they never are, so go on."""
        for _ in range(count):
            if not self.joined.acquire(timeout=10.0):
                return


@pytest.fixture
def slow_scan(monkeypatch: pytest.MonkeyPatch, isolated_db_url: str) -> _SlowScan:
    assert isolated_db_url.startswith("sqlite:")
    stub = _SlowScan()
    for module in (investigation_service, scanner_service, scans_routes, rulings_routes):
        monkeypatch.setattr(module, "run_target_scan", stub, raising=False)
    real_await = getattr(investigation_service, "_await_scan", None)

    def _announce_then_wait(scan: Any) -> Any:
        stub.joined.release()
        assert real_await is not None
        return real_await(scan)

    monkeypatch.setattr(investigation_service, "_await_scan", _announce_then_wait, raising=False)
    return stub


class _Caller(threading.Thread):
    """Ask for a scan on its own thread with its own Session, and keep what came back."""

    def __init__(self, slug: str, barrier: threading.Barrier | None = None, **kwargs: Any) -> None:
        super().__init__(daemon=True)
        self.slug, self.barrier, self.kwargs = slug, barrier, kwargs
        self.report: Any = None
        self.error: BaseException | None = None
        self.start()

    def run(self) -> None:
        session = get_session_factory()()
        try:
            target = get_target_by_slug(session, self.slug)
            assert target is not None
            if self.barrier is not None:
                self.barrier.wait(_WAIT)
            self.report = get_or_run_cached_scan(session, target, **self.kwargs)
        except (Exception, SystemExit) as exc:  # noqa: BLE001 - the test inspects the failure
            self.error = exc
        finally:
            session.close()

    def finish(self) -> _Caller:
        self.join(_WAIT)
        assert not self.is_alive(), "request never returned"
        return self


def _register(session: Session, tmp_path: Path, slug: str = "parcels") -> Any:
    repo = _write_parcel_repo(tmp_path / slug)
    register_target(session, TargetProjectCreate(slug=slug, name=slug, repo_path=str(repo)))
    target = get_target_by_slug(session, slug)
    assert target is not None
    return target


def _assert_nothing_left_running() -> None:
    assert investigation_service._RUNNING_SCANS == []
    assert investigation_service._JOINABLE_SCANS == {}


def test_identical_requests_run_one_scan_and_get_private_copies(
    slow_scan: _SlowScan, db_session: Session, tmp_path: Path
) -> None:
    _register(db_session, tmp_path)
    barrier = threading.Barrier(4)
    callers = [_Caller("parcels", barrier) for _ in range(4)]
    slow_scan.wait_entered()
    slow_scan.wait_joined(3)
    slow_scan.release.set()
    reports = [c.finish().report for c in callers]

    assert [c.error for c in callers] == [None] * 4
    assert len(slow_scan.calls) == 1
    assert len({r.content_digest for r in reports}) == 1
    assert len({id(n) for r in reports for n in r.nodes}) == 4 * len(reports[0].nodes)
    reports[0].nodes.clear()
    assert all(r.nodes for r in reports[1:])
    target = get_target_by_slug(db_session, "parcels")
    assert target is not None
    assert get_or_run_cached_scan(db_session, target).nodes, "a caller must not reach the cache"
    assert get_scan_cache_stats() == {"hits": 4, "misses": 1}
    _assert_nothing_left_running()


@pytest.mark.parametrize("first_is_strict", [True, False])
def test_viewer_startup_pair_shares_one_scan_and_keeps_gates_distinct(
    slow_scan: _SlowScan, db_session: Session, tmp_path: Path, first_is_strict: bool
) -> None:
    """One browser tab asks for a non-strict map and a strict investigation at the same time."""
    target = _register(db_session, tmp_path)
    baseline = slow_scan.real(db_session, target, strict_gate=True, persist_snapshot=False)
    assert baseline.gate.verdict == "FAIL"
    db_session.add_all(
        RatchetBaseline(
            target_id=target.id,
            rule_code=row.rule_code,
            max_allowed_count=row.observed_count,
            recorded_commit=baseline.source_commit,
            recorded_by="operator",
            recorded_at=baseline.observed_at,
        )
        for row in baseline.gate.rule_counts
        if row.observed_count
    )
    db_session.commit()

    first = _Caller("parcels", strict_gate=first_is_strict)
    slow_scan.wait_entered()
    second = _Caller("parcels", strict_gate=not first_is_strict)
    slow_scan.wait_joined(1)
    slow_scan.release.set()
    first.finish()
    second.finish()
    assert (first.error, second.error) == (None, None)
    assert len(slow_scan.calls) == 1
    strict, relaxed = (
        (first.report, second.report) if first_is_strict else (second.report, first.report)
    )
    assert (strict.gate.mode, strict.gate.verdict) == ("strict", "FAIL")
    assert (relaxed.gate.mode, relaxed.gate.verdict) == ("ratchet", "RATCHET_PASS")

    # The rebound report is what a separate non-strict scan would have said, digest included.
    direct = slow_scan.real(db_session, target, strict_gate=False, persist_snapshot=False)
    volatile = {"observed_at": True, "valid_until": True, "gate": {"evaluated_at"}}
    assert relaxed.model_dump(exclude=volatile) == direct.model_dump(exclude=volatile)


def test_requests_that_may_differ_never_share(
    slow_scan: _SlowScan, db_session: Session, tmp_path: Path
) -> None:
    target = _register(db_session, tmp_path)
    _register(db_session, tmp_path, "couriers")
    # A ruling can waive findings in non-strict mode only, so the two modes must stay apart.
    record_audit_ruling(
        db_session,
        target.id,
        "unavailable",
        AuditRulingCreate(
            node_id="t:parcels", disposition="accepted_clean", summary="ok", recorded_by="operator"
        ),
    )
    callers = [
        _Caller("parcels", strict_gate=True),
        _Caller("parcels", strict_gate=False),
        _Caller("couriers", strict_gate=True),
    ]
    for _ in callers:
        slow_scan.wait_entered()
    slow_scan.release.set()
    assert [c.finish().report.target_slug for c in callers] == ["parcels", "parcels", "couriers"]
    assert sorted((c["slug"], c["strict_gate"]) for c in slow_scan.calls) == [
        ("couriers", True),
        ("parcels", False),
        ("parcels", True),
    ]


def test_a_failed_scan_fails_everyone_waiting_and_the_next_request_scans_again(
    slow_scan: _SlowScan, db_session: Session, tmp_path: Path
) -> None:
    target = _register(db_session, tmp_path)
    slow_scan.errors = [RuntimeError("parcel index unreadable")]
    leader = _Caller("parcels")
    slow_scan.wait_entered()
    followers = [_Caller("parcels"), _Caller("parcels")]
    slow_scan.wait_joined(2)
    slow_scan.release.set()
    for caller in (leader, *followers):
        caller.finish()
        assert isinstance(caller.error, RuntimeError)
        assert "parcel index unreadable" in str(caller.error)
    assert len(slow_scan.calls) == 1
    _assert_nothing_left_running()

    assert get_or_run_cached_scan(db_session, target).nodes
    assert len(slow_scan.calls) == 2


def test_force_rescan_is_never_answered_by_an_earlier_scan(
    slow_scan: _SlowScan, db_session: Session, tmp_path: Path
) -> None:
    _register(db_session, tmp_path)
    earlier = _Caller("parcels")
    slow_scan.wait_entered()
    forced = _Caller("parcels", force_rescan=True)
    slow_scan.wait_entered()  # It started its own scan while the earlier one was still running.
    plain = _Caller("parcels")
    slow_scan.wait_joined(1)
    assert len(slow_scan.calls) == 2
    slow_scan.release.set()
    for caller in (earlier, forced, plain):
        assert caller.finish().error is None
    assert len(slow_scan.calls) == 2
    _assert_nothing_left_running()


def test_scans_that_call_back_into_wythe_cannot_deadlock(
    slow_scan: _SlowScan, db_session: Session, tmp_path: Path
) -> None:
    """Each scan asks for itself and for the other target while both are running."""
    _register(db_session, tmp_path, "parcels")
    _register(db_session, tmp_path, "couriers")
    nested: list[str] = []
    depth = threading.local()

    def _call_back(session: Session, _target: Any) -> None:
        if getattr(depth, "busy", False):
            return
        depth.busy = True
        for slug in ("parcels", "couriers"):
            other = get_target_by_slug(session, slug)
            assert other is not None
            nested.append(get_or_run_cached_scan(session, other).target_slug)

    slow_scan.inside = _call_back
    callers = [_Caller("parcels"), _Caller("couriers")]
    slow_scan.wait_entered()
    slow_scan.wait_entered()
    slow_scan.release.set()
    for caller in callers:
        assert caller.finish().error is None
    assert sorted(nested) == ["couriers", "couriers", "parcels", "parcels"]
    _assert_nothing_left_running()


def test_waiting_requests_recover_when_the_scanning_thread_dies(
    slow_scan: _SlowScan, db_session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _register(db_session, tmp_path)
    monkeypatch.setattr(investigation_service, "_JOIN_POLL_SECONDS", 0.05)
    real_end = investigation_service._end_scan
    leader: list[_Caller] = []
    monkeypatch.setattr(
        investigation_service,
        "_end_scan",
        # The dying thread never cleans up after itself; everyone else still can.
        lambda scan: None if threading.current_thread() in leader else real_end(scan),
    )
    slow_scan.errors = [SystemExit()]
    leader.append(_Caller("parcels"))
    slow_scan.wait_entered()
    follower = _Caller("parcels")
    slow_scan.wait_joined(1)
    slow_scan.release.set()
    assert follower.finish().error is None
    assert isinstance(leader[0].finish().error, SystemExit)
    assert follower.report.nodes
    assert len(slow_scan.calls) == 2
    assert investigation_service.get_scan_status(db_session, target).running is False
    _assert_nothing_left_running()


def test_async_callers_share_and_finish(
    slow_scan: _SlowScan, db_session: Session, tmp_path: Path
) -> None:
    target = _register(db_session, tmp_path)

    def _ask() -> str:
        session = get_session_factory()()
        try:
            own = get_target_by_slug(session, "parcels")
            assert own is not None
            return get_or_run_cached_scan(session, own).content_digest
        finally:
            session.close()

    async def _main() -> set[str]:
        first = asyncio.create_task(asyncio.to_thread(_ask))
        await asyncio.to_thread(slow_scan.wait_entered)
        second = asyncio.create_task(asyncio.to_thread(_ask))
        await asyncio.to_thread(slow_scan.wait_joined, 1)
        threading.Timer(0.1, slow_scan.release.set).start()
        # A plain call on the event loop's own thread, while a worker thread does the scan.
        on_loop = get_or_run_cached_scan(db_session, target).content_digest
        return {on_loop, await first, await second}

    assert len(asyncio.run(asyncio.wait_for(_main(), _WAIT))) == 1
    assert len(slow_scan.calls) == 1


def _node_count_view() -> WythePluginSpec:
    return WythePluginSpec(
        name="parcel-counts",
        kind="post_scan_check",
        origin="entry_point",
        views=(
            PluginViewSpec(
                key="parcel-counts",
                title="Parcel counts",
                handler=lambda _root, report, _params: {"nodes": len(report.nodes)},
            ),
        ),
    )


def _mcp_target_list(client: TestClient) -> str:
    rpc = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "wythe_list_targets", "arguments": {}},
    }
    return str(client.post("/api/v1/mcp", json=rpc).json()["result"]["content"][0]["text"])


def test_overlapping_scan_view_and_investigation_requests_share_one_visible_scan(
    slow_scan: _SlowScan, db_session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _register(db_session, tmp_path)
    monkeypatch.setattr(
        scans_routes,
        "collect_enabled_plugin_views",
        lambda **kw: collect_enabled_plugin_views(plugins=[_node_count_view()], **kw),
    )
    results: dict[str, Any] = {}
    with TestClient(create_app()) as client:
        before = client.get("/api/v1/scans/parcels/status").json()
        assert before["running"] is False
        assert before["last_completed_at"] is None

        body = {"target_slug": "parcels", "session_id": "parcel-tab", "client_id": "tab"}
        requests: dict[str, Callable[[], Any]] = {
            "map": lambda: client.get("/api/v1/scans/parcels"),
            "window": lambda: client.get("/api/v1/scans/parcels?strict=true"),
            "view": lambda: client.get("/api/v1/scans/parcels/views/parcel-counts"),
            "investigation": lambda: client.post("/api/v1/investigations", json=body),
        }
        threads = [
            threading.Thread(target=lambda n=name, r=run: results.update({n: r()}), daemon=True)
            for name, run in requests.items()
        ]
        for thread in threads:
            thread.start()
        slow_scan.wait_entered()
        slow_scan.wait_joined(3)

        during = client.get("/api/v1/scans/parcels/status").json()
        assert during["running"] is True
        assert during["running_since"]
        assert during["running_seconds"] >= 0
        assert "- Scanning since " in _mcp_target_list(client)

        slow_scan.release.set()
        for thread in threads:
            thread.join(_WAIT)
        assert {name: r.status_code for name, r in results.items()} == dict.fromkeys(requests, 200)
        assert len(slow_scan.calls) == 1
        digest = results["window"].json()["content_digest"]
        assert results["map"].json()["content_digest"] == digest
        assert results["view"].json()["content_digest"] == digest
        assert results["view"].json()["payload"] == {"nodes": len(results["map"].json()["nodes"])}
        assert results["investigation"].json()["session_id"] == "parcel-tab"

        after = client.get("/api/v1/scans/parcels/status").json()
        assert (after["running"], after["running_since"]) == (False, None)
        assert after["last_completed_digest"] == digest
        assert after["last_completed_at"]
        listed = _mcp_target_list(client)
        assert "- Not scanning; last completed scan " in listed
        assert digest in listed
        assert client.get("/api/v1/scans/missing/status").status_code == 404


def test_read_routes_reuse_one_scan_and_post_still_seals_its_own(
    slow_scan: _SlowScan, db_session: Session, tmp_path: Path
) -> None:
    _register(db_session, tmp_path)
    slow_scan.release.set()
    base = "/api/v1/scans/parcels"
    with TestClient(create_app()) as client:
        report = client.get(base).json()
        node_id = next(n["id"] for n in report["nodes"] if n["tier"] == "truth")
        for path in (
            f"{base}/sarif",
            f"{base}/openlineage",
            f"{base}/llms",
            f"{base}/llms.txt",
            f"{base}/context?q=parcels",
            f"{base}/nodes/{node_id}/strata",
            "/api/v1/understanding/explain?target_slug=parcels",
        ):
            assert client.get(path).status_code == 200, path
        # Not a Git repository, so there is no base to compare; the head scan is still shared.
        assert client.get(f"{base}/diff").status_code == 400
        ruling = client.post(
            "/api/v1/rulings/parcels",
            json={
                "node_id": node_id,
                "disposition": "accepted_clean",
                "summary": "Parcels are the only store.",
                "recorded_by": "operator",
            },
        )
        assert ruling.status_code == 201, ruling.text
        assert ruling.json()["audited_commit"] == report["source_commit"]
        assert [c["persist_snapshot"] for c in slow_scan.calls] == [False]
        assert client.get(f"{base}/history").json() == []

        sealed = client.post(f"{base}?strict=true")
        assert sealed.status_code == 200
        assert [c["persist_snapshot"] for c in slow_scan.calls] == [False, True]
        history = client.get(f"{base}/history").json()
        assert [h["content_digest"] for h in history] == [sealed.json()["content_digest"]]
        status = client.get(f"{base}/status").json()
        assert status["last_completed_digest"] == sealed.json()["content_digest"]


def _stub_ready_engine(monkeypatch: pytest.MonkeyPatch, prompts: list[str]) -> None:
    monkeypatch.setattr(
        on_device_llm_service,
        "check_apple_engine_status",
        lambda: OnDeviceEngineStatus(engine="apple", label="Apple", state="ready"),
    )
    monkeypatch.setattr(
        on_device_llm_service,
        "probe_local_openai_engine",
        lambda *_a, **_k: OnDeviceEngineStatus(engine="local", label="Local", state="unavailable"),
    )

    def _answer(_instructions: str, prompt: str, **_kw: Any) -> tuple[str, list[str]]:
        prompts.append(prompt)
        return "Parcels are stored in one table.", []

    monkeypatch.setattr(on_device_llm_service, "run_apple_engine_ask", _answer)


def test_a_question_waits_on_the_first_map_scan(
    slow_scan: _SlowScan, db_session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _register(db_session, tmp_path)
    prompts: list[str] = []
    _stub_ready_engine(monkeypatch, prompts)
    question = {
        "question": "Where are parcels stored?",
        "engine": "apple",
        "target_slug": "parcels",
        "session_id": "parcel-tab",
    }
    results: dict[str, Any] = {}
    with TestClient(create_app()) as client:
        loading = threading.Thread(
            target=lambda: results.update(map=client.get("/api/v1/scans/parcels")), daemon=True
        )
        loading.start()
        slow_scan.wait_entered()
        asking = threading.Thread(
            target=lambda: results.update(ask=client.post("/api/v1/ask", json=question)),
            daemon=True,
        )
        asking.start()
        slow_scan.wait_joined(1)
        assert prompts == [], "the model must not run before there is a scan to ground it"
        slow_scan.release.set()
        loading.join(_WAIT)
        asking.join(_WAIT)
        assert results["ask"].status_code == 200, results["ask"].text
        assert results["ask"].json()["answer_markdown"] == "Parcels are stored in one table."
        assert len(prompts) == 1
        assert len(slow_scan.calls) == 1


def test_a_failed_scan_is_named_to_the_map_and_to_the_question(
    slow_scan: _SlowScan, db_session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _register(db_session, tmp_path)
    prompts: list[str] = []
    _stub_ready_engine(monkeypatch, prompts)
    slow_scan.release.set()
    slow_scan.errors = [KeyError("courier"), KeyError("courier")]
    question = {
        "question": "Where are parcels stored?",
        "engine": "apple",
        "target_slug": "parcels",
        "session_id": "parcel-tab",
    }
    with TestClient(create_app(), raise_server_exceptions=False) as client:
        failed_map = client.get("/api/v1/scans/parcels")
        assert failed_map.status_code == 500
        assert "Scan of 'parcels' failed (KeyError: 'courier')" in failed_map.json()["detail"]

        failed_ask = client.post("/api/v1/ask", json=question)
        assert failed_ask.status_code == 503
        assert "scan of `parcels` failed (KeyError: 'courier')" in failed_ask.json()["detail"]
        assert prompts == []

        retried = client.post("/api/v1/ask", json=question)
        assert retried.status_code == 200, retried.text
        assert len(prompts) == 1


def _git(repo: Path, *args: str) -> str:
    identity = ("-c", "user.name=operator", "-c", "user.email=operator@example.com")
    run = subprocess.run(["git", *identity, *args], cwd=repo, check=True, capture_output=True, text=True)
    return run.stdout.strip()


def test_a_commit_in_an_enclosing_repository_is_never_answered_by_an_older_scan(
    slow_scan: _SlowScan, db_session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The target is a package folder, so its own folder has no `.git` to read HEAD from."""
    monkeypatch.setattr(
        scans_routes,
        "collect_enabled_plugin_views",
        lambda **kw: collect_enabled_plugin_views(plugins=[_node_count_view()], **kw),
    )
    slow_scan.release.set()
    monorepo = tmp_path / "monorepo"
    package = _write_parcel_repo(monorepo / "apps" / "parcels")
    _git(monorepo, "init", "-q")
    _git(monorepo, "add", ".")
    _git(monorepo, "commit", "-q", "-m", "first")
    (package / "backend" / "app" / "notes.py").write_text("NOTE = 'parcels'\n", encoding="utf-8")
    register_target(
        db_session, TargetProjectCreate(slug="parcels", name="parcels", repo_path=str(package))
    )
    base = "/api/v1/scans/parcels"
    with TestClient(create_app()) as client:
        before = client.get(base).json()
        assert before["source_commit"] == _git(monorepo, "rev-parse", "HEAD")
        _git(monorepo, "add", ".")
        _git(monorepo, "commit", "-q", "-m", "second")  # no file on disk changes
        head = _git(monorepo, "rev-parse", "HEAD")
        assert head in client.get(f"{base}/openlineage").text
        node_id = next(n["id"] for n in before["nodes"] if n["tier"] == "truth")
        ruling = client.post(
            "/api/v1/rulings/parcels",
            json={
                "node_id": node_id,
                "disposition": "accepted_clean",
                "summary": "Parcels are the only store.",
                "recorded_by": "operator",
            },
        ).json()
        assert ruling["audited_commit"] == head

        _git(monorepo, "commit", "-q", "--allow-empty", "-m", "third")
        rescanned = client.post(base).json()
        view = client.get(
            f"{base}/views/parcel-counts",
            params={"strict": "false", "expected_digest": rescanned["content_digest"]},
        )
        assert view.status_code == 200, view.text
        assert client.get(base).json()["source_commit"] == _git(monorepo, "rev-parse", "HEAD")


def test_only_source_files_in_build_folders_count_as_scan_input(tmp_path: Path) -> None:
    fingerprint = investigation_service.compute_repo_tree_fingerprint
    for folder in ("build", "dist"):
        package = tmp_path / "backend" / "app" / folder / "lib"
        package.mkdir(parents=True)
        (package / "routes.py").write_text("ROUTES = 1\n", encoding="utf-8")
        before = fingerprint(tmp_path)
        (package / "bundle.css").write_text("p {}\n", encoding="utf-8")
        assert fingerprint(tmp_path) == before
        (package / "routes.py").write_text("ROUTES = 2\n", encoding="utf-8")
        assert fingerprint(tmp_path) != before


def test_relaxed_report_keeps_the_digest_of_a_direct_scan_beside_deep_zoom_findings(
    slow_scan: _SlowScan, db_session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Z=2 findings change the report but never its digest, whichever gate asks first."""
    label = RawCandidateFinding(
        rule_code="LBL-001",
        node_id=None,
        source_file="backend/app/models.py",
        line=5,
        title="Label missing",
        detail="The parcel has no label.",
        remediation="Add one.",
    )
    labels = WythePluginSpec(
        name="labels",
        kind="stratum_inspector",
        origin="entry_point",
        rules=(PluginRuleSpec(rule_code="LBL-001", tier="truth", title="Label missing"),),
        post_scan_hook=lambda _root, _report: {"findings": [label]},
    )
    monkeypatch.setattr(scanner_service, "discover_plugins", lambda **_kw: [labels])
    slow_scan.release.set()
    target = _register(db_session, tmp_path)
    strict = slow_scan.real(db_session, target, strict_gate=True, persist_snapshot=False)
    assert "LBL-001" in {f.rule_code for f in strict.findings}
    db_session.add_all(
        RatchetBaseline(
            target_id=target.id,
            rule_code=row.rule_code,
            max_allowed_count=row.observed_count,
            recorded_commit=strict.source_commit,
            recorded_by="operator",
            recorded_at=strict.observed_at,
        )
        for row in strict.gate.rule_counts
        if row.observed_count and row.rule_code != "LBL-001"
    )
    db_session.commit()

    shared = get_or_run_cached_scan(db_session, target, strict_gate=False)
    assert [c["strict_gate"] for c in slow_scan.calls] == [True]
    direct = slow_scan.real(db_session, target, strict_gate=False, persist_snapshot=False)
    assert (shared.gate.verdict, shared.content_digest) == ("RATCHET_PASS", direct.content_digest)

    # A snapshot does not record which findings came later, so it cannot answer the other gate.
    slow_scan.real(db_session, target, strict_gate=True, persist_snapshot=True)
    again = get_or_run_cached_scan(db_session, target, strict_gate=False)
    assert again.content_digest == direct.content_digest
    assert [c["strict_gate"] for c in slow_scan.calls] == [True, True]


def test_a_reused_report_is_valid_now_and_keeps_its_observation_time(
    slow_scan: _SlowScan, db_session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    slow_scan.release.set()
    target = _register(db_session, tmp_path)
    monkeypatch.setattr(scanner_service, "utc_now", lambda: utc_now() - timedelta(hours=3))
    first = get_or_run_cached_scan(db_session, target)
    assert first.valid_until < utc_now()
    again = get_or_run_cached_scan(db_session, target)
    assert len(slow_scan.calls) == 1
    assert again.observed_at == first.observed_at
    assert again.valid_until > utc_now()


def test_one_unreadable_target_does_not_hide_the_others(
    slow_scan: _SlowScan, db_session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    slow_scan.release.set()
    _register(db_session, tmp_path, "parcels")
    _register(db_session, tmp_path, "couriers")
    real_status = mcp_service.get_scan_status

    def _status(session: Session, target: Any) -> Any:
        if target.slug == "couriers":
            raise RuntimeError("Symlink loop")
        return real_status(session, target)

    monkeypatch.setattr(mcp_service, "get_scan_status", _status)
    with TestClient(create_app()) as client:
        listing = _mcp_target_list(client)
    assert "no completed scan recorded" in listing
    assert "scan status unavailable: RuntimeError" in listing
