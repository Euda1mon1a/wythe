"""Core `PluginViewSpec` hook, `/api/v1/scans/{slug}/views` routes and hub MCP readback (#146)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.adapters import plugin_registry
from app.adapters.plugin_registry import (
    PluginViewError,
    PluginViewSpec,
    WythePluginSpec,
    _coerce_plugin_specs,
    collect_enabled_plugin_views,
    run_plugin_view,
)
from app.main import create_app
from app.models import RatchetBaseline
from app.schemas.atlas import TargetProjectCreate
from app.services.governance_service import get_target_by_slug, register_target
from app.services.scanner_service import run_target_scan
from tests.hub_topology_fixture import write_hub_fixture
from wythe_plugin_hub_topology.plugin import PLUGIN_SPEC, handle_mcp_hub_topology


def _spec(name: str, *views: PluginViewSpec) -> WythePluginSpec:
    return WythePluginSpec(name=name, kind="post_scan_check", origin="entry_point", views=views)


def _view(key: str, handler: Any) -> PluginViewSpec:
    return PluginViewSpec(key=key, title=key.title(), handler=handler)


def test_view_specs_are_validated_and_first_key_wins() -> None:
    with pytest.raises(ValueError, match="lowercase slug"):
        _coerce_plugin_specs(
            _spec("bad", _view("Bad Key", lambda *_: {})),
            default_name="bad", origin="entry_point", default_version="0",
        )
    with pytest.raises(TypeError, match="non-callable"):
        _coerce_plugin_specs(
            _spec("x", PluginViewSpec(key="x", title="x", handler=3)),  # type: ignore[arg-type]
            default_name="x", origin="entry_point", default_version="0",
        )
    first = _spec("alpha", _view("shared-view", lambda *_: {"who": "alpha"}))
    second = _spec("beta", _view("shared-view", lambda *_: {"who": "beta"}))
    notes: list[str] = []
    views = collect_enabled_plugin_views(plugins=[first, second], notes_out=notes)
    assert [(v.plugin_name, v.view.key) for v in views] == [("alpha", "shared-view")]
    assert any("already served by plugin 'alpha'" in n for n in notes)
    meta = PLUGIN_SPEC.to_metadata()
    assert meta["views"] == ["hub-topology"]
    assert "structured_views" in meta["interaction_capabilities"]
    assert "findings" not in meta["interaction_capabilities"]


def test_run_plugin_view_isolates_faults_and_bounds_payloads(
    db_session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = write_hub_fixture(tmp_path / "repo")
    register_target(db_session, TargetProjectCreate(slug="views", name="Views", repo_path=str(repo)))
    target = get_target_by_slug(db_session, "views")
    assert target is not None
    report = run_target_scan(db_session, target, strict_gate=True, persist_snapshot=False)

    def mutating(_root: Path, rep: Any, _params: Any) -> dict[str, Any]:
        rep.nodes.clear()
        return {"schema": "test/v1", "count": 1}

    reg = collect_enabled_plugin_views(plugins=[_spec("m", _view("mutating", mutating))])[0]
    assert run_plugin_view(repo, report, reg) == {"schema": "test/v1", "count": 1}
    assert report.nodes, "handler must receive a detached copy, never the live report"

    def boom(*_: Any) -> dict[str, Any]:
        raise RuntimeError("kaput")

    for handler, match in (
        (boom, "kaput"),
        (lambda *_: ["not", "an", "object"], "not a JSON object"),
        (lambda *_: {"x": float("nan")}, "non-JSON"),
    ):
        reg = collect_enabled_plugin_views(plugins=[_spec("f", _view("faulty", handler))])[0]
        with pytest.raises(PluginViewError, match=match):
            run_plugin_view(repo, report, reg)
    monkeypatch.setattr(plugin_registry, "MAX_PLUGIN_VIEW_BYTES", 64)
    reg = collect_enabled_plugin_views(plugins=[_spec("b", _view("big", lambda *_: {"x": "y" * 200}))])[0]
    with pytest.raises(PluginViewError, match="exceeds 64 bytes"):
        run_plugin_view(repo, report, reg)
    with pytest.raises(ValueError, match="Invalid view parameter"):
        run_plugin_view(repo, report, reg, {"Bad Key": "1"})


def test_views_api_serves_hub_topology_bound_to_scan_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, isolated_db_url: str
) -> None:
    del isolated_db_url
    repo = write_hub_fixture(tmp_path / "repo")
    monkeypatch.setattr(
        "app.api.routes.scans.collect_enabled_plugin_views",
        lambda **kw: collect_enabled_plugin_views(plugins=[PLUGIN_SPEC], **kw),
    )
    with TestClient(create_app()) as client:
        created = client.post(
            "/api/v1/targets",
            json={"slug": "hubapi", "name": "Hub API", "repo_path": str(repo)},
        )
        assert created.status_code == 201, created.text
        listed = client.get("/api/v1/scans/hubapi/views")
        assert listed.status_code == 200, listed.text
        assert [v["key"] for v in listed.json()["views"]] == ["hub-topology"]
        assert listed.json()["views"][0]["schema_id"] == "wythe.hub-topology/v1"

        resp = client.get("/api/v1/scans/hubapi/views/hub-topology")
        assert resp.status_code == 200, resp.text
        body = resp.json()
        scan = client.get("/api/v1/scans/hubapi?strict=true").json()
        assert body["content_digest"] == scan["content_digest"]
        assert body["plugin_name"] == "hub-topology"
        assert body["payload"]["schema"] == "wythe.hub-topology/v1"
        assert {h["key"] for h in body["payload"]["hubs"]} == {"inbox", "claims", "shifts"}

        assert client.get("/api/v1/scans/hubapi/views/not-installed").status_code == 404
        assert client.get("/api/v1/scans/hubapi/views/Bad_Key").status_code == 422
        assert client.get("/api/v1/scans/missing/views/hub-topology").status_code == 404


def test_view_refuses_to_answer_for_another_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, db_session: Session
) -> None:
    """Scan A becomes scan B on the same target and commit: B is never served as A (#156)."""
    repo = write_hub_fixture(tmp_path / "repo")
    monkeypatch.setattr(
        "app.api.routes.scans.collect_enabled_plugin_views",
        lambda **kw: collect_enabled_plugin_views(plugins=[PLUGIN_SPEC], **kw),
    )
    register_target(db_session, TargetProjectCreate(slug="ab", name="AB", repo_path=str(repo)))
    view_url = "/api/v1/scans/ab/views/hub-topology"
    with TestClient(create_app()) as client:

        def view(digest: str, **params: str) -> Any:
            return client.get(view_url, params={"expected_digest": digest, **params})

        scan_a = client.get("/api/v1/scans/ab?strict=true").json()
        assert view(scan_a["content_digest"]).status_code == 200

        (repo / "backend" / "app" / "lockers.py").write_text(
            "from fastapi import APIRouter\n"
            "router = APIRouter()\n\n"
            "@router.get('/api/v1/lockers')\n"
            "def list_lockers():\n"
            "    return []\n",
            encoding="utf-8",
        )
        scan_b = client.get("/api/v1/scans/ab?strict=true").json()
        assert scan_b["source_commit"] == scan_a["source_commit"]
        assert scan_b["content_digest"] != scan_a["content_digest"]

        refused = view(scan_a["content_digest"])
        assert refused.status_code == 409
        body = refused.json()
        assert body["expected_digest"] == scan_a["content_digest"]
        assert body["current_digest"] == scan_b["content_digest"]
        assert body["source_commit"] == scan_b["source_commit"]
        for digest in (scan_a["content_digest"], scan_b["content_digest"]):
            assert digest in body["detail"]
        assert view(scan_b["content_digest"]).json()["content_digest"] == scan_b["content_digest"]
        assert client.get(view_url).json()["content_digest"] == scan_b["content_digest"]


def test_view_can_match_the_non_strict_scan_the_viewer_shows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, db_session: Session
) -> None:
    """A ratchet gives the viewer's scan its own digest; the view must be able to match it."""
    repo = write_hub_fixture(tmp_path / "repo")
    (repo / "frontend" / "src" / "app" / "lockers").mkdir(parents=True)
    (repo / "frontend" / "src" / "app" / "lockers" / "page.tsx").write_text(
        "export default function Lockers() {\n"
        "  void fetch('/api/v1/no-such-lockers');\n"
        "  return <main>Lockers</main>;\n"
        "}\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        "app.api.routes.scans.collect_enabled_plugin_views",
        lambda **kw: collect_enabled_plugin_views(plugins=[PLUGIN_SPEC], **kw),
    )
    register_target(db_session, TargetProjectCreate(slug="rat", name="Rat", repo_path=str(repo)))
    target = get_target_by_slug(db_session, "rat")
    assert target is not None
    report = run_target_scan(db_session, target, strict_gate=True, persist_snapshot=False)
    db_session.add_all(
        RatchetBaseline(
            target_id=target.id,
            rule_code=row.rule_code,
            max_allowed_count=row.observed_count,
            recorded_commit=report.source_commit,
            recorded_by="operator",
            recorded_at=report.observed_at,
        )
        for row in report.gate.rule_counts
        if row.observed_count and row.blocks_gate
    )
    db_session.commit()
    view_url = "/api/v1/scans/rat/views/hub-topology"
    with TestClient(create_app()) as client:
        shown = client.get("/api/v1/scans/rat").json()
        assert shown["gate"]["verdict"] == "RATCHET_PASS"
        assert shown["content_digest"] != report.content_digest
        params = {"expected_digest": shown["content_digest"]}
        matched = client.get(view_url, params={**params, "strict": "false"})
        assert matched.status_code == 200, matched.text
        assert matched.json()["content_digest"] == shown["content_digest"]
        assert client.get(view_url, params=params).status_code == 409
        # Sealing a snapshot returns the same digest, so the map stays valid beside it.
        sealed = client.post("/api/v1/scans/rat").json()
        assert sealed["content_digest"] == shown["content_digest"]


def test_mcp_hub_topology_readback_and_hub_narrowing(db_session: Session, tmp_path: Path) -> None:
    repo = write_hub_fixture(tmp_path / "repo")
    register_target(db_session, TargetProjectCreate(slug="hubmcp", name="Hub MCP", repo_path=str(repo)))
    out = handle_mcp_hub_topology(db_session, {"target": "hubmcp"})
    text = out["content"][0]["text"]
    assert "# Hub & Surface Map (convention" in text
    assert "`opens_peek` (center_peek) -> Parcel Claims: `ClaimDetailCard`" in text
    narrowed = handle_mcp_hub_topology(db_session, {"target": "hubmcp", "hub": "inbox", "format": "json"})
    assert '"id": "hub:inbox"' in narrowed["content"][0]["text"]
    assert '"id": "hub:shifts"' not in narrowed["content"][0]["text"].split('"surfaces"')[0]
    target = get_target_by_slug(db_session, "hubmcp")
    assert target is not None
    report = run_target_scan(db_session, target, strict_gate=True, persist_snapshot=False)
    assert f"`content_digest` `{report.content_digest}`" in text
    source_scan = json.loads(narrowed["content"][0]["text"])["scan"]
    assert source_scan["content_digest"] == report.content_digest
    assert source_scan["source_commit"] == report.source_commit
    with pytest.raises(ValueError, match="Unknown hub"):
        handle_mcp_hub_topology(db_session, {"target": "hubmcp", "hub": "nowhere"})
