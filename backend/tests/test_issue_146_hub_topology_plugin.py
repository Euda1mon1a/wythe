"""`wythe-plugin-hub-topology` extraction: hubs, surfaces, doors and table lineage (#146)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.orm import Session

from app.schemas.atlas import TargetProjectCreate
from app.services.governance_service import get_target_by_slug, register_target
from app.services.scanner_service import run_target_scan
from tests.hub_topology_fixture import write_hub_fixture
from wythe_plugin_hub_topology.conventions import (
    build_route_tree,
    discover_convention_hubs,
    normalize_route,
)
from wythe_plugin_hub_topology.topology import build_hub_topology


def _scan_topology(db_session: Session, repo: Path, slug: str = "hubs") -> dict[str, Any]:
    register_target(
        db_session,
        TargetProjectCreate(slug=slug, name="Hub fixture", repo_path=str(repo)),
    )
    target = get_target_by_slug(db_session, slug)
    assert target is not None
    report = run_target_scan(db_session, target, strict_gate=True, persist_snapshot=False)
    return build_hub_topology(repo.resolve(), report)


def _surface(payload: dict[str, Any], kind: str, src: str, dst: str, label: str) -> dict[str, Any]:
    hits = [
        s
        for s in payload["surfaces"]
        if s["kind"] == kind
        and s["source_hub_id"] == f"hub:{src}"
        and s["target_hub_id"] == f"hub:{dst}"
        and s["label"] == label
    ]
    assert hits, f"missing {kind} {src}->{dst} {label}: {[s['id'] for s in payload['surfaces']]}"
    return hits[0]


def test_zero_config_hubs_surfaces_and_lineage(db_session: Session, tmp_path: Path) -> None:
    payload = _scan_topology(db_session, write_hub_fixture(tmp_path / "repo"))
    assert payload["schema"] == "wythe.hub-topology/v1"
    assert payload["source"] == "convention"
    assert payload["classifier"] == "treesitter_cst"
    hubs = {h["key"]: h for h in payload["hubs"]}
    assert set(hubs) == {"inbox", "claims", "shifts"}
    # Navigation topic maps name convention hubs; `features/shift` joins the `/shifts` hub.
    assert hubs["claims"]["name"] == "Parcel Claims"
    assert hubs["claims"]["topic"] == "Dispatch"
    assert any(g.endswith("features/shift/**") for g in hubs["shifts"]["path_globs"])
    # Hub collapse: helper components and API clients roll into their hub.
    assert "d:api_client:features.claims.api" in hubs["claims"]["member_node_ids"]
    assert "d:component:components.ui.Dialog" in payload["shared_node_ids"]

    embed = _surface(payload, "embeds_view", "inbox", "claims", "ClaimReviewQueue")
    assert embed["peek_style"] is None and embed["evidence_strength"] == "ast_exact"
    assert set(embed["door_ids"]) == {"door:GET /api/v1/claims", "door:POST /api/v1/claims/{claim_id}/approve"}
    assert embed["table_ids"] == ["t:parcel_claims"]

    center = _surface(payload, "opens_peek", "shifts", "claims", "ClaimDetailCard")
    side = next(
        s for s in payload["surfaces"]
        if s["label"] == "ClaimDetailCard" and s["peek_style"] == "side_peek"
    )
    assert center["peek_style"] == "center_peek" and center["container"] == "Dialog"
    assert side["container"] == "Drawer"
    # Barrel import `@/features/claims` resolves through `index.ts` to the component node.
    assert center["target_node_ids"] == ["d:component:features.claims.ClaimDetailCard"]

    own_named = _surface(payload, "opens_peek", "inbox", "claims", "ClaimHistoryDrawer")
    assert own_named["peek_style"] == "side_peek"
    role_dialog = _surface(payload, "opens_peek", "claims", "shifts", "CourierPanel")
    assert role_dialog["peek_style"] == "center_peek"
    assert any("openDialog(CourierPanel)" == o["evidence"] for o in role_dialog["occurrences"])

    link = _surface(payload, "hands_off_to", "inbox", "shifts", "/shifts")
    assert link["door_ids"] == [] and link["target_node_ids"] == ["d:page:app.shifts.page"]
    builder = _surface(payload, "hands_off_to", "shifts", "claims", "claimsHref()")
    assert builder["occurrences"][0]["source_file"] == "frontend/src/app/shifts/page.tsx"

    # Comments, string literals and `array.push('/claims')` never become surfaces.
    inbox_out = [s for s in payload["surfaces"] if s["source_hub_id"] == "hub:inbox"]
    assert {s["label"] for s in inbox_out} == {"ClaimReviewQueue", "ClaimHistoryDrawer", "/shifts"}

    doors = {d["id"]: d for d in payload["doors"]}
    assert doors["door:GET /api/v1/claims"]["access"] == "read"
    write = doors["door:POST /api/v1/claims/{claim_id}/approve"]
    assert write["access"] == "write" and write["write_table_ids"] == ["t:parcel_claims"]
    assert hubs["shifts"]["door_ids"] == ["door:GET /api/v1/shifts"]
    # `claimsHref` imports the claims API client module, so its doors are borrowed, not owned.
    assert {b["from_hub_id"] for b in hubs["shifts"]["borrowed_doors"]} == {"hub:claims"}
    tables = {t["id"]: t for t in payload["tables"]}
    assert tables["t:parcel_claims"]["written_by_door_ids"] == [
        "door:POST /api/v1/claims/{claim_id}/approve"
    ]
    assert payload["stats"]["opens_peek"] == 4 and payload["stats"]["hands_off_to"] == 2


_MANIFEST = """version: 1
hubs:
  - key: dispatch
    name: Dispatch Desk
    topic: Operations
    routes: ["/inbox"]
  - key: claims
    routes: ["/claims"]
    paths: ["frontend/src/features/claims/**"]
  - key: couriers
    name: Couriers
    routes: ["/shifts"]
    paths: ["frontend/src/features/shift/**"]
shared: ["frontend/src/components/**"]
peek_containers:
  center: ["Lightbox"]
"""


def test_manifest_overrides_names_and_routes(db_session: Session, tmp_path: Path) -> None:
    payload = _scan_topology(db_session, write_hub_fixture(tmp_path / "repo", manifest=_MANIFEST))
    assert payload["source"] == "manifest"
    assert payload["manifest"]["status"] == "loaded"
    assert payload["manifest"]["peek_containers"]["center"] == ["Lightbox"]
    hubs = {h["key"]: h for h in payload["hubs"]}
    assert [h["key"] for h in payload["hubs"]] == ["dispatch", "claims", "couriers"]
    assert hubs["dispatch"]["name"] == "Dispatch Desk" and hubs["dispatch"]["origin"] == "manifest"
    assert "d:page:app.inbox.page" in hubs["dispatch"]["member_node_ids"]
    _surface(payload, "hands_off_to", "dispatch", "couriers", "/shifts")
    _surface(payload, "opens_peek", "couriers", "claims", "ClaimDetailCard")


def test_invalid_manifest_falls_back_with_visible_errors(db_session: Session, tmp_path: Path) -> None:
    payload = _scan_topology(db_session, write_hub_fixture(tmp_path / "repo", manifest="hubs: nope\n"))
    assert payload["manifest"]["status"] == "invalid"
    assert any("non-empty list" in e for e in payload["manifest"]["errors"])
    assert payload["source"] == "convention" and payload["hubs"]


def test_manifest_symlink_outside_repo_is_rejected(db_session: Session, tmp_path: Path) -> None:
    outside = tmp_path / "outside.yaml"
    outside.write_text(_MANIFEST, encoding="utf-8")
    repo = write_hub_fixture(tmp_path / "repo")
    (repo / ".wythe").mkdir(exist_ok=True)
    (repo / ".wythe" / "hubs.yaml").symlink_to(outside)
    payload = _scan_topology(db_session, repo)
    assert payload["manifest"]["status"] == "invalid"
    assert payload["source"] == "convention"


def test_import_graph_fallback_without_treesitter(
    db_session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = write_hub_fixture(tmp_path / "repo")
    monkeypatch.setenv("WYTHE_DISABLE_TREESITTER", "1")
    payload = _scan_topology(db_session, repo)
    assert payload["classifier"] == "import_graph"
    assert {s["kind"] for s in payload["surfaces"]} == {"embeds_view"}
    assert all(s["evidence_strength"] == "heuristic" for s in payload["surfaces"])
    assert any("wythe[treesitter]" in n for n in payload["notes"])


def test_route_conventions_groups_dynamic_and_pages_router() -> None:
    pages = [
        "web/src/app/(dash)/[org]/reports/page.tsx",
        "web/src/app/page.tsx",
        "site/pages/billing/index.tsx",
        "site/pages/_app.tsx",
    ]
    hubs, tree = discover_convention_hubs(pages, pages)
    by_key = {h.key: h for h in hubs}
    assert by_key["reports"].route_prefixes == ["/[org]/reports"]
    assert by_key["home"].route_prefixes == ["/"]
    assert by_key["billing"].origin == "next_pages_router"
    assert "_app" not in by_key
    assert tree.route_for_file("web/src/app/layout.tsx") is None
    assert tree.route_for_file("web/src/app/(dash)/[org]/reports/_parts/Chart.tsx") == "/[org]/reports"
    assert build_route_tree(pages).roots
    assert normalize_route("/api/v1/claims") is None
    assert normalize_route("//cdn.example.invalid/x") is None
    assert normalize_route("/claims/${id}?tab=1") == "/claims/[param]"


def test_untrusted_manifest_globs_and_barrels_stay_bounded() -> None:
    import time

    from wythe_plugin_hub_topology.manifest import _clean_glob, glob_match
    from wythe_plugin_hub_topology.surfaces import _BARREL_NAMED_RE, _clause_exports

    errors: list[str] = []
    assert _clean_glob("**/**/**/**/**/**/x/**", "paths", errors) == "**/x/**"
    assert _clean_glob("a/*b*c*d*e*f*g*h*i*j", "paths", errors) is None
    assert _clean_glob("../outside/**", "paths", errors) is None
    assert len(errors) == 2
    started = time.perf_counter()
    assert not glob_match("a/" * 5000 + "y", "**/x/**")
    # In-segment wildcard runs must not backtrack catastrophically on long hostile names.
    assert not glob_match("a" * 1000, "**a**a**a**a**b")
    assert not glob_match("/".join(["a"] * 500), "**/a/**/a/**/a/**/b")
    assert glob_match("frontend/src/features/claims/api.ts", "frontend/src/features/claims/**")
    assert not glob_match("frontend/src/features/claimsx/api.ts", "frontend/src/features/claims/**")
    assert glob_match("x/m/n/y", "x/**/y") and not glob_match("a/b/c/d.tsx", "a/*/d.tsx")
    hostile = "export {" + " name" * 100_000
    assert list(_BARREL_NAMED_RE.finditer(hostile)) == []
    assert time.perf_counter() - started < 1.0
    match = next(_BARREL_NAMED_RE.finditer("export { Foo as Bar, ClaimDetailCard } from './Card';"))
    assert match.group("spec") == "./Card"
    assert _clause_exports(match.group("clause"), "ClaimDetailCard")
    assert _clause_exports(match.group("clause"), "Bar")
    assert not _clause_exports(match.group("clause"), "Claim")
