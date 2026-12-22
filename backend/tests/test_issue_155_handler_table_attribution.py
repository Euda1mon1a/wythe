"""Issue #155: hub map tables belong to route handlers, not to the file they share."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy.orm import Session

from app.schemas.atlas import AtlasEdge, AtlasNode, TargetProjectCreate
from app.services.governance_service import get_target_by_slug, register_target
from app.services.scanner_service import run_target_scan
from tests.hub_topology_fixture import write_hub_fixture
from wythe_plugin_hub_topology.plugin import _narrow, render_hub_topology_markdown
from wythe_plugin_hub_topology.rollup import LineageIndex, door_payload
from wythe_plugin_hub_topology.topology import build_hub_topology

CLAIMS = "door:GET /api/v1/claims"
APPROVE = "door:POST /api/v1/claims/{claim_id}/approve"
SHIFTS = "door:GET /api/v1/shifts"

MODELS = """from sqlalchemy import Column, Integer, String
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class ParcelClaim(Base):
    __tablename__ = "parcel_claims"
    id = Column(Integer, primary_key=True)
    status = Column(String, nullable=False)


class CourierShift(Base):
    __tablename__ = "courier_shifts"
    id = Column(Integer, primary_key=True)


class Depot(Base):
    __tablename__ = "depots"
    id = Column(Integer, primary_key=True)


class ClaimEvent(Base):
    __tablename__ = "claim_events"
    id = Column(Integer, primary_key=True)
"""
HEADER = "from fastapi import APIRouter, Depends\n{imports}\nrouter = APIRouter()\n\n"
OPEN_DEPOTS = "def open_depots(db):\n    return db.query(Depot).all()\n\n"
CLAIM_HANDLERS = """
@router.get("/api/v1/claims")
def list_claims(db):
    return open_depots(db), db.query(ParcelClaim).all()


@router.post("/api/v1/claims/{claim_id}/approve")
def approve_claim(claim_id: int, db):
    row = db.get(ParcelClaim, claim_id)
    row.status = "approved"
    db.add(ClaimEvent(id=claim_id))
    db.commit()
    return row

"""
SHIFT_HANDLER = """
@router.get("/api/v1/shifts")
def list_shifts(db):
    return open_depots(db), db.query(CourierShift).all()
"""

ALL_MODELS = "from app.models import ClaimEvent, CourierShift, Depot, ParcelClaim\n"
USE_HELPER = "from app.depots import open_depots\n"
HELPER_MODULE = "from app.models import Depot\n\n\n" + OPEN_DEPOTS
LAYOUTS = {
    "two_files": {
        "depots.py": HELPER_MODULE,
        "claims_routes.py": HEADER.format(
            imports="from app.models import ClaimEvent, ParcelClaim\n" + USE_HELPER
        )
        + CLAIM_HANDLERS,
        "shift_routes.py": HEADER.format(imports="from app.models import CourierShift\n" + USE_HELPER)
        + SHIFT_HANDLER,
    },
    "one_file": {
        "depots.py": HELPER_MODULE,
        "routes.py": HEADER.format(imports=ALL_MODELS + USE_HELPER) + CLAIM_HANDLERS + SHIFT_HANDLER,
    },
    "one_file_with_a_local_helper": {
        "routes.py": HEADER.format(imports=ALL_MODELS) + OPEN_DEPOTS + CLAIM_HANDLERS + SHIFT_HANDLER,
    },
}


def _topology(session: Session, tmp_path: Path, backend: dict[str, str]) -> dict[str, Any]:
    repo = write_hub_fixture(tmp_path / "repo", backend={"models.py": MODELS, **backend})
    register_target(session, TargetProjectCreate(slug="parcels", name="Parcels", repo_path=str(repo)))
    target = get_target_by_slug(session, "parcels")
    assert target is not None
    report = run_target_scan(session, target, strict_gate=True, persist_snapshot=False)
    return build_hub_topology(repo.resolve(), report)


def _doors(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {d["id"]: d for d in payload["doors"]}


@pytest.mark.parametrize("layout", LAYOUTS)
def test_handlers_keep_their_own_tables_in_any_file_layout(
    db_session: Session, tmp_path: Path, layout: str
) -> None:
    payload = _topology(db_session, tmp_path, LAYOUTS[layout])
    doors = _doors(payload)
    assert {k: (d["read_table_ids"], d["write_table_ids"]) for k, d in doors.items()} == {
        CLAIMS: (["t:depots", "t:parcel_claims"], []),
        APPROVE: (["t:parcel_claims"], ["t:claim_events", "t:parcel_claims"]),
        SHIFTS: (["t:courier_shifts", "t:depots"], []),
    }
    for door in doors.values():
        assert door["attribution_scope"] == "handler"
        assert door["module_read_table_ids"] == door["module_write_table_ids"] == []
    tables = {t["id"]: t for t in payload["tables"]}
    # The helper both GET handlers call keeps its table on both; the write stays on one.
    assert tables["t:depots"]["read_by_door_ids"] == [CLAIMS, SHIFTS]
    assert tables["t:claim_events"]["written_by_door_ids"] == [APPROVE]
    assert payload["stats"]["module_scope_doors"] == 0
    hubs = {h["key"]: h for h in payload["hubs"]}
    assert "t:claim_events" not in _own_tables(hubs["shifts"], doors)
    assert "module` scope" not in render_hub_topology_markdown(payload)


def _own_tables(hub: dict[str, Any], doors: dict[str, dict[str, Any]]) -> set[str]:
    return {
        t for d in hub["door_ids"] for t in (*doors[d]["read_table_ids"], *doors[d]["write_table_ids"])
    }


PLAIN_CLAIMS = """
@router.get("/api/v1/claims")
def list_claims(db):
    return db.query(ParcelClaim).all()

"""
MODULE_EVIDENCE = {
    "sql_in_a_module_constant": {
        "routes.py": HEADER.format(imports=ALL_MODELS)
        + 'SHIFT_SQL = "SELECT id FROM courier_shifts"\n'
        + PLAIN_CLAIMS
        + '\n@router.get("/api/v1/shifts")\ndef list_shifts(db):\n    return db.execute(SHIFT_SQL)\n',
    },
    "local_dependency_passed_by_reference": {
        "routes.py": HEADER.format(imports=ALL_MODELS)
        + "def load_shifts(db):\n    return db.query(CourierShift).all()\n\n"
        + PLAIN_CLAIMS
        + '\n@router.get("/api/v1/shifts")\ndef list_shifts(rows=Depends(load_shifts)):\n    return rows\n',
    },
    "imported_dependency_passed_by_reference": {
        "rota.py": "from app.models import CourierShift\n\n\n"
        "def load_shifts(db):\n    return db.query(CourierShift).all()\n",
        "routes.py": HEADER.format(imports=ALL_MODELS + "from app.rota import load_shifts\n")
        + PLAIN_CLAIMS
        + '\n@router.get("/api/v1/shifts")\ndef list_shifts(rows=Depends(load_shifts)):\n    return rows\n',
    },
    "reference_into_a_module_with_linked_calls": {
        "rota.py": "from app.models import CourierShift, ParcelClaim\n\n\n"
        "def load_shifts(db):\n    return db.query(CourierShift).all()\n\n\n"
        "def load_claims(db):\n    return db.query(ParcelClaim).all()\n",
        "routes.py": HEADER.format(imports="from app.rota import load_claims, load_shifts\n")
        + PLAIN_CLAIMS.replace("db.query(ParcelClaim).all()", "load_claims(db)")
        + '\n@router.get("/api/v1/shifts")\ndef list_shifts(rows=Depends(load_shifts)):\n    return rows\n',
    },
}


@pytest.mark.parametrize("case", MODULE_EVIDENCE)
def test_module_level_evidence_is_kept_and_labelled(
    db_session: Session, tmp_path: Path, case: str
) -> None:
    payload = _topology(db_session, tmp_path, MODULE_EVIDENCE[case])
    doors = _doors(payload)
    shifts = doors[SHIFTS]
    assert "t:courier_shifts" in shifts["read_table_ids"]
    # No table is linked to this handler, so all it lists is module-level evidence.
    assert shifts["read_table_ids"] == shifts["module_read_table_ids"]
    assert shifts["attribution_scope"] == "module"
    # The neighbour's own table stays distinguishable from the module-level one.
    claims = doors[CLAIMS]
    assert claims["read_table_ids"] == ["t:courier_shifts", "t:parcel_claims"]
    assert claims["module_read_table_ids"] == ["t:courier_shifts"]
    assert claims["attribution_scope"] == "module"
    tables = {t["id"]: t for t in payload["tables"]}
    assert tables["t:courier_shifts"]["module_scope_door_ids"] == [CLAIMS, SHIFTS]
    assert tables["t:parcel_claims"]["module_scope_door_ids"] == [SHIFTS]
    assert payload["stats"]["module_scope_doors"] == 2

    narrowed = _narrow(payload, "claims")
    text = render_hub_topology_markdown(narrowed)
    assert f"- `module` scope, not linked to this handler: `{CLAIMS}` -> `t:courier_shifts` (read)" in text
    assert "Doors with module-scope tables: 2" in text
    assert _doors(json.loads(json.dumps(narrowed)))[CLAIMS]["attribution_scope"] == "module"


def test_a_reference_to_a_table_the_neighbour_also_reads_is_not_dropped(
    db_session: Session, tmp_path: Path
) -> None:
    # The scan links `parcel_claims` to `list_claims` only; `load_claims` is never called by name.
    payload = _topology(db_session, tmp_path, {
        "routes.py": HEADER.format(imports=ALL_MODELS)
        + "def load_claims(db):\n    return db.query(ParcelClaim).all()\n\n"
        + PLAIN_CLAIMS
        + '\n@router.get("/api/v1/shifts")\ndef list_shifts(rows=Depends(load_claims)):\n    return rows\n',
    })
    doors = _doors(payload)
    assert doors[CLAIMS]["attribution_scope"] == "handler"
    assert doors[SHIFTS]["module_read_table_ids"] == ["t:parcel_claims"]
    assert doors[SHIFTS]["attribution_scope"] == "module"


def _node(node_id: str, tier: str, source: str) -> AtlasNode:
    subkind = {"display": "api_client", "manipulate": "service", "truth": "table"}[tier]
    return AtlasNode(id=node_id, tier=tier, subkind=subkind, label=node_id, source_file=source, summary="")


def _edge(source: str, target: str, kind: str, *links: str) -> AtlasEdge:
    return AtlasEdge(
        id=f"{source}->{target}:{kind}", source_id=source, target_id=target, kind=kind,
        verification="verified", evidence_note="", symbol_links=list(links),
    )


def _index(edges: list[AtlasEdge], files: dict[str, str] | None = None) -> LineageIndex:
    tiers = {"d": "display", "m": "manipulate", "t": "truth"}
    ids = {i for e in edges for i in (e.source_id, e.target_id)}
    nodes = [_node(i, tiers[i[0]], (files or {}).get(i, f"{i[2:]}.src")) for i in sorted(ids)]
    return LineageIndex(SimpleNamespace(nodes=nodes, edges=edges), {})  # type: ignore[arg-type]


def test_backends_without_symbol_links_keep_every_table_at_module_scope() -> None:
    index = _index([
        _edge("d:api", "m:routes", "queries_endpoint", "*->GET /items"),
        _edge("d:api", "m:routes", "mutates_endpoint", "*->POST /items"),
        _edge("m:routes", "m:store", "calls_helper"),
        _edge("m:store", "t:items", "reads_truth"),
        _edge("m:store", "t:ledger", "writes_truth"),
    ])
    read, write = (door_payload(index.doors[d]) for d in ("door:GET /items", "door:POST /items"))
    assert read["read_table_ids"] == read["module_read_table_ids"] == ["t:items"]
    assert write["write_table_ids"] == write["module_write_table_ids"] == ["t:ledger"]
    assert write["read_table_ids"] == write["module_read_table_ids"] == ["t:items"]
    assert read["attribution_scope"] == write["attribution_scope"] == "module"
    assert read["manipulator_node_ids"] == ["m:store"]


def test_scope_is_kept_per_access_and_across_helper_modules() -> None:
    index = _index([
        _edge("d:api", "m:routes", "mutates_endpoint", "*->POST /items", "*->POST /couriers"),
        _edge("m:routes", "m:store", "calls_helper",
              "add_item->save_item", "POST /items->save_item",
              "add_courier->save_courier", "POST /couriers->save_courier"),
        _edge("m:store", "m:routes", "calls_helper", "save_item->add_item"),  # a cycle
        _edge("m:store", "t:items", "reads_truth", "save_item->*"),
        _edge("m:store", "t:items", "writes_truth", "*->*"),
        _edge("m:store", "t:couriers", "writes_truth", "save_courier->*"),
        _edge("m:nightly", "m:store", "calls_helper", "main->purge"),
        _edge("m:store", "t:archive", "writes_truth", "purge->*", "_move->*"),
    ])
    item = door_payload(index.doors["door:POST /items"])
    assert item["read_table_ids"] == ["t:items"] and item["module_read_table_ids"] == []
    assert item["write_table_ids"] == item["module_write_table_ids"] == ["t:items"]
    courier = door_payload(index.doors["door:POST /couriers"])
    assert courier["write_table_ids"] == ["t:couriers", "t:items"]
    assert courier["module_write_table_ids"] == ["t:items"]
    # Only the nightly job calls `purge`, so neither endpoint lists its table.
    assert all("t:archive" not in d["write_table_ids"] for d in (item, courier))


def test_non_http_doors_start_from_the_symbol_the_client_calls() -> None:
    index = _index([
        _edge("d:api", "m:commands", "queries_endpoint", "*->list_items"),
        _edge("d:cli", "m:commands", "queries_endpoint"),
        _edge("m:commands", "t:items", "reads_truth", "list_items->*"),
        _edge("m:commands", "t:couriers", "reads_truth", "list_couriers->*"),
    ])
    door = door_payload(index.doors["door:CALL m:commands"])
    assert door["read_table_ids"] == ["t:couriers", "t:items"]
    assert door["module_read_table_ids"] == ["t:couriers"]


def test_functions_nothing_calls_stay_visible_at_module_scope() -> None:
    # `declared` means no direct call was found: dead code, or a function passed by reference.
    unproven = _edge("m:rota", "t:archive", "reads_truth", "old_report->*")
    unproven.verification = "declared"
    index = _index([
        _edge("d:api", "m:routes", "queries_endpoint", "*->GET /items", "*->GET /ping"),
        _edge("m:routes", "m:store", "calls_helper", "GET /items->load_items"),
        _edge("m:store", "m:rota", "calls_helper", "load_items->load_rota"),
        _edge("m:store", "t:items", "reads_truth", "load_items->*"),
        _edge("m:rota", "t:couriers", "reads_truth", "load_rota->*"),
        unproven,
    ])
    items = door_payload(index.doors["door:GET /items"])
    assert items["read_table_ids"] == ["t:archive", "t:couriers", "t:items"]
    assert items["module_read_table_ids"] == ["t:archive"]
    # Nothing is linked to this endpoint, so the route module's tables stay visible and labelled.
    ping = door_payload(index.doors["door:GET /ping"])
    assert ping["read_table_ids"] == ping["module_read_table_ids"] == items["read_table_ids"]
    assert ping["attribution_scope"] == "module"


def test_an_endpoint_with_many_helpers_does_not_lose_tables() -> None:
    parts = [f"part{i:02d}" for i in range(40)]
    index = _index([
        _edge("d:api", "m:routes", "queries_endpoint", "*->GET /items", "*->GET /parts", "*->GET /report"),
        _edge("m:routes", "m:registry", "calls_helper", "GET /parts->list_parts"),
        _edge("m:routes", "m:report", "calls_helper", "GET /report->build"),
        _edge("m:routes", "m:store", "calls_helper", "GET /items->load_items"),
        _edge("m:store", "t:items", "reads_truth", "load_items->*"),
        *(_edge("m:registry", f"m:{p}", "calls_helper", "list_parts->name") for p in parts),
        *(_edge(f"m:{p}", f"m:lib_{p}", "calls_helper") for p in parts),  # module-level calls
        *(_edge("m:report", f"m:{p}_rows", "calls_helper", "build->rows") for p in parts),
        *(_edge(f"m:{p}_rows", f"t:{p}", "reads_truth", "rows->*") for p in parts),
    ])
    # No table is linked to this handler. Its 40 helpers must not crowd out the module fallback.
    listed = door_payload(index.doors["door:GET /parts"])
    assert "t:items" in listed["read_table_ids"]
    assert listed["read_table_ids"] == listed["module_read_table_ids"]
    assert listed["attribution_scope"] == "module"
    # Symbol links are followed past the budget of the module-level walk.
    report = door_payload(index.doors["door:GET /report"])
    assert report["read_table_ids"] == [f"t:{p}" for p in parts]
    assert report["attribution_scope"] == "handler"
