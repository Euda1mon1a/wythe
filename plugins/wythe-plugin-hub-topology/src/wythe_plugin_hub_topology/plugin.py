"""Wythe entry-point registration for `wythe-plugin-hub-topology` (#146)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from app.adapters.plugin_registry import PluginMcpToolSpec, PluginViewSpec, WythePluginSpec
from app.schemas.atlas import TruthAtlasReport
from wythe_plugin_hub_topology import __version__
from wythe_plugin_hub_topology.model import SCHEMA_ID, VIEW_KEY
from wythe_plugin_hub_topology.topology import build_hub_topology

MAX_MCP_ROWS = 40
MAX_MODULE_SCOPE_ROWS = 8

MCP_HUB_TOPOLOGY_DEFINITION: Final[dict[str, Any]] = {
    "name": "wythe_hub_topology",
    "description": (
        "Read the human-oriented Hub & Surface Map for a target: hubs (workspaces), cross-hub "
        "Embedded Views, Peeks (center/side) and Contextual Handoffs, with each hub's Read/Write "
        "API doors and Tier-1 tables. A door's `attribution_scope` is `handler` when every table "
        "is linked to that endpoint's own handler, or `module` when some (listed separately) are "
        "known only for the whole module. Hub and surface ids returned here are valid "
        "`wythe_focus_camera(active_tab='hubs', hub_focus_id=...)` arguments."
    ),
    "annotations": {
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
    "inputSchema": {
        "type": "object",
        "properties": {
            "target": {
                "type": "string",
                "description": "Optional registered target slug or repository path.",
            },
            "hub": {
                "type": "string",
                "description": "Optional hub key or id (`requests` / `hub:requests`) to narrow the answer.",
            },
            "format": {
                "type": "string",
                "enum": ["markdown", "json"],
                "description": "`markdown` (default) summary, or the full JSON payload.",
            },
        },
        "additionalProperties": False,
    },
}


def hub_topology_view(
    repo_root: Path, report: TruthAtlasReport, params: Mapping[str, str]
) -> dict[str, Any]:
    return build_hub_topology(repo_root, report, params)


def _narrow(payload: dict[str, Any], hub: str) -> dict[str, Any]:
    hub_id = hub if hub.startswith("hub:") else f"hub:{hub}"
    rows = [h for h in payload["hubs"] if h["id"] == hub_id]
    if not rows:
        known = ", ".join(h["key"] for h in payload["hubs"][:20])
        raise ValueError(f"Unknown hub `{hub}`. Known hubs: {known or 'none'}.")
    row = rows[0]
    surface_ids = set(row["outgoing_surface_ids"]) | set(row["incoming_surface_ids"])
    surfaces = [s for s in payload["surfaces"] if s["id"] in surface_ids]
    door_ids = set(row["door_ids"]) | {b["door_id"] for b in row["borrowed_doors"]}
    for s in surfaces:
        if s["source_hub_id"] == hub_id:
            door_ids |= set(s["door_ids"])
    doors = [d for d in payload["doors"] if d["id"] in door_ids]
    table_ids = {t for d in doors for t in (*d["read_table_ids"], *d["write_table_ids"])}
    return {
        **payload,
        "hubs": rows,
        "surfaces": surfaces,
        "doors": doors,
        "tables": [t for t in payload["tables"] if t["id"] in table_ids],
    }


def _module_tables(door: dict[str, Any]) -> str:
    rows = [("read", t) for t in door["module_read_table_ids"]]
    rows += [("write", t) for t in door["module_write_table_ids"]]
    more = f" (+{len(rows) - 8} more)" if len(rows) > 8 else ""
    return ", ".join(f"`{t}` ({access})" for access, t in rows[:8]) + more


def render_hub_topology_markdown(payload: dict[str, Any]) -> str:
    stats = payload["stats"]
    lines = [
        f"# Hub & Surface Map ({payload['source']}, classifier `{payload['classifier']}`)",
        (f"- Whole map: {stats['hubs']} hubs | Embedded views: {stats['embeds_view']} | Peeks: "
        f"{stats['opens_peek']} | Handoffs: {stats['hands_off_to']} | Read doors: "
        f"{stats['read_doors']} | Write doors: {stats['write_doors']} | Doors with module-scope "
        f"tables: {stats['module_scope_doors']}"),
    ]
    if payload["manifest"]["status"] == "invalid":
        lines.append(f"- Manifest `{payload['manifest']['path']}` invalid: {'; '.join(payload['manifest']['errors'][:3])}")
    doors = {d["id"]: d for d in payload["doors"]}
    for hub in payload["hubs"][:MAX_MCP_ROWS]:
        routes = ", ".join(f"`{r}`" for r in hub["route_prefixes"]) or "no route"
        reads = sum(1 for d in hub["door_ids"] if doors.get(d, {}).get("access") == "read")
        writes = len(hub["door_ids"]) - reads
        lines.append(
            f"\n## `{hub['id']}` {hub['name']} ({routes})\n"
            f"- Own doors: {reads} read / {writes} write; borrowed: {len(hub['borrowed_doors'])}; "
            f"tables: {', '.join(f'`{t}`' for t in hub['table_ids'][:8]) or 'none'}"
        )
        hub_doors = {*hub["door_ids"], *(b["door_id"] for b in hub["borrowed_doors"])}
        loose = [d for d in payload["doors"] if d["id"] in hub_doors and d["attribution_scope"] == "module"]
        for d in loose[:MAX_MODULE_SCOPE_ROWS]:
            lines.append(f"- `module` scope, not linked to this handler: `{d['id']}` -> {_module_tables(d)}")
        if len(loose) > MAX_MODULE_SCOPE_ROWS:
            lines.append(f"- {len(loose) - MAX_MODULE_SCOPE_ROWS} more doors with module-scope tables (use `format=json`)")
        for sid in hub["outgoing_surface_ids"][:MAX_MCP_ROWS]:
            s = next(x for x in payload["surfaces"] if x["id"] == sid)
            style = f" ({s['peek_style']})" if s["peek_style"] else ""
            occ = s["occurrences"][0]
            lines.append(
                f"- `{s['kind']}`{style} -> {s['target_hub_name']}: `{s['label']}` at "
                f"`{occ['source_file']}:{occ['line']}` [{s['evidence_strength']}] (`{sid}`)"
            )
    lines.extend(f"\n> {note}" for note in payload["notes"][:4])
    return "\n".join(lines)


def handle_mcp_hub_topology(session: Any, args: dict[str, Any]) -> dict[str, Any]:
    from app.services.investigation_service import get_or_run_cached_scan
    from app.services.mcp_service import _resolve_target_for_mcp

    target = _resolve_target_for_mcp(session, args.get("target"))
    report = get_or_run_cached_scan(session, target, strict_gate=True)
    payload = build_hub_topology(Path(target.repo_path).resolve(), report)
    hub = str(args.get("hub") or "").strip()
    if hub:
        payload = _narrow(payload, hub)
    # The same scan identity `GET .../views/hub-topology` returns beside its payload (#156).
    scan = {
        "content_digest": report.content_digest,
        "source_commit": report.source_commit,
        "observed_at": report.observed_at.isoformat(),
        "worktree_dirty": report.worktree_dirty,
    }
    if str(args.get("format") or "markdown") == "json":
        text = json.dumps({**payload, "scan": scan}, indent=2)
    else:
        text = (
            f"{render_hub_topology_markdown(payload)}\n\n"
            f"Source scan: `content_digest` `{scan['content_digest']}`, commit "
            f"`{scan['source_commit']}`, observed {scan['observed_at']}."
        )
    return {"content": [{"type": "text", "text": text}], "isError": False}


PLUGIN_SPEC = WythePluginSpec(
    name="hub-topology",
    kind="post_scan_check",
    origin="entry_point",
    version=__version__,
    description=(
        "Hub & Surface Map: rolls display symbols into hubs and classifies cross-hub Embedded "
        "Views, Peeks and Handoffs with Read/Write API doors and table lineage (#146)."
    ),
    enabled_by_default=True,
    mcp_tools=(
        PluginMcpToolSpec(
            name="wythe_hub_topology",
            definition=MCP_HUB_TOPOLOGY_DEFINITION,
            handler=handle_mcp_hub_topology,
        ),
    ),
    views=(
        PluginViewSpec(
            key=VIEW_KEY,
            title="Hub & Surface Map",
            handler=hub_topology_view,
            description="Hubs, Embedded Views, Peeks, Handoffs and rolled-up Read/Write lineage.",
            schema_id=SCHEMA_ID,
        ),
    ),
    interaction_capabilities=(
        "structured_evidence",
        "provenance",
        "stable_references",
        "mcp_tools",
        "structured_views",
    ),
    evidence_source_kinds=("source_static",),
)

WYTHE_PLUGIN = PLUGIN_SPEC


def register_wythe_plugin() -> WythePluginSpec:
    return PLUGIN_SPEC
