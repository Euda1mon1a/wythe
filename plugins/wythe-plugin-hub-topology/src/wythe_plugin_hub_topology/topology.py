"""Assemble the `wythe.hub-topology/v1` payload from a scan report and the repository."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from app.schemas.atlas import TruthAtlasReport
from wythe_plugin_hub_topology.conventions import (
    HubResolver,
    discover_convention_hubs,
    extract_nav_labels,
)
from wythe_plugin_hub_topology.manifest import load_hub_manifest
from wythe_plugin_hub_topology.model import SCHEMA_ID, HubDef, SurfaceHit
from wythe_plugin_hub_topology.rollup import LineageIndex, door_payload, table_payloads
from wythe_plugin_hub_topology.surfaces import SurfaceClassifier

TABLE_PRECISION_NOTE = (
    "Tables are attributed per route handler (`handler` scope) by following the scan's symbol "
    "links. A door marked `module` also lists tables known only for its whole route module or a "
    "helper module; static evidence does not show that this endpoint uses them."
)


def _select_hubs(repo_root: Path, report: TruthAtlasReport) -> tuple[list[HubDef], HubResolver, dict[str, Any], str]:
    display = [n for n in report.nodes if n.tier == "display"]
    display_files = sorted({n.source_file for n in display})
    page_files = sorted({n.source_file for n in display if n.subkind == "page"})
    manifest = load_hub_manifest(repo_root)
    conv_hubs, tree = discover_convention_hubs(page_files, display_files)
    if manifest.status == "loaded":
        hubs = list(manifest.hubs)
        source = "manifest"
        if manifest.include_conventions:
            known = {h.key for h in hubs}
            hubs.extend(h for h in conv_hubs if h.key not in known)
            source = "manifest+convention"
    else:
        hubs, source = conv_hubs, "convention"
    labels = extract_nav_labels(repo_root, display_files)
    for hub in hubs:
        if hub.origin == "manifest":
            continue
        for prefix in hub.route_prefixes:
            if prefix in labels:
                hub.name, topic = labels[prefix]
                hub.topic = hub.topic or topic
                break
    manifest_info: dict[str, Any] = {
        "path": manifest.path,
        "status": manifest.status,
        "errors": manifest.errors,
        "peek_containers": {
            "center": list(manifest.extra_center_containers),
            "side": list(manifest.extra_side_containers),
        },
    }
    return hubs, HubResolver(hubs, manifest.shared_globs, tree), manifest_info, source


def _graph_fallback_surfaces(index: LineageIndex) -> list[SurfaceHit]:
    """Without tree-sitter: cross-hub UI import edges become heuristic `embeds_view` rows."""
    hits: list[SurfaceHit] = []
    for src_id, targets in sorted(index.disp_adj.items()):
        src_hub = index.node_hub.get(src_id)
        if src_hub is None:
            continue
        for tgt_id in sorted(targets):
            tgt_hub = index.node_hub.get(tgt_id)
            tgt = index.nodes[tgt_id]
            if tgt_hub is None or tgt_hub == src_hub or tgt.subkind not in ("component", "page"):
                continue
            src = index.nodes[src_id]
            hits.append(SurfaceHit(
                kind="embeds_view", source_hub=src_hub, target_hub=tgt_hub,
                source_file=src.source_file, line=src.line, label=tgt.label,
                evidence=f"import edge `{src.label}` -> `{tgt.label}`", strength="heuristic",
                target_files=(tgt.source_file,),
            ))
    return hits


def build_hub_topology(
    repo_root: Path, report: TruthAtlasReport, params: Mapping[str, str] | None = None
) -> dict[str, Any]:
    """Compute hubs, cross-hub surfaces, Read/Write doors and table lineage (read-only)."""
    del params  # reserved; the view takes no parameters in schema v1
    hubs, resolver, manifest_info, source = _select_hubs(repo_root, report)
    hub_by_key = {h.key: h for h in hubs}
    node_hub = {
        n.id: resolver.hub_for_file(n.source_file) for n in report.nodes if n.tier == "display"
    }
    index = LineageIndex(report, node_hub)
    nodes_by_file: dict[str, list[str]] = {}
    for nid, node in index.nodes.items():
        if node.tier == "display":
            nodes_by_file.setdefault(node.source_file, []).append(nid)

    notes: list[str] = [TABLE_PRECISION_NOTE]
    classifier = SurfaceClassifier(
        repo_root,
        resolver,
        extra_center=tuple(manifest_info["peek_containers"]["center"]),
        extra_side=tuple(manifest_info["peek_containers"]["side"]),
    )
    if SurfaceClassifier.available():
        mode = "treesitter_cst"
        hits: list[SurfaceHit] = []
        for rel in sorted(nodes_by_file):
            hub_key = resolver.hub_for_file(rel)
            if hub_key is not None:
                hits.extend(classifier.classify_file(rel, hub_key))
        notes.extend(classifier.notes)
    else:
        mode = "import_graph"
        hits = _graph_fallback_surfaces(index)
        notes.append(
            "Tree-sitter grammars are not installed, so peeks and handoffs were not classified; "
            "cross-hub UI imports are shown as heuristic embedded views. Install `wythe[treesitter]`."
        )
    hits = [h for h in hits if h.target_hub in hub_by_key and h.source_hub in hub_by_key]

    surfaces = _group_surfaces(hits, index, hub_by_key, nodes_by_file)
    used_doors: set[str] = set()
    hub_rows: list[dict[str, Any]] = []
    findings_by_node: dict[str, list[bool]] = {}
    for f in report.findings:
        if f.node_id:
            findings_by_node.setdefault(f.node_id, []).append(f.blocks_gate)
    for hub in hubs:
        members = sorted(nid for nid, key in node_hub.items() if key == hub.key)
        own, borrowed = index.reach_doors(members, hub.key)
        used_doors |= own | set(borrowed)
        flags = [b for nid in members for b in findings_by_node.get(nid, [])]
        hub_doors = own | set(borrowed)
        hub_tables = {
            t
            for d in hub_doors
            for t in (*index.doors[d].read_table_ids, *index.doors[d].write_table_ids)
        }
        hub_rows.append({
            "id": hub.hub_id,
            "key": hub.key,
            "name": hub.name,
            "topic": hub.topic,
            "origin": hub.origin,
            "route_prefixes": hub.route_prefixes,
            "path_globs": hub.path_globs,
            "entry_node_ids": [nid for nid in members if index.nodes[nid].subkind == "page"],
            "member_node_ids": members,
            "door_ids": sorted(own),
            "borrowed_doors": [
                {"door_id": d, "from_hub_id": f"hub:{h}", "via_node_id": via}
                for d, (h, via) in sorted(borrowed.items())
            ],
            "table_ids": sorted(hub_tables),
            "outgoing_surface_ids": [s["id"] for s in surfaces if s["source_hub_id"] == hub.hub_id],
            "incoming_surface_ids": [s["id"] for s in surfaces if s["target_hub_id"] == hub.hub_id],
            "finding_counts": {"blocking": sum(flags), "warning": len(flags) - sum(flags)},
        })
    for s in surfaces:
        used_doors |= set(s["door_ids"])
    empty = [h["key"] for h in hub_rows if not h["member_node_ids"]]
    if empty:
        notes.append(f"Hubs with no scanned display files: {', '.join(empty[:12])}.")
    shared = sorted(nid for nid, key in node_hub.items() if key is None)
    kinds = [s["kind"] for s in surfaces]
    doors = [door_payload(index.doors[d]) for d in sorted(used_doors)]
    return {
        "schema": SCHEMA_ID,
        "source": source,
        "classifier": mode,
        "manifest": manifest_info,
        "hubs": hub_rows,
        "surfaces": surfaces,
        "doors": doors,
        "tables": table_payloads(index, used_doors),
        "shared_node_ids": shared,
        "notes": notes,
        "stats": {
            "hubs": len(hub_rows),
            "embeds_view": kinds.count("embeds_view"),
            "opens_peek": kinds.count("opens_peek"),
            "hands_off_to": kinds.count("hands_off_to"),
            "read_doors": sum(1 for d in doors if d["access"] == "read"),
            "write_doors": sum(1 for d in doors if d["access"] == "write"),
            "module_scope_doors": sum(1 for d in doors if d["attribution_scope"] == "module"),
            "shared_nodes": len(shared),
        },
    }


def _group_surfaces(
    hits: list[SurfaceHit],
    index: LineageIndex,
    hub_by_key: dict[str, HubDef],
    nodes_by_file: dict[str, list[str]],
) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str | None, str, str, str], dict[str, Any]] = {}
    for hit in sorted(hits, key=lambda h: (h.source_hub, h.target_hub, h.kind, h.label, h.source_file, h.line)):
        key = (hit.kind, hit.peek_style, hit.source_hub, hit.target_hub, hit.label)
        row = grouped.get(key)
        if row is None:
            style = f":{hit.peek_style}" if hit.peek_style else ""
            row = {
                "id": f"surface:{hit.source_hub}:{hit.kind}{style}:{hit.target_hub}:{hit.label}",
                "kind": hit.kind,
                "peek_style": hit.peek_style,
                "source_hub_id": f"hub:{hit.source_hub}",
                "target_hub_id": f"hub:{hit.target_hub}",
                "label": hit.label,
                "container": hit.container,
                "target_route": hit.target_route,
                "evidence_strength": hit.strength,
                "occurrences": [],
                "_target_files": set(),
            }
            grouped[key] = row
        row["_target_files"].update(hit.target_files)
        seen_at = {(o["source_file"], o["line"]) for o in row["occurrences"]}
        if (hit.source_file, hit.line) not in seen_at and len(row["occurrences"]) < 25:
            row["occurrences"].append({
                "source_file": hit.source_file,
                "line": hit.line,
                "evidence": hit.evidence,
                "source_node_ids": nodes_by_file.get(hit.source_file, []),
            })
    out: list[dict[str, Any]] = []
    for row in grouped.values():
        target_files = sorted(row.pop("_target_files"))
        target_hub = row["target_hub_id"].split(":", 1)[1]
        if row["kind"] == "hands_off_to":
            targets = [nid for nid, hub in index.node_hub.items() if hub == target_hub and index.nodes[nid].subkind == "page"]
            door_ids: list[str] = []
        else:
            targets = sorted(nid for f in target_files for nid in nodes_by_file.get(f, []))
            own, borrowed = index.reach_doors(targets, target_hub)
            door_ids = sorted(own | set(borrowed))
        tables = sorted({t for d in door_ids for t in (*index.doors[d].read_table_ids, *index.doors[d].write_table_ids)})
        row.update({
            "target_files": target_files,
            "target_node_ids": sorted(targets),
            "door_ids": door_ids,
            "table_ids": tables,
            "target_hub_name": hub_by_key[target_hub].name,
        })
        out.append(row)
    return out
