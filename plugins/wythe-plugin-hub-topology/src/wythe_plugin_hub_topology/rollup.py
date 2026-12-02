"""Roll Wythe's solved Tier 3 -> Tier 2 -> Tier 1 lineage onto hubs and cross-hub surfaces."""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass, field

from app.schemas.atlas import AtlasEdge, AtlasNode, TruthAtlasReport

_DOOR_LINK_RE = re.compile(r"^\*->(?P<method>[A-Z]+) (?P<path>\S+)$")
_UI_SUBKINDS = frozenset({"component", "page"})
MAX_REACH_NODES = 4000
MAX_MANIP_WALK = 25


@dataclass
class Door:
    door_id: str
    method: str
    path: str
    access: str  # read | write
    route_node_ids: set[str] = field(default_factory=set)
    caller_node_ids: set[str] = field(default_factory=set)
    manipulator_node_ids: set[str] = field(default_factory=set)
    read_table_ids: set[str] = field(default_factory=set)
    write_table_ids: set[str] = field(default_factory=set)
    verified: bool = False


class LineageIndex:
    """Door catalog and display-tier reachability built once per report."""

    def __init__(self, report: TruthAtlasReport, node_hub: dict[str, str | None]) -> None:
        self.nodes: dict[str, AtlasNode] = {n.id: n for n in report.nodes}
        self.node_hub = node_hub
        self.doors: dict[str, Door] = {}
        self.node_doors: dict[str, set[str]] = {}
        self.disp_adj: dict[str, set[str]] = {}
        manip_adj: dict[str, set[str]] = {}
        manip_reads: dict[str, set[str]] = {}
        manip_writes: dict[str, set[str]] = {}
        for e in report.edges:
            src, tgt = self.nodes.get(e.source_id), self.nodes.get(e.target_id)
            if src is None or tgt is None:
                continue
            if src.tier == "display" and tgt.tier == "display":
                self.disp_adj.setdefault(src.id, set()).add(tgt.id)
            elif src.tier == "display" and tgt.tier == "manipulate":
                if e.kind in ("queries_endpoint", "mutates_endpoint"):
                    self._add_door_edge(e, src, tgt)
            elif src.tier == "manipulate":
                if e.kind in ("reads_truth", "guards_truth"):
                    manip_reads.setdefault(src.id, set()).add(tgt.id)
                elif e.kind == "writes_truth":
                    manip_writes.setdefault(src.id, set()).add(tgt.id)
                elif tgt.tier == "manipulate" and e.verification != "declared":
                    manip_adj.setdefault(src.id, set()).add(tgt.id)
        for door in self.doors.values():
            for route_id in sorted(door.route_node_ids):
                svcs, reads, writes = _walk_manip(route_id, manip_adj, manip_reads, manip_writes)
                door.manipulator_node_ids |= svcs
                if door.access == "write":
                    door.write_table_ids |= writes
                    door.read_table_ids |= reads
                else:
                    door.read_table_ids |= reads or writes

    def _add_door_edge(self, e: AtlasEdge, src: AtlasNode, tgt: AtlasNode) -> None:
        access = "read" if e.kind == "queries_endpoint" else "write"
        parsed = [m for m in (_DOOR_LINK_RE.match(link) for link in e.symbol_links) if m]
        pairs = [(m.group("method"), m.group("path")) for m in parsed] or [("CALL", tgt.label)]
        for method, path in pairs:
            door_id = f"door:{method} {path}"
            door = self.doors.get(door_id)
            if door is None:
                door = Door(door_id=door_id, method=method, path=path, access=access)
                self.doors[door_id] = door
            elif access == "write":
                door.access = "write"
            door.route_node_ids.add(tgt.id)
            door.caller_node_ids.add(src.id)
            door.verified = door.verified or e.verification == "verified"
            self.node_doors.setdefault(src.id, set()).add(door_id)

    def reach_doors(
        self, origins: Iterable[str], home_hub: str | None
    ) -> tuple[set[str], dict[str, tuple[str, str]]]:
        """Doors reachable from `origins` without crossing into another hub's UI.

        Returns `(own_door_ids, borrowed)` where `borrowed[door_id] = (from_hub, via_node_id)`
        records doors reached through another hub's API client or hook module.
        """
        start = [o for o in origins if o in self.nodes]
        seen = set(start)
        queue = deque(start)
        own: set[str] = set()
        borrowed: dict[str, tuple[str, str]] = {}
        while queue:
            cur = queue.popleft()
            cur_hub = self.node_hub.get(cur)
            for door_id in self.node_doors.get(cur, ()):
                if cur_hub is not None and cur_hub != home_hub:
                    borrowed.setdefault(door_id, (cur_hub, cur))
                else:
                    own.add(door_id)
            for nxt in sorted(self.disp_adj.get(cur, ())):
                if nxt in seen or len(seen) >= MAX_REACH_NODES:
                    continue
                nxt_hub = self.node_hub.get(nxt)
                if (
                    nxt_hub is not None
                    and nxt_hub != home_hub
                    and self.nodes[nxt].subkind in _UI_SUBKINDS
                ):
                    continue  # another hub's UI: attributed to the surface, not to this hub
                seen.add(nxt)
                queue.append(nxt)
        for door_id in own:
            borrowed.pop(door_id, None)
        return own, borrowed


def _walk_manip(
    route_id: str,
    adj: dict[str, set[str]],
    reads: dict[str, set[str]],
    writes: dict[str, set[str]],
) -> tuple[set[str], set[str], set[str]]:
    """Mirror Wythe's chain walk: route module -> helpers (bounded) -> read/write tables."""
    visited: set[str] = set()
    r_tables: set[str] = set()
    w_tables: set[str] = set()
    seen = {route_id}
    queue = deque([route_id])
    while queue:
        cur = queue.popleft()
        if cur != route_id:
            visited.add(cur)
        r_tables |= reads.get(cur, set())
        w_tables |= writes.get(cur, set())
        for nxt in sorted(adj.get(cur, set())):
            if nxt not in seen and len(seen) < MAX_MANIP_WALK:
                seen.add(nxt)
                queue.append(nxt)
    return visited, r_tables, w_tables


def door_payload(door: Door) -> dict[str, object]:
    return {
        "id": door.door_id,
        "method": door.method,
        "path": door.path,
        "access": door.access,
        "verified": door.verified,
        "route_node_ids": sorted(door.route_node_ids),
        "manipulator_node_ids": sorted(door.manipulator_node_ids),
        "caller_node_ids": sorted(door.caller_node_ids),
        "read_table_ids": sorted(door.read_table_ids),
        "write_table_ids": sorted(door.write_table_ids),
    }


def table_payloads(index: LineageIndex, used_door_ids: Iterable[str]) -> list[dict[str, object]]:
    reads: dict[str, set[str]] = {}
    writes: dict[str, set[str]] = {}
    for door_id in used_door_ids:
        door = index.doors[door_id]
        for t in door.read_table_ids:
            reads.setdefault(t, set()).add(door_id)
        for t in door.write_table_ids:
            writes.setdefault(t, set()).add(door_id)
    out: list[dict[str, object]] = []
    for table_id in sorted(set(reads) | set(writes)):
        node = index.nodes.get(table_id)
        out.append(
            {
                "id": table_id,
                "label": node.label if node else table_id,
                "subkind": node.subkind if node else "table",
                "status": node.status if node else "clean",
                "read_by_door_ids": sorted(reads.get(table_id, set())),
                "written_by_door_ids": sorted(writes.get(table_id, set())),
            }
        )
    return out
