"""Roll Wythe's solved Tier 3 -> Tier 2 -> Tier 1 lineage onto hubs and cross-hub surfaces."""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass, field

from app.schemas.atlas import AtlasEdge, AtlasNode, TruthAtlasReport
from wythe_plugin_hub_topology.model import AttributionScope

_DOOR_LINK_RE = re.compile(r"^\*->(?P<method>[A-Z]+) (?P<path>\S+)$")
_ROUTE_KEY_RE = re.compile(r"^[A-Z]+ /")
_UI_SUBKINDS = frozenset({"component", "page"})
MAX_REACH_NODES = 4000
MAX_MANIP_WALK = 25  # Tier 2 nodes per walk over whole-module evidence
MAX_HANDLER_WALK = 400  # Tier 2 nodes per endpoint over symbol links, which do not fan out as far

# One step out of a Tier 2 node: (`read` | `write` | `call`, target node, callee symbol).
Hop = tuple[str, str, str]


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
    # Subsets of the two sets above that no symbol link ties to this endpoint's own handler.
    module_read_table_ids: set[str] = field(default_factory=set)
    module_write_table_ids: set[str] = field(default_factory=set)
    entry_symbols: dict[str, set[str]] = field(default_factory=dict)  # route node -> symbols
    verified: bool = False

    @property
    def attribution_scope(self) -> AttributionScope:
        return "module" if self.module_read_table_ids or self.module_write_table_ids else "handler"


@dataclass
class _ManipNode:
    """Lineage steps out of one Tier 2 node, keyed by the function that takes them."""

    by_caller: dict[str, set[Hop]] = field(default_factory=dict)
    unscoped: set[Hop] = field(default_factory=set)  # no function recorded: module-level evidence

    def add(self, access: str, edge: AtlasEdge) -> None:
        for caller, callee in _symbol_pairs(edge) or [("*", "*")]:
            hop = (access, edge.target_id, callee)
            (self.unscoped if caller == "*" else self.by_caller.setdefault(caller, set())).add(hop)

    def imports(self) -> list[Hop]:
        """The modules this one links to, without naming a function there."""
        hops = self.unscoped.union(*self.by_caller.values())
        return sorted({(access, target, "") for access, target, _ in hops if access == "call"})


def _symbol_pairs(edge: AtlasEdge) -> list[tuple[str, str]]:
    links = (link.partition("->") for link in edge.symbol_links)
    return [(caller, callee) for caller, sep, callee in links if sep and caller and callee]


class LineageIndex:
    """Door catalog and display-tier reachability built once per report."""

    def __init__(self, report: TruthAtlasReport, node_hub: dict[str, str | None]) -> None:
        self.nodes: dict[str, AtlasNode] = {n.id: n for n in report.nodes}
        self.node_hub = node_hub
        self.doors: dict[str, Door] = {}
        self.node_doors: dict[str, set[str]] = {}
        self.disp_adj: dict[str, set[str]] = {}
        self._manip: dict[str, _ManipNode] = {}
        self._entries: dict[str, set[str]] = {}
        self._called: dict[str, set[str]] = {}
        self._module_hop_cache: dict[tuple[str, bool], list[Hop]] = {}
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
                if tgt.tier == "manipulate":
                    callees = {callee for _, callee in _symbol_pairs(e)}
                    self._called.setdefault(tgt.id, set()).update(callees - {"*"})
                if e.kind in ("reads_truth", "guards_truth"):
                    self._manip.setdefault(src.id, _ManipNode()).add("read", e)
                elif e.kind == "writes_truth":
                    self._manip.setdefault(src.id, _ManipNode()).add("write", e)
                elif tgt.tier == "manipulate" and e.verification != "declared":
                    self._manip.setdefault(src.id, _ManipNode()).add("call", e)
        for door in self.doors.values():
            self._attribute_tables(door)

    def _attribute_tables(self, door: Door) -> None:
        """Split a door's tables into handler-linked ones and module-level-only ones."""
        reads: set[str] = set()
        writes: set[str] = set()
        for route_id in sorted(door.route_node_ids):
            handler, module, helpers = self._walk_route(route_id, door.entry_symbols[route_id])
            door.manipulator_node_ids |= helpers
            if door.access == "write":
                writes |= handler["write"]
                door.module_write_table_ids |= module["write"]
                reads |= handler["read"]
                door.module_read_table_ids |= module["read"]
            else:
                own = handler["read"] or handler["write"]
                reads |= own
                door.module_read_table_ids |= module["read"] or (set() if own else module["write"])
        door.module_read_table_ids -= reads
        door.module_write_table_ids -= writes
        door.read_table_ids = reads | door.module_read_table_ids
        door.write_table_ids = writes | door.module_write_table_ids

    def _walk_route(
        self, route_id: str, entry: set[str]
    ) -> tuple[dict[str, set[str]], dict[str, set[str]], set[str]]:
        """Follow symbol links from one endpoint, as the surgical lineage cone does.

        Steps recorded for the endpoint's own functions are `handler` evidence. Steps of the
        visited modules as a whole (`_module_hops`), and everything behind them, are `module`
        evidence. An endpoint with no linked table falls back to every table its route module
        reaches; that walk has its own node budget, so a handler with many helpers cannot use it
        up. The third value holds the visited helper nodes.
        """
        handler: dict[str, set[str]] = {"read": set(), "write": set()}
        module: dict[str, set[str]] = {"read": set(), "write": set()}
        active: dict[str, set[str]] = {route_id: set(entry)}
        loose: list[Hop] = []
        queue = deque((route_id, sym) for sym in sorted(entry))
        while queue:
            node_id, sym = queue.popleft()
            node = self._manip.get(node_id)
            for hop in sorted(node.by_caller.get(sym, ())) if node else ():
                access, target, callee = hop
                if access != "call":
                    handler[access].add(target)
                elif callee == "*":
                    loose.append(hop)
                elif _enter(active, target, callee, MAX_HANDLER_WALK):
                    queue.append((target, callee))
        for node_id in active:
            loose.extend(self._module_hops(node_id, route_id))
            loose.extend(self._manip[node_id].imports() if node_id in self._manip else ())

        visited = set(active) | self._walk_module(loose, route_id, module)
        if not (handler["read"] or handler["write"]):
            visited |= self._walk_module([("call", route_id, "*")], route_id, module)
        return handler, module, visited - {route_id}

    def _walk_module(
        self, hops: list[Hop], route_id: str, module: dict[str, set[str]]
    ) -> set[str]:
        """Add every table behind `hops` to `module`; return the nodes visited on the way."""
        entered: dict[str, set[str]] = {}
        pending = deque(hops)
        while pending:
            access, target, callee = pending.popleft()
            if access != "call":
                module[access].add(target)
                continue
            own = self._module_hops(target, route_id)
            if not (callee or own) or "*" in entered.get(target, ()):
                continue
            if _enter(entered, target, callee, MAX_MANIP_WALK):
                node = self._manip.get(target)
                if node is None:
                    continue
                callers = node.by_caller if callee == "*" else (callee,)
                pending.extend(sorted({h for c in callers for h in node.by_caller.get(c, ())}))
                pending.extend(own)
                pending.extend(node.imports())
        return set(entered)

    def _module_hops(self, node_id: str, route_id: str) -> list[Hop]:
        """Steps that belong to a module as a whole rather than to one of its functions.

        This includes functions that no link calls, such as a dependency or a background task
        passed by reference: any endpoint whose code imports the module might run them. A step is
        left out only when links tie it to an endpoint (own file) or to a caller (helper module).
        """
        node = self._manip.get(node_id)
        if node is None:
            return []
        own_file = self.nodes[node_id].source_file == self.nodes[route_id].source_file
        if (node_id, own_file) not in self._module_hop_cache:
            known = (self._entries if own_file else self._called).get(node_id, set())
            claimed: set[Hop] = set()
            scoped: set[Hop] = set()
            for caller, hops in node.by_caller.items():
                scoped |= hops
                if caller in known or _ROUTE_KEY_RE.match(caller):
                    claimed |= hops
            self._module_hop_cache[(node_id, own_file)] = sorted(node.unscoped | (scoped - claimed))
        return self._module_hop_cache[(node_id, own_file)]

    def _add_door_edge(self, e: AtlasEdge, src: AtlasNode, tgt: AtlasNode) -> None:
        access = "read" if e.kind == "queries_endpoint" else "write"
        parsed = [m for m in (_DOOR_LINK_RE.match(link) for link in e.symbol_links) if m]
        pairs = [(m.group("method"), m.group("path")) for m in parsed] or [("CALL", tgt.label)]
        callees = {callee for _, callee in _symbol_pairs(e)} - {"*"}
        for method, path in pairs:
            door_id = f"door:{method} {path}"
            door = self.doors.get(door_id)
            if door is None:
                door = Door(door_id=door_id, method=method, path=path, access=access)
                self.doors[door_id] = door
            elif access == "write":
                door.access = "write"
            door.route_node_ids.add(tgt.id)
            symbols = {f"{method} {path}"} if parsed else callees
            door.entry_symbols.setdefault(tgt.id, set()).update(symbols)
            self._entries.setdefault(tgt.id, set()).update(symbols)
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


def _enter(active: dict[str, set[str]], node_id: str, symbol: str, limit: int) -> bool:
    """Record a symbol as reached; False when it already was or the node budget is spent."""
    if node_id not in active and len(active) >= limit:
        return False
    symbols = active.setdefault(node_id, set())
    if symbol in symbols:
        return False
    symbols.add(symbol)
    return True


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
        "attribution_scope": door.attribution_scope,
        "module_read_table_ids": sorted(door.module_read_table_ids),
        "module_write_table_ids": sorted(door.module_write_table_ids),
    }


def table_payloads(index: LineageIndex, used_door_ids: Iterable[str]) -> list[dict[str, object]]:
    reads: dict[str, set[str]] = {}
    writes: dict[str, set[str]] = {}
    module_only: dict[str, set[str]] = {}
    for door_id in used_door_ids:
        door = index.doors[door_id]
        for t in door.module_read_table_ids | door.module_write_table_ids:
            module_only.setdefault(t, set()).add(door_id)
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
                "module_scope_door_ids": sorted(module_only.get(table_id, set())),
            }
        )
    return out
