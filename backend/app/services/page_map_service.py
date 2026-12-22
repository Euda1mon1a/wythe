"""Map each frontend page to the backend routes it calls.

The map is built from what happened to every frontend call, with the entry pages the display adapter
found for it. End-to-end chains are capped for the viewer, so they cannot answer this question.
CLI, API and MCP all present the map built here.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from app.adapters.base import DisplayExtractionResult, FrontendHttpCall, RouteDescriptor
from app.adapters.plugin_registry import display_safe_text
from app.schemas.atlas import (
    AtlasNode,
    PageBackendRoute,
    PageCallSite,
    PageRouteEntry,
    PageRouteInventory,
    PageRouteMap,
    PageRouteTotals,
    PageUnresolvedCall,
    TruthAtlasReport,
    UnresolvedCallReason,
)

_REASON_TEXT: dict[UnresolvedCallReason, str] = {
    "unreadable_path": "path cannot be read from the source",
    "passed_to_wrapper": "path is handed to a helper that makes the request",
    "runtime_path": "path is built at runtime",
    "runtime_method": "HTTP method is chosen at runtime",
    "no_matching_route": "no backend route matches",
    "backend_not_covered": "backend scan is incomplete",
    "served_by_frontend": "served by the frontend's own route handler",
}


class PageNotFoundError(ValueError):
    """The requested page is not in the map."""


@dataclass(frozen=True)
class CallOutcome:
    """What the cross-tier solver decided about one frontend call."""

    call: FrontendHttpCall
    routes: tuple[RouteDescriptor, ...] = ()
    is_read: bool = True
    # Set when `routes` is empty.
    reason: UnresolvedCallReason | None = None
    candidates: tuple[RouteDescriptor, ...] = ()


def build_page_route_inventory(
    disp: DisplayExtractionResult, outcomes: Iterable[CallOutcome]
) -> PageRouteInventory:
    """Group every call outcome by the entry pages that reach the call."""
    nodes = {n.id: n for n in disp.nodes}
    entries = {n.id: _new_entry(n) for n in disp.nodes if n.subkind == "page"}
    routes: dict[str, dict[tuple[str, str, str], PageBackendRoute]] = {}
    unreached: list[PageUnresolvedCall] = []
    pages_importing = _file_level_entry_finder(disp, nodes)

    def entry_ids(caller_node_id: str, known: tuple[str, ...]) -> tuple[str, ...]:
        return known if disp.entry_pages_known else pages_importing(caller_node_id)

    def entry(node_id: str) -> PageRouteEntry:
        return entries.setdefault(node_id, _new_entry(nodes[node_id]))

    def add_unresolved(unresolved: PageUnresolvedCall, reached_from: tuple[str, ...]) -> None:
        for node_id in reached_from:
            entry(node_id).unresolved_calls.append(unresolved)
        if not reached_from:
            unreached.append(unresolved)

    for outcome in outcomes:
        call = outcome.call
        reached_from = entry_ids(call.caller_node_id, call.entry_node_ids)
        site = PageCallSite(
            source_file=call.source_file, line=call.line, caller_symbol=call.caller_symbol
        )
        if outcome.reason is not None:
            add_unresolved(
                PageUnresolvedCall(
                    **site.model_dump(),
                    http_method=call.http_method,
                    path_expression=call.raw_path,
                    reason=outcome.reason,
                    candidate_routes=[f"{r.http_method} {r.full_path}" for r in outcome.candidates],
                ),
                reached_from,
            )
            continue
        for route in outcome.routes:
            key = (route.full_path, route.http_method, route.node_id)
            for node_id in reached_from:
                entry(node_id)
                found = routes.setdefault(node_id, {}).setdefault(
                    key,
                    PageBackendRoute(
                        http_method=route.http_method,
                        route_path=route.full_path,
                        route_node_id=route.node_id,
                        operation="read",
                        call_sites=[],
                    ),
                )
                if not outcome.is_read:
                    found.operation = "write"
                if site not in found.call_sites:
                    found.call_sites.append(site)

    for hidden in disp.unresolved_calls or ():
        add_unresolved(
            PageUnresolvedCall(
                source_file=hidden.source_file,
                line=hidden.line,
                caller_symbol=hidden.caller_symbol,
                http_method=hidden.http_method,
                path_expression=hidden.path_expression,
                reason="passed_to_wrapper" if hidden.via_wrapper else "unreadable_path",
            ),
            entry_ids(hidden.caller_node_id, hidden.entry_node_ids),
        )

    for node_id, item in entries.items():
        item.routes = [found for _, found in sorted(routes.get(node_id, {}).items())]
        item.unresolved_calls = _sorted_calls(item.unresolved_calls)
        if not item.routes and not item.unresolved_calls:
            item.redirect_target = disp.page_redirects.get(node_id)

    ordered = sorted(entries.values(), key=lambda e: (e.route_path or "", e.source_file))
    return PageRouteInventory(
        attribution="symbol" if disp.entry_pages_known else "file",
        unreadable_paths_reported=disp.unresolved_calls is not None,
        pages=[e for e in ordered if nodes[e.node_id].subkind == "page"],
        other_entries=[e for e in ordered if nodes[e.node_id].subkind != "page"],
        unreached_unresolved_calls=_sorted_calls(unreached),
    )


def _new_entry(node: AtlasNode) -> PageRouteEntry:
    is_route = node.subkind == "page" and node.label.startswith("/")
    return PageRouteEntry(
        node_id=node.id,
        route_path=node.label if is_route else None,
        source_file=node.source_file,
        routes=[],
        unresolved_calls=[],
    )


def _sorted_calls(calls: list[PageUnresolvedCall]) -> list[PageUnresolvedCall]:
    return sorted(calls, key=lambda c: (c.source_file, c.line, c.http_method, c.path_expression))


def _file_level_entry_finder(
    disp: DisplayExtractionResult, nodes: dict[str, AtlasNode]
) -> Callable[[str], tuple[str, ...]]:
    """Find the pages that import a file, for adapters that do not follow individual exports."""
    importers: dict[str, set[str]] = {}
    for edge in disp.edges:
        if edge.source_id in nodes and edge.target_id in nodes:
            importers.setdefault(edge.target_id, set()).add(edge.source_id)
    cache: dict[str, tuple[str, ...]] = {}

    def pages_for(caller_id: str) -> tuple[str, ...]:
        if caller_id not in cache:
            seen = {caller_id}
            queue = deque([caller_id])
            while queue:
                current = queue.popleft()
                # Only another page is followed past a page: an app shell that mounts every page
                # does not make their calls.
                at_page = nodes[current].subkind == "page"
                for importer in importers.get(current, set()) - seen:
                    if not at_page or nodes[importer].subkind == "page":
                        seen.add(importer)
                        queue.append(importer)
            cache[caller_id] = tuple(sorted(i for i in seen if nodes[i].subkind == "page"))
        return cache[caller_id]

    return pages_for


def build_page_route_map(report: TruthAtlasReport, *, page: str | None = None) -> PageRouteMap:
    """The page map of a fresh scan, optionally narrowed to one route path, file, or node ID."""
    inventory = report.page_routes
    if inventory is None:
        raise ValueError("This report was loaded from storage without its page map. Run a new scan.")
    totals = PageRouteTotals(
        pages=len(inventory.pages),
        pages_with_routes=sum(1 for p in inventory.pages if p.routes),
        pages_without_calls=sum(
            1 for p in inventory.pages if not p.routes and not p.unresolved_calls
        ),
        redirect_pages=sum(1 for p in inventory.pages if p.redirect_target is not None),
        routes_reached=len(
            {(r.http_method, r.route_path, r.route_node_id) for p in inventory.pages for r in p.routes}
        ),
        unresolved_calls=len(
            {
                (c.source_file, c.line, c.http_method, c.path_expression)
                for calls in (
                    *(e.unresolved_calls for e in (*inventory.pages, *inventory.other_entries)),
                    inventory.unreached_unresolved_calls,
                )
                for c in calls
            }
        ),
    )
    wanted = (page or "").strip()
    pages, others, unreached = (
        inventory.pages,
        inventory.other_entries,
        inventory.unreached_unresolved_calls,
    )
    if wanted:
        pages = [p for p in pages if _names_page(p, wanted)]
        others = [e for e in others if _names_page(e, wanted)]
        unreached = []
        if not pages and not others:
            raise PageNotFoundError(
                f"No page `{wanted}` in this scan. Use a route path such as `/items`, "
                "a source file, or a node ID."
            )
    return PageRouteMap(
        target_slug=report.target_slug,
        source_commit=report.source_commit,
        worktree_dirty=report.worktree_dirty,
        observed_at=report.observed_at,
        content_digest=report.content_digest,
        coverage_complete=report.coverage_complete,
        page_filter=wanted or None,
        totals=totals,
        attribution=inventory.attribution,
        unreadable_paths_reported=inventory.unreadable_paths_reported,
        pages=pages,
        other_entries=others,
        unreached_unresolved_calls=unreached,
        notes=_map_notes(report, inventory),
    )


def _names_page(entry: PageRouteEntry, wanted: str) -> bool:
    route = entry.route_path
    return wanted in (entry.node_id, entry.source_file) or (
        route is not None and (wanted.rstrip("/") or "/") == route
    )


def _map_notes(report: TruthAtlasReport, inventory: PageRouteInventory) -> list[str]:
    notes: list[str] = []
    if not inventory.pages:
        notes.append("The scan found no frontend pages.")
    if inventory.attribution == "file" and inventory.pages:
        notes.append(
            "This frontend is followed file by file, so a page may list a call made by an export "
            "it does not use."
        )
    if not inventory.unreadable_paths_reported and inventory.pages:
        notes.append(
            "Calls whose path cannot be read are not reported for this frontend, so a page may "
            "make calls that are missing here."
        )
    if not report.coverage_complete:
        notes.append("Scan coverage is incomplete. Pages, calls, or routes may be missing.")
    return notes


def render_page_route_map(page_map: PageRouteMap) -> str:
    """Readable text: totals first, then one short block per page."""
    t = page_map.totals
    lines = [
        f"Pages and backend routes: {page_map.target_slug} @ {page_map.source_commit[:12]}"
        + (" + uncommitted changes" if page_map.worktree_dirty else ""),
        (
            f"  {t.pages} page(s): {t.pages_with_routes} reach a backend route, "
            f"{t.pages_without_calls} make no backend call ({t.redirect_pages} only redirect)"
        ),
        f"  {t.routes_reached} distinct backend route(s) reached, {t.unresolved_calls} unresolved call(s)",
        *(f"  Note: {note}" for note in page_map.notes),
    ]
    for entry in page_map.pages:
        lines += ["", *_entry_lines(entry)]
    if page_map.other_entries:
        lines += ["", "Layouts and other entry files (their calls are not repeated under each page)"]
        for entry in page_map.other_entries:
            lines += ["", *_entry_lines(entry)]
    if page_map.unreached_unresolved_calls:
        lines += ["", "Unresolved calls that no page reaches"]
        lines += [_unresolved_line(c) for c in page_map.unreached_unresolved_calls]
    return "\n".join(display_safe_text(line) for line in lines)


def _entry_lines(entry: PageRouteEntry) -> list[str]:
    title = f"{entry.route_path}  ({entry.source_file})" if entry.route_path else entry.source_file
    if entry.redirect_target is not None:
        return [title, f"  redirects to {entry.redirect_target}"]
    if not entry.routes and not entry.unresolved_calls:
        return [title, "  no backend routes"]
    return [
        title,
        *(f"  {r.http_method:<6} {r.route_path}  [{r.operation}]" for r in entry.routes),
        *(_unresolved_line(c) for c in entry.unresolved_calls),
    ]


def _unresolved_line(call: PageUnresolvedCall) -> str:
    where = f"{call.source_file}:{call.line}"
    if call.caller_symbol:
        where += f" in {call.caller_symbol}"
    return (
        f"  unresolved: {call.http_method} {call.path_expression}  "
        f"({_REASON_TEXT[call.reason]}; {where})"
    )
