"""3-Tier Truth Atlas scanner and cross-tier lineage synthesizer."""

from __future__ import annotations

import copy
import hashlib
import inspect
import json
import os
import re
import stat
import subprocess
from collections import OrderedDict, deque
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.adapters import build_default_registry
from app.adapters.base import (
    DisplayExtractionResult,
    FrontendHttpCall,
    ManipulatorExtractionResult,
    RawCandidateFinding,
    RouteDescriptor,
    TruthExtractionResult,
)
from app.adapters.epistemic_confabulation import evaluate_epistemic_confabulation
from app.adapters.legacy_snapshot_bridge import apply_legacy_snapshot_bridge
from app.adapters.plugin_registry import (
    PluginDiagnostic,
    PluginStackProfileSpec,
    collect_enabled_plugin_rules,
    collect_enabled_plugin_stack_profiles,
    configured_disabled_plugins,
    discover_plugins,
    get_active_stratum_artifacts,
    register_plugin_tier_adapters,
    run_manipulator_plugins,
    run_post_scan_plugins,
)
from app.adapters.redis_ephemeral import augment_redis_ephemeral_lineage
from app.adapters.typescript_nextjs import _skip_template_expr
from app.core.clock import utc_now, utc_today, valid_until_from
from app.core.policy_context import policy_tokens_scope
from app.core.safe_git import SafeGitError, run_safe_git
from app.models import PolicyVocabulary, ScanSnapshot, StackProfile, TargetProject
from app.schemas.atlas import (
    AtlasEdge,
    AtlasNode,
    AtlasSummaryStats,
    AuditRulingRead,
    BoundaryFinding,
    EndToEndChain,
    PageRouteInventory,
    TruthAtlasReport,
)
from app.services.gate_service import evaluate_findings_and_gate
from app.services.governance_service import list_rulings
from app.services.page_map_service import CallOutcome, build_page_route_inventory
from app.services.plugin_inventory import build_plugin_runs
from app.services.portable_config_service import (
    load_target_governance_allowlist,
    load_target_governance_overrides,
)
from app.services.route_probe_service import apply_live_route_probe
from app.services.ruling_metadata import (
    _is_ruling_active,
    _is_ruling_commit_stale,
    _ruling_sort_key,
    apply_rulings_and_store_purpose_checks,
)
from app.services.stratum_service import attach_zoom1_stratum_badges

_API_VERSION_PREFIX_RE = re.compile(r"^/api/v\d+(?=/|$)")
_ROUTE_PARAM_SEG_RE = re.compile(r"^(?:\{[^/]*\}|:[\w$]+\??|<[^>]+>|\*.*)$")
_CALL_PARAM_SPLIT_RE = re.compile(r"(\{param\})")


def _strip_api_version_prefix(path: str) -> str:
    return _API_VERSION_PREFIX_RE.sub("", path.rstrip("/")) or "/"


_WRAPPER_CALL_RE = re.compile(r"^(?:encodeURIComponent|encodeURI|String)\((?P<inner>.*)\)$", re.DOTALL)
_MEMBER_PATH_RE = re.compile(r"^[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)*$")
_ID_SUFFIX_RE = re.compile(r"(?:[a-z0-9](?:Id|ID|Uuid|UUID)|_(?:id|ID|uuid|UUID))$")


def _is_id_valued_expr(expr: str) -> bool:
    """True when a `${...}` URL expression evidently holds a record identifier (`id`, `userId`,
    `row.item_id`, `encodeURIComponent(id ?? '')`), i.e. a value for a route *parameter*."""
    core = expr.strip()
    for _ in range(3):
        m = _WRAPPER_CALL_RE.match(core)
        if not m:
            break
        core = m.group("inner").strip()
    core = re.split(r"\?\?|\|\||\s+as\s+", core, maxsplit=1)[0].strip().rstrip("!")
    if not _MEMBER_PATH_RE.match(core):
        return False
    last = re.split(r"\??\.", core)[-1]
    return last.lower() in ("id", "uuid", "guid") or bool(_ID_SUFFIX_RE.search(last))


def _path_template_exprs(raw_path: str) -> list[str]:
    """`${...}` expressions of a call URL's path part, in order (aligned with `{param}`)."""
    exprs: list[str] = []
    i, n = 0, len(raw_path)
    while i < n:
        ch = raw_path[i]
        if ch in ("?", "#"):
            break
        if ch == "$" and i + 1 < n and raw_path[i + 1] == "{":
            j = _skip_template_expr(raw_path, i + 2)
            exprs.append(raw_path[i + 2 : j - 1])
            i = j
            continue
        i += 1
    return exprs


def _call_segment_matches(call_seg: str, route_seg: str, id_valued: bool = False) -> bool:
    """Only the call's runtime `{param}` parts are wildcards; its literal words must match literally.

    A literal call segment such as `balance` matching a route parameter `{absence_id}` is
    exactly the comparison that already failed, so it must not make the call "unresolved".
    Likewise a whole segment filled by an id-valued expression (`${userId}`) can only fill a
    route parameter, never a literal segment such as `activity-log`.
    """
    route_is_param = bool(_ROUTE_PARAM_SEG_RE.match(route_seg))
    if "{param}" in call_seg:
        if call_seg == "{param}":
            return route_is_param or not id_valued
        if route_is_param:
            return False
        pattern = "".join(
            "[^/]*" if part == "{param}" else re.escape(part)
            for part in _CALL_PARAM_SPLIT_RE.split(call_seg)
        )
        return re.fullmatch(pattern, route_seg) is not None
    if bool(_ROUTE_PARAM_SEG_RE.match(call_seg)):
        return route_is_param
    return not route_is_param and call_seg == route_seg


def _http_method_matches(call_method: str, route_method: str) -> bool:
    if call_method == "HEAD":
        return route_method in ("HEAD", "GET")
    if call_method in ("OPTIONS", "DYNAMIC"):
        return True
    return route_method == call_method


def _wildcard_route_candidates(
    call: FrontendHttpCall, routes: list[RouteDescriptor]
) -> list[RouteDescriptor]:
    """Routes a runtime-built call path could resolve to, treating each `{param}` as a wildcard."""
    if "{param}" not in call.normalized_path:
        return []
    call_segs = _strip_api_version_prefix(call.normalized_path).strip("/").split("/")
    id_flags = [_is_id_valued_expr(e) for e in _path_template_exprs(call.raw_path)]
    seg_id_valued: list[bool] = []
    k = 0
    for seg in call_segs:
        count = seg.count("{param}")
        seg_id_valued.append(seg == "{param}" and k < len(id_flags) and id_flags[k])
        k += count
    found: list[RouteDescriptor] = []
    for route in routes:
        if not _http_method_matches(call.http_method, route.http_method):
            continue
        route_segs = _strip_api_version_prefix(route.full_path).strip("/").split("/")
        if len(route_segs) == len(call_segs) and all(
            _call_segment_matches(c, r, v) for c, r, v in zip(call_segs, route_segs, seg_id_valued)
        ):
            found.append(route)
    return found


def _git_dirty_path_count(repo_root: Path) -> int | None:
    """Count uncommitted paths (modified, deleted, untracked; renames once), or None outside git."""
    try:
        res = run_safe_git(
            repo_root,
            "status",
            "--porcelain=v1",
            "--ignore-submodules=all",
            "-z",
            "-uall",
            "--",
            ".",
            text=False,
            check=True,
            timeout=15.0,
        )
    except (OSError, subprocess.SubprocessError, SafeGitError):
        return None
    count = 0
    skip_next = False
    for token in bytes(res.stdout).split(b"\x00"):
        if skip_next:
            skip_next = False
            continue
        if not token:
            continue
        count += 1
        if b"R" in token[:2] or b"C" in token[:2]:
            skip_next = True  # rename/copy entries carry the original path as the next token
    return count


def _repo_has_git_marker(repo_root: Path) -> bool:
    for anc in (repo_root, *repo_root.parents):
        marker = anc / ".git"
        if marker.exists() or marker.is_symlink():
            return True
    return False


def _resolve_git_commit(repo_root: Path) -> str:
    try:
        res = run_safe_git(repo_root, "rev-parse", "HEAD", text=True, check=True, timeout=3.0)
        return str(res.stdout).strip() or "uncommitted"
    except (OSError, subprocess.SubprocessError, SafeGitError):
        return "unavailable"


@dataclass(frozen=True)
class _CachedStaticExtraction:
    commit_sha: str
    obs_source: str
    coverage_complete: bool
    nodes: list[AtlasNode]
    edges: list[AtlasEdge]
    chains: list[EndToEndChain]
    raw_findings: list[RawCandidateFinding]
    notes: list[str]
    page_routes: PageRouteInventory
    manipulator_executed: tuple[str, ...] = ()


_EXTRACTION_CACHE: OrderedDict[tuple[object, ...], _CachedStaticExtraction] = OrderedDict()
_EXTRACTION_CACHE_MAX = 8


def _compute_git_worktree_fingerprint(repo_root: Path) -> tuple[str, str] | None:
    """Return `(head_sha, sha256_worktree_digest)` for git repos, or `None` outside git."""
    try:
        head_res = run_safe_git(
            repo_root, "rev-parse", "HEAD", text=True, check=True, timeout=3.0
        )
        status_res = run_safe_git(
            repo_root,
            "status",
            "--ignore-submodules=all",
            "-z",
            "-uall",
            "--",
            ".",
            text=False,
            check=True,
            timeout=5.0,
        )
    except (OSError, subprocess.SubprocessError, SafeGitError):
        return None

    head_sha = str(head_res.stdout).strip() or "uncommitted"
    status_bytes = bytes(status_res.stdout)
    h = hashlib.sha256()
    h.update(head_sha.encode("utf-8"))
    h.update(b"\x00")
    h.update(status_bytes)
    for token in status_bytes.split(b"\x00"):
        if not token:
            continue
        rel_bytes = token[3:] if len(token) > 3 and token[2:3] == b" " else token
        try:
            rel_str = rel_bytes.decode("utf-8", errors="surrogateescape")
            cand = repo_root / rel_str
            st = os.lstat(cand)
            link_tgt = os.readlink(cand) if stat.S_ISLNK(st.st_mode) else ""
            h.update(
                f"|{rel_str}:{st.st_mtime_ns}:{st.st_size}:{link_tgt}".encode(
                    "utf-8", errors="replace"
                )
            )
        except OSError:
            continue
    return head_sha, h.hexdigest()


def _classify_unbacked_call(
    call: FrontendHttpCall,
    routes: list[RouteDescriptor],
    local_route_res: list[re.Pattern[str]],
) -> list[RawCandidateFinding]:
    """Decide what a frontend call with no matching backend route means.

    - served by the frontend itself (Next.js `route.ts`): not a backend call, no finding;
    - built at runtime and could match real routes: DISP-006 (unresolved, warning);
    - no entry point reaches the calling symbol: DISP-007 (dead code, warning);
    - otherwise: DISP-004 (blocking), with the page path that reaches it when known.
    """
    method_path = f"{call.http_method} {call.normalized_path}"
    if any(rx.match(call.normalized_path) for rx in local_route_res):
        return []

    candidates = _wildcard_route_candidates(call, routes)
    if candidates:
        shown = ", ".join(f"`{c.http_method} {c.full_path}`" for c in candidates[:3])
        more = f" (+{len(candidates) - 3} more)" if len(candidates) > 3 else ""
        return [
            RawCandidateFinding(
                rule_code="DISP-006",
                node_id=call.caller_node_id,
                source_file=call.source_file,
                line=call.line,
                title=f"Frontend `{method_path}` is built at runtime; it may match {len(candidates)} backend route(s)",
                detail=(
                    f"{call.source_file}:{call.line} calls `{call.raw_path}`. With its runtime segment(s) "
                    f"treated as wildcards it could resolve to {shown}{more}. Static analysis cannot tell "
                    "which value is used at runtime."
                ),
                remediation="Confirm the runtime values map to these routes, or build the path from literal segments.",
                http_method=call.http_method,
                http_path=call.normalized_path,
            )
        ]

    where = f"`{call.caller_symbol}`" if call.caller_symbol else "this module"
    if call.reachable is False:
        return [
            RawCandidateFinding(
                rule_code="DISP-007",
                node_id=call.caller_node_id,
                source_file=call.source_file,
                line=call.line,
                title=f"Frontend `{method_path}` has no matching backend route (no discovered entry path)",
                detail=(
                    f"{call.source_file}:{call.line} calls `{call.raw_path}`, which matched zero backend routes. "
                    f"No discovered page, layout, or code they reach uses {where}. "
                    "External entry points, unresolved dynamic imports and runtime registration "
                    "must be checked before treating this as safe to remove."
                ),
                remediation="Use blast radius and entry-point evidence to decide whether to remove this inactive call or reconnect its useful behavior to a real route.",
                http_method=call.http_method,
                http_path=call.normalized_path,
            )
        ]

    reached = (
        f" Reached from: {' -> '.join(call.reach_trail)}." if call.reach_trail else ""
    )
    return [
        RawCandidateFinding(
            rule_code="DISP-004",
            node_id=call.caller_node_id,
            source_file=call.source_file,
            line=call.line,
            title=f"Frontend `{method_path}` has no matching backend route",
            detail=f"{call.source_file}:{call.line} calls `{call.raw_path}`, which matched zero registered backend routes.{reached}",
            remediation="Align the frontend API path/method with an active backend route handler.",
            http_method=call.http_method,
            http_path=call.normalized_path,
        )
    ]


def _solve_cross_tier_lineage(
    truth: TruthExtractionResult,
    manip: ManipulatorExtractionResult,
    disp: DisplayExtractionResult,
    *,
    outcomes_out: list[CallOutcome] | None = None,
) -> tuple[list[AtlasEdge], list[EndToEndChain], list[RawCandidateFinding]]:
    """Bridge Display HTTP calls -> Manipulate routes -> Services -> Postgres Truth.

    `outcomes_out` receives what happened to every call. Unlike the chains it is never capped.
    """
    cross_edges: list[AtlasEdge] = []
    seen_edges: dict[tuple[str, str, str], int] = {}
    extra_findings: list[RawCandidateFinding] = []

    all_nodes: dict[str, AtlasNode] = {
        n.id: n for n in (*truth.nodes, *manip.nodes, *disp.nodes)
    }
    manip_ids = {n.id for n in manip.nodes}
    disp_ids = {n.id for n in disp.nodes}

    compiled_routes: list[tuple[RouteDescriptor, re.Pattern[str]]] = [
        (r, re.compile(r.path_regex)) for r in manip.routes
    ]

    # Build adjacency inside manipulate tier to find downstream services & tables per route
    manip_adj: dict[str, set[str]] = {}
    manip_adj_edges: dict[str, list[AtlasEdge]] = {}
    manip_reads: dict[str, set[str]] = {}
    manip_writes: dict[str, set[str]] = {}
    for e in manip.edges:
        if (e.kind == "calls_helper" and e.verification != "declared") or (
            e.kind in ("queries_endpoint", "mutates_endpoint", "uses_client")
            and e.verification == "verified"
            and e.source_id in manip_ids
            and e.target_id in manip_ids
        ):
            manip_adj.setdefault(e.source_id, set()).add(e.target_id)
            manip_adj_edges.setdefault(e.source_id, []).append(e)
        elif e.kind in ("reads_truth", "guards_truth"):
            manip_reads.setdefault(e.source_id, set()).add(e.target_id)
        elif e.kind == "writes_truth":
            manip_writes.setdefault(e.source_id, set()).add(e.target_id)

    def _symbol_pairs(links: list[str]) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        for raw in links:
            caller, sep, callee = raw.partition("->")
            if sep and caller and callee:
                out.append((caller, callee))
        return out

    def downstream_from_route(
        route_nid: str,
        seed_callees: set[str] | None = None,
    ) -> tuple[list[str], list[str], list[str]]:
        if seed_callees:
            out_edges = manip_adj_edges.get(route_nid, [])
            matching_targets = [
                e.target_id
                for e in out_edges
                if any(caller in seed_callees for caller, _ in _symbol_pairs(e.symbol_links))
            ]
            if matching_targets:
                visited_s: list[str] = []
                r_tbls_s: set[str] = set(manip_reads.get(route_nid, set()))
                w_tbls_s: set[str] = set(manip_writes.get(route_nid, set()))
                seen_s = {route_nid, *matching_targets}
                q_s: deque[str] = deque(sorted(set(matching_targets)))
                while q_s:
                    cur = q_s.popleft()
                    visited_s.append(cur)
                    r_tbls_s |= manip_reads.get(cur, set())
                    w_tbls_s |= manip_writes.get(cur, set())
                    for nxt in sorted(manip_adj.get(cur, set())):
                        if nxt not in seen_s and len(seen_s) < 25:
                            seen_s.add(nxt)
                            q_s.append(nxt)
                return visited_s, sorted(r_tbls_s), sorted(w_tbls_s)

        visited: list[str] = []
        r_tables: set[str] = set()
        w_tables: set[str] = set()
        q: deque[str] = deque([route_nid])
        seen = {route_nid}
        while q:
            cur = q.popleft()
            if cur != route_nid:
                visited.append(cur)
            r_tables |= manip_reads.get(cur, set())
            w_tables |= manip_writes.get(cur, set())
            for nxt in sorted(manip_adj.get(cur, set())):
                if nxt not in seen and len(seen) < 25:
                    seen.add(nxt)
                    q.append(nxt)
        return visited, sorted(r_tables), sorted(w_tables)

    # Reverse adjacency in display tier: which pages/CLIs consume a hook or api_client?
    disp_rev: dict[str, set[str]] = {}
    for e in disp.edges:
        if e.source_id in disp_ids and e.target_id in disp_ids:
            disp_rev.setdefault(e.target_id, set()).add(e.source_id)

    def upstream_pages(caller_nid: str) -> list[tuple[str, list[str]]]:
        caller_node = all_nodes.get(caller_nid)
        if caller_node and caller_node.subkind in ("page", "cli"):
            return [(caller_nid, [])]
        found_pages: list[tuple[str, list[str]]] = []
        q: deque[tuple[str, list[str]]] = deque([(caller_nid, [caller_nid])])
        seen = {caller_nid}
        while q:
            cur, trail = q.popleft()
            for parent in sorted(disp_rev.get(cur, set())):
                if parent in seen:
                    continue
                seen.add(parent)
                pnode = all_nodes.get(parent)
                if pnode and pnode.subkind in ("page", "cli"):
                    found_pages.append((parent, list(reversed(trail))))
                elif len(trail) < 4:
                    q.append((parent, [*trail, parent]))
        return found_pages or [(caller_nid, [])]

    chains: list[EndToEndChain] = []
    seen_chains: set[tuple[str, str, str, str]] = set()
    local_route_res = [re.compile(p) for p in disp.local_route_patterns]
    outcomes = outcomes_out if outcomes_out is not None else []

    for call in disp.http_calls:
        is_local = any(rx.match(call.normalized_path) for rx in local_route_res)
        path_matches = [
            r for r, pat in compiled_routes if pat.match(call.normalized_path)
        ]
        if call.http_method == "DYNAMIC":
            if len(path_matches) == 1:
                matched_routes = path_matches
            elif len(path_matches) > 1:
                if is_local:
                    outcomes.append(CallOutcome(call, reason="served_by_frontend"))
                    continue
                outcomes.append(
                    CallOutcome(call, reason="runtime_method", candidates=tuple(path_matches))
                )
                shown = ", ".join(
                    f"`{r.http_method} {r.full_path}`" for r in path_matches[:3]
                )
                more = f" (+{len(path_matches) - 3} more)" if len(path_matches) > 3 else ""
                extra_findings.append(
                    RawCandidateFinding(
                        rule_code="DISP-006",
                        node_id=call.caller_node_id,
                        source_file=call.source_file,
                        line=call.line,
                        title=(
                            f"Frontend `{call.http_method} {call.normalized_path}` uses a dynamic "
                            f"HTTP method matching {len(path_matches)} backend route(s)"
                        ),
                        detail=(
                            f"{call.source_file}:{call.line} calls `{call.raw_path}` with a runtime "
                            f"HTTP method. It could dispatch to {shown}{more}, and static analysis "
                            "cannot tell which verb is used at runtime."
                        ),
                        remediation="Pass an explicit literal HTTP method or confirm all matched backend handlers are intended.",
                        http_method=call.http_method,
                        http_path=call.normalized_path,
                    )
                )
                continue
            else:
                matched_routes = []
        elif call.http_method == "HEAD":
            exact = [r for r in path_matches if r.http_method == "HEAD"]
            matched_routes = exact or [r for r in path_matches if r.http_method == "GET"]
        elif call.http_method == "OPTIONS":
            exact = [r for r in path_matches if r.http_method == "OPTIONS"]
            matched_routes = exact or path_matches
        else:
            matched_routes = [r for r in path_matches if r.http_method == call.http_method]
        if not matched_routes:
            candidates = _wildcard_route_candidates(call, manip.routes)
            if is_local:
                outcomes.append(CallOutcome(call, reason="served_by_frontend"))
            elif candidates:
                outcomes.append(
                    CallOutcome(call, reason="runtime_path", candidates=tuple(candidates))
                )
            else:
                outcomes.append(
                    CallOutcome(
                        call,
                        reason="no_matching_route"
                        if manip.coverage_complete
                        else "backend_not_covered",
                    )
                )
            if not manip.coverage_complete:
                if not is_local:
                    method_path = f"{call.http_method} {call.normalized_path}"
                    extra_findings.append(
                        RawCandidateFinding(
                            rule_code="DISP-008",
                            node_id=call.caller_node_id,
                            source_file=call.source_file,
                            line=call.line,
                            title=f"Frontend `{method_path}` could not be verified (incomplete backend route coverage)",
                            detail=(
                                f"{call.source_file}:{call.line} calls `{call.raw_path}`. Backend route extraction "
                                "was absent or incomplete, so Wythe cannot determine whether a backend route exists."
                            ),
                            remediation="Configure a supported backend adapter or inspect the backend service directly to verify route backing.",
                            http_method=call.http_method,
                            http_path=call.normalized_path,
                            confidence="candidate",
                            evidence_strength="heuristic",
                        )
                    )
            else:
                extra_findings.extend(_classify_unbacked_call(call, manip.routes, local_route_res))
            continue

        if call.http_method in ("GET", "HEAD", "OPTIONS"):
            is_read_call = True
        elif call.http_method == "DYNAMIC":
            is_read_call = all(
                r.http_method in ("GET", "HEAD", "OPTIONS") for r in matched_routes
            )
        else:
            is_read_call = False
        kind = "queries_endpoint" if is_read_call else "mutates_endpoint"
        op = "read" if is_read_call else "write"
        outcomes.append(CallOutcome(call, routes=tuple(matched_routes), is_read=is_read_call))
        is_inactive = call.reachable is False
        edge_verification = "declared" if is_inactive else "verified"
        if call.entry_node_ids:
            allowed_roots = set(call.entry_node_ids)
            candidate_pages = [
                (root_disp_id, via_ids)
                for root_disp_id, via_ids in upstream_pages(call.caller_node_id)
                if root_disp_id in allowed_roots
            ]
            seen_roots = {root_disp_id for root_disp_id, _ in candidate_pages}
            for eid in call.entry_node_ids:
                if eid not in seen_roots:
                    candidate_pages.append((eid, [] if eid == call.caller_node_id else [call.caller_node_id]))
        else:
            candidate_pages = upstream_pages(call.caller_node_id)
        for rdesc in matched_routes:
            ekey = (call.caller_node_id, rdesc.node_id, kind)
            route_link = f"*->{rdesc.http_method} {rdesc.full_path}"
            new_edge = AtlasEdge(
                id=f"e:{call.caller_node_id}->{rdesc.node_id}:{kind}",
                source_id=call.caller_node_id,
                target_id=rdesc.node_id,
                kind=kind,  # type: ignore[arg-type]
                verification=edge_verification,
                evidence_path=call.source_file,
                evidence_note=f"`{call.http_method} {call.normalized_path}` -> `{rdesc.full_path}`",
                symbol_links=[route_link],
            )
            existing_idx = seen_edges.get(ekey)
            if existing_idx is None:
                seen_edges[ekey] = len(cross_edges)
                cross_edges.append(new_edge)
            elif not is_inactive and cross_edges[existing_idx].verification == "declared":
                # Active usage supersedes an earlier inactive/declared call to the same endpoint node.
                cross_edges[existing_idx] = new_edge
            elif (
                is_inactive == (cross_edges[existing_idx].verification == "declared")
                and route_link not in cross_edges[existing_idx].symbol_links
            ):
                cross_edges[existing_idx].symbol_links.append(route_link)
            if is_inactive:
                continue

            svcs, r_tbls, w_tbls = downstream_from_route(rdesc.node_id)
            tbls = sorted(set(r_tbls) | set(w_tbls)) if op == "write" else r_tbls or sorted(set(r_tbls) | set(w_tbls))
            route_node = all_nodes.get(rdesc.node_id)
            for root_disp_id, via_ids in candidate_pages:
                ckey = (root_disp_id, call.http_method, rdesc.full_path, rdesc.node_id)
                if ckey in seen_chains or len(chains) >= 300:
                    continue
                seen_chains.add(ckey)
                dnode = all_nodes.get(root_disp_id)
                chains.append(
                    EndToEndChain(
                        id=f"chain:{len(chains) + 1}",
                        display_node_id=root_disp_id,
                        display_label=dnode.label if dnode else root_disp_id,
                        via_node_ids=via_ids,
                        http_method=call.http_method,
                        http_path=rdesc.full_path,
                        route_node_id=rdesc.node_id,
                        route_label=route_node.label if route_node else rdesc.node_id,
                        manipulator_node_ids=svcs,
                        truth_table_ids=tbls,
                        truth_table_labels=[
                            all_nodes[t].label if t in all_nodes else t for t in tbls
                        ],
                        operation=op,  # type: ignore[arg-type]
                        verified=bool(tbls or svcs),
                    )
                )

    # Synthesize native IPC / systems EndToEndChains from pre-wired display -> manipulate edges
    for pre_edge in (*disp.edges, *manip.edges):
        if pre_edge.verification != "verified":
            continue
        src_node = all_nodes.get(pre_edge.source_id)
        route_node = all_nodes.get(pre_edge.target_id)
        if (
            src_node is None
            or route_node is None
            or src_node.tier != "display"
            or route_node.tier != "manipulate"
        ):
            continue
        seed_callees = {
            callee
            for _, callee in _symbol_pairs(pre_edge.symbol_links)
            if callee and callee != "*"
        }
        svcs, r_tbls, w_tbls = downstream_from_route(
            route_node.id,
            seed_callees or None,
        )
        tbls = sorted(set(r_tbls) | set(w_tbls))
        op = "write" if (pre_edge.kind == "mutates_endpoint" or w_tbls) else "read"
        for root_disp_id, via_ids in upstream_pages(pre_edge.source_id):
            ckey = (root_disp_id, "IPC", route_node.label, route_node.id)
            if ckey in seen_chains or len(chains) >= 300:
                continue
            seen_chains.add(ckey)
            dnode = all_nodes.get(root_disp_id)
            chains.append(
                EndToEndChain(
                    id=f"chain:{len(chains) + 1}",
                    display_node_id=root_disp_id,
                    display_label=dnode.label if dnode else root_disp_id,
                    via_node_ids=via_ids,
                    http_method="IPC",
                    http_path=route_node.label,
                    route_node_id=route_node.id,
                    route_label=route_node.label,
                    manipulator_node_ids=svcs,
                    truth_table_ids=tbls,
                    truth_table_labels=[
                        all_nodes[t].label if t in all_nodes else t for t in tbls
                    ],
                    operation=op,  # type: ignore[arg-type]
                    verified=bool(tbls or svcs),
                )
            )

    return cross_edges, chains, extra_findings


def _compute_zoom1_content_digest(
    commit_sha: str,
    nodes: Sequence[AtlasNode],
    edges: Sequence[AtlasEdge],
    findings: Sequence[BoundaryFinding],
    gate_verdict: str,
) -> str:
    digest_src = json.dumps(
        {
            "commit": commit_sha,
            "gate_verdict": gate_verdict,
            "nodes": [[n.id, n.status] for n in nodes],
            "edges": [
                [
                    e.id,
                    e.verification,
                    e.policy_field_consumption.state if e.policy_field_consumption else None,
                ]
                for e in edges
            ],
            "findings": sorted(
                [f.rule_code, f.node_id or "", f.source_file, f.line, f.blocks_gate, f.title]
                for f in findings
            ),
        },
        sort_keys=True,
    )
    return hashlib.sha256(digest_src.encode("utf-8")).hexdigest()


def _apply_post_scan_findings_to_nodes(
    nodes: Sequence[AtlasNode],
    post_findings: Sequence[BoundaryFinding],
) -> None:
    if not post_findings:
        return
    flagged_nids = {f.node_id for f in post_findings if f.node_id}
    for n in nodes:
        if n.id in flagged_nids and n.status == "clean":
            n.status = "gray_zone"


def _reconcile_post_plugin_node_states(manip: ManipulatorExtractionResult) -> None:
    """Reconcile inert-module findings, summaries, and node statuses after manipulator plugins run."""
    manip.edges[:] = list({e.id: e for e in manip.edges}.values())
    inbound_targets = {
        e.target_id
        for e in manip.edges
        if e.kind == "calls_helper"
        and e.source_id != e.target_id
        and (
            e.verification == "verified"
            or e.source_id.startswith(
                ("m:dockerfile:", "m:compose:", "m:k8s:", "m:launchd:", "m:systemd:", "m:registry:")
            )
            or e.id.startswith(("e:script:", "e:shell:", "e:subprocess:"))
        )
    }
    if inbound_targets:
        manip.findings[:] = [
            f
            for f in manip.findings
            if not (f.rule_code == "MANIP-003" and f.node_id in inbound_targets)
        ]

    rules_by_nid: dict[str, set[str]] = {}
    for f in manip.findings:
        if f.node_id:
            rules_by_nid.setdefault(f.node_id, set()).add(f.rule_code)

    for node in manip.nodes:
        if node.id.startswith("m:script:") and node.id in inbound_targets:
            for stale_suffix in (
                " No source caller/reference discovered; external entry points remain unknown.",
                " Deployment references only; no execution caller discovered.",
            ):
                if node.summary.endswith(stale_suffix):
                    node.summary = (
                        node.summary[: -len(stale_suffix)]
                        + " Declared source caller/reference found."
                    )
                    break
        n_rules = rules_by_nid.get(node.id, set())
        if node.status == "unwired" and "MANIP-003" not in n_rules:
            node.status = "clean"
        if "MANIP-001" in n_rules and node.status == "clean":
            node.status = "policy_in_code"
        elif n_rules & {"MANIP-004", "MANIP-005", "MANIP-006", "MANIP-007"} and node.status == "clean":
            node.status = "gray_zone"


def run_target_scan(
    session: Session,
    target: TargetProject,
    *,
    pg_dsn: str | None = None,
    redis_dsn: str | None = None,
    strict_gate: bool = False,
    persist_snapshot: bool = True,
    probe_url: str | None = None,
    probe_allow_remote: bool = False,
    local_plugin_modules: Sequence[str] | None = None,
    allow_local_plugins: bool = False,
    source_commit_override: str | None = None,
) -> TruthAtlasReport:
    """Execute a 3-tier Truth Atlas scan for a registered TargetProject.

    `probe_url` opts into one unauthenticated GET per unbacked frontend call against a
    running backend (see `route_probe_service`) to confirm or clear DISP-004/007 findings.
    """
    from app.services import investigation_service as _inv_svc

    pre_scan_state = _inv_svc.capture_scan_input_state(session, target)
    profile_slug = (
        "fastapi-sqlalchemy-nextjs"
        if target.stack_profile_slug.endswith("-native")
        else target.stack_profile_slug
    )
    repo_root = pre_scan_state[0]
    active_artifacts = get_active_stratum_artifacts()
    strict_artifact_plugins = bool(active_artifacts)
    plugin_load_notes: list[str] = []
    plugin_failures: list[str] = []
    plugin_diagnostics: list[PluginDiagnostic] = []
    disc_kw: dict[str, object] = {
        "repo_root": repo_root,
        "allow_local_plugins": allow_local_plugins,
        "local_plugin_modules": local_plugin_modules,
        "strict_plugins": strict_artifact_plugins,
        "notes_out": plugin_load_notes,
    }
    disc_params = inspect.signature(discover_plugins).parameters
    if "failures_out" in disc_params:
        disc_kw["failures_out"] = plugin_failures
    if "diagnostics_out" in disc_params:
        disc_kw["diagnostics_out"] = plugin_diagnostics
    discovered_specs = discover_plugins(**disc_kw)  # type: ignore[arg-type]
    registry = build_default_registry()
    reg_kw: dict[str, object] = {
        "repo_root": repo_root,
        "plugins": discovered_specs,
        "allow_local_plugins": allow_local_plugins,
        "local_plugin_modules": local_plugin_modules,
        "strict_plugins": strict_artifact_plugins,
        "notes_out": plugin_load_notes,
    }
    if "failures_out" in inspect.signature(register_plugin_tier_adapters).parameters:
        reg_kw["failures_out"] = plugin_failures
    register_plugin_tier_adapters(registry, **reg_kw)  # type: ignore[arg-type]

    profile = session.scalar(
        select(StackProfile).where(StackProfile.slug == profile_slug)
    )
    resolved_truth_adapter: str
    resolved_manip_adapter: str
    resolved_disp_adapter: str
    resolved_maturity: str
    if profile is not None:
        resolved_truth_adapter = profile.truth_adapter
        resolved_manip_adapter = profile.manipulator_adapter
        resolved_disp_adapter = profile.display_adapter
        resolved_maturity = profile.implementation_status
    else:
        plugin_profiles = collect_enabled_plugin_stack_profiles(
            repo_root=repo_root,
            plugins=discovered_specs,
            allow_local_plugins=allow_local_plugins,
            local_plugin_modules=local_plugin_modules,
        )
        plugin_prof: PluginStackProfileSpec | None = next(
            (p for p in plugin_profiles if p.slug == profile_slug),
            None,
        )
        if plugin_prof is None and profile_slug == "no-coverage-fallback":
            plugin_prof = PluginStackProfileSpec(
                slug="no-coverage-fallback",
                name="Partial / Uninstalled Plugin Fallback",
                truth_adapter="no-truth",
                manipulator_adapter="no-manipulator",
                display_adapter="no-display",
                maturity_status="experimental",
            )
        if plugin_prof is None:
            raise ValueError(f"Missing StackProfile '{target.stack_profile_slug}'")
        resolved_truth_adapter = plugin_prof.truth_adapter
        resolved_manip_adapter = plugin_prof.manipulator_adapter
        resolved_disp_adapter = plugin_prof.display_adapter
        resolved_maturity = plugin_prof.maturity_status

    base_vocabs = session.scalars(
        select(PolicyVocabulary).order_by(PolicyVocabulary.id)
    ).all()
    _, target_vocab_ov = load_target_governance_overrides(session, target.id or None)
    eff_tok_map: dict[tuple[str, str], bool] = {
        (v.domain_pack.lower(), v.token.upper()): bool(v.is_enabled) for v in base_vocabs
    }
    for tv in target_vocab_ov:
        vkey = (tv.domain_pack.lower(), tv.token.upper())
        if strict_gate and eff_tok_map.get(vkey, False):
            # `--strict` ignores per-target vocabulary disabling
            continue
        eff_tok_map[vkey] = bool(tv.is_enabled)
    enabled_tokens = tuple(tok for (_pack, tok), is_en in eff_tok_map.items() if is_en)

    t_adapter = registry.get_truth(resolved_truth_adapter)
    m_adapter = registry.get_manipulator(resolved_manip_adapter)
    d_adapter = registry.get_display(resolved_disp_adapter)

    plugin_rules = collect_enabled_plugin_rules(
        repo_root=repo_root,
        plugins=discovered_specs,
        allow_local_plugins=allow_local_plugins,
        local_plugin_modules=local_plugin_modules,
        strict_plugins=strict_artifact_plugins,
    )
    artifact_sig = (
        (tuple(sorted((k, tuple(v)) for k, v in active_artifacts.items())),)
        if active_artifacts
        else ()
    )
    plugin_cache_sig = (
        tuple((s.name, s.origin, s.version) for s in discovered_specs),
        bool(allow_local_plugins),
        tuple(local_plugin_modules or ()),
        tuple(plugin_load_notes),
        bool(plugin_failures),
        tuple(sorted(configured_disabled_plugins())),
        *artifact_sig,
    )
    clean_override_sha = (source_commit_override or "").strip()
    has_git = bool(clean_override_sha) or _repo_has_git_marker(repo_root)
    git_fp = (
        _compute_git_worktree_fingerprint(repo_root)
        if pg_dsn is None and redis_dsn is None and not clean_override_sha
        else None
    )
    commit_sha = (
        clean_override_sha
        if clean_override_sha
        else (git_fp[0] if git_fp is not None else _resolve_git_commit(repo_root))
    )
    rulings = list_rulings(session, target.id) if target.id else []
    trusted_allowlist: set[str] = set()
    if not strict_gate:
        if target.id:
            trusted_allowlist.update(load_target_governance_allowlist(session, target.id))
        today = utc_today()
        active_by_node: dict[str, list[AuditRulingRead]] = {}
        for r in rulings:
            if _is_ruling_active(r, today):
                active_by_node.setdefault(r.node_id, []).append(r)
        for node_rulings in active_by_node.values():
            node_rulings.sort(key=_ruling_sort_key, reverse=True)
            latest = node_rulings[0]
            if latest.disposition in (
                "intentional_exception",
                "accepted_clean",
            ) and not _is_ruling_commit_stale(latest, commit_sha, git_present=has_git):
                for sc in latest.evidence_scope:
                    cleaned_sc = sc.strip().removeprefix("file:").lstrip("./")
                    if cleaned_sc:
                        trusted_allowlist.add(cleaned_sc)
    cache_key = (
        (
            str(repo_root),
            target.backend_subdir,
            target.frontend_subdir,
            resolved_truth_adapter,
            resolved_manip_adapter,
            resolved_disp_adapter,
            enabled_tokens,
            bool(strict_gate),
            tuple(sorted(trusted_allowlist)),
            git_fp[1],
            pre_scan_state[1],
            plugin_cache_sig,
        )
        if git_fp is not None
        else None
    )

    manipulator_executed: list[str] = []
    cached = _EXTRACTION_CACHE.get(cache_key) if cache_key is not None else None
    if cached is not None and cache_key is not None:
        _EXTRACTION_CACHE.move_to_end(cache_key)
        manipulator_executed = list(cached.manipulator_executed)
        commit_sha = cached.commit_sha
        obs_source = cached.obs_source
        coverage_complete = cached.coverage_complete
        all_nodes = [n.model_copy(deep=True) for n in cached.nodes]
        all_edges = [e.model_copy(deep=True) for e in cached.edges]
        chains = [c.model_copy(deep=True) for c in cached.chains]
        raw_findings = copy.deepcopy(cached.raw_findings)
        scan_notes = list(cached.notes)
        page_routes = cached.page_routes.model_copy(deep=True)
    else:
        with policy_tokens_scope(enabled_tokens):
            truth_res = t_adapter.extract(repo_root, target.backend_subdir, pg_dsn=pg_dsn)
            manip_res = m_adapter.extract(repo_root, target.backend_subdir, truth_res)
            manipulator_executed = run_manipulator_plugins(
                repo_root,
                target.backend_subdir,
                manip_res,
                plugins=discovered_specs,
                allow_local_plugins=allow_local_plugins,
                local_plugin_modules=local_plugin_modules,
                strict_plugins=strict_artifact_plugins,
            )
            _reconcile_post_plugin_node_states(manip_res)
            disp_res = d_adapter.extract(repo_root, target.frontend_subdir)

        obs_source = augment_redis_ephemeral_lineage(
            repo_root,
            target.backend_subdir,
            truth_res,
            manip_res,
            redis_dsn=redis_dsn,
        )
        coverage_complete = (
            truth_res.coverage_complete
            and manip_res.coverage_complete
            and disp_res.coverage_complete
        )

        call_outcomes: list[CallOutcome] = []
        cross_edges, chains, cross_findings = _solve_cross_tier_lineage(
            truth_res, manip_res, disp_res, outcomes_out=call_outcomes
        )
        page_routes = build_page_route_inventory(disp_res, call_outcomes)
        epistemic_params = inspect.signature(evaluate_epistemic_confabulation).parameters
        epistemic_kwargs: dict[str, object] = {"strict": strict_gate}
        if "trusted_allowlist" in epistemic_params:
            epistemic_kwargs["trusted_allowlist"] = trusted_allowlist
        epistemic_cov: list[bool] = []
        if "coverage_out" in epistemic_params:
            epistemic_kwargs["coverage_out"] = epistemic_cov
        confab_findings, confab_notes = evaluate_epistemic_confabulation(
            repo_root,
            target.backend_subdir,
            target.frontend_subdir,
            manip_res,
            disp_res,
            **epistemic_kwargs,  # type: ignore[arg-type]
        )
        if any(not c for c in epistemic_cov) or any(
            n.strip().lower().startswith("epistemic_coverage_incomplete:")
            or n.strip().lower() == "coverage_incomplete"
            for n in confab_notes
        ):
            coverage_complete = False
        all_nodes = sorted(
            [*truth_res.nodes, *manip_res.nodes, *disp_res.nodes],
            key=lambda n: (n.tier, n.subkind, n.id),
        )
        all_edges = sorted(
            [*manip_res.edges, *disp_res.edges, *cross_edges],
            key=lambda e: e.id,
        )
        for n in all_nodes:
            if (
                n.tier == "truth"
                and n.subkind in ("entity_store", "entitlement_spec")
                and n.read_by_count == 0
                and n.written_by_count == 0
            ):
                n.read_by_count = len(
                    {
                        e.source_id
                        for e in all_edges
                        if e.target_id == n.id and e.kind in ("reads_truth", "guards_truth")
                    }
                )
                n.written_by_count = len(
                    {
                        e.source_id
                        for e in all_edges
                        if e.target_id == n.id and e.kind == "writes_truth"
                    }
                )
        raw_findings = [
            *truth_res.findings,
            *manip_res.findings,
            *disp_res.findings,
            *cross_findings,
            *confab_findings,
        ]
        scan_notes = [*truth_res.notes, *manip_res.notes, *disp_res.notes, *confab_notes]
        if disp_res.unresolved_calls:
            scan_notes.append(
                f"{len(disp_res.unresolved_calls)} frontend HTTP call(s) have a path "
                "Wythe cannot work out, so no route is claimed for them; `wythe pages` lists each one."
            )
        if (
            profile_slug == "no-coverage-fallback"
            and (repo_root / "Package.swift").is_file()
            and not (repo_root / "Package.swift").is_symlink()
        ):
            swift_note = (
                "Swift Package.swift detected; optional plugin 'wythe-plugin-apple-ipc' "
                "is not installed (using partial no-coverage fallback)."
            )
            if swift_note not in scan_notes:
                scan_notes.append(swift_note)
        commit_sha = (
            clean_override_sha
            if clean_override_sha
            else (git_fp[0] if git_fp is not None else _resolve_git_commit(repo_root))
        )
        if cache_key is not None:
            _EXTRACTION_CACHE[cache_key] = _CachedStaticExtraction(
                commit_sha=commit_sha,
                obs_source=obs_source,
                coverage_complete=coverage_complete,
                nodes=[n.model_copy(deep=True) for n in all_nodes],
                edges=[e.model_copy(deep=True) for e in all_edges],
                chains=[c.model_copy(deep=True) for c in chains],
                raw_findings=copy.deepcopy(raw_findings),
                notes=list(scan_notes),
                page_routes=page_routes.model_copy(deep=True),
                manipulator_executed=tuple(manipulator_executed),
            )
            while len(_EXTRACTION_CACHE) > _EXTRACTION_CACHE_MAX:
                _EXTRACTION_CACHE.popitem(last=False)

    if plugin_failures:
        coverage_complete = False
    for p_note in plugin_load_notes:
        if p_note not in scan_notes:
            scan_notes.append(p_note)

    if probe_url:
        raw_findings, probe_note = apply_live_route_probe(
            raw_findings, probe_url, allow_remote=probe_allow_remote
        )
        obs_source = f"{obs_source}+http_probe"
        scan_notes.append(probe_note)

    dirty_count = _git_dirty_path_count(repo_root)

    legacy_summary = apply_legacy_snapshot_bridge(
        repo_root, target.legacy_snapshot_relpath, all_nodes
    )

    raw_findings = apply_rulings_and_store_purpose_checks(
        all_nodes,
        all_edges,
        raw_findings,
        rulings,
        strict_gate=strict_gate,
        current_commit=commit_sha,
        git_present=has_git,
    )

    findings, gate = evaluate_findings_and_gate(
        session,
        raw_findings,
        target_id=target.id or None,
        strict=strict_gate,
        coverage_complete=coverage_complete,
        extra_plugin_rules=plugin_rules,
    )

    observed = utc_now()
    digest = _compute_zoom1_content_digest(commit_sha, all_nodes, all_edges, findings, gate.verdict)

    stats = AtlasSummaryStats(
        truth_tables=sum(
            1
            for n in all_nodes
            if n.tier == "truth" and n.subkind in ("table", "entity_store", "entitlement_spec")
        ),
        sql_functions=sum(1 for n in all_nodes if n.tier == "truth" and n.subkind == "sql_function"),
        ephemeral_stores=sum(1 for n in all_nodes if n.tier == "truth" and n.subkind == "cache_store"),
        manipulator_routes=sum(
            1 for n in all_nodes if n.tier == "manipulate" and n.subkind in ("route", "ipc_handler")
        ),
        manipulator_services=sum(
            1
            for n in all_nodes
            if n.tier == "manipulate" and n.subkind not in ("route", "ipc_handler")
        ),
        display_pages=sum(
            1 for n in all_nodes if n.tier == "display" and n.subkind in ("page", "cli")
        ),
        display_hooks_and_clients=sum(
            1 for n in all_nodes if n.tier == "display" and n.subkind not in ("page", "cli")
        ),
        verified_edges=sum(1 for e in all_edges if e.verification == "verified"),
        end_to_end_chains=len(chains),
        clean_nodes=sum(1 for n in all_nodes if n.status == "clean"),
        flagged_nodes=sum(1 for n in all_nodes if n.status != "clean"),
        blocking_findings=sum(1 for f in findings if f.blocks_gate),
        warning_findings=sum(1 for f in findings if not f.blocks_gate),
    )

    profile_maturity = (
        resolved_maturity
        if resolved_maturity in ("implemented", "experimental", "planned")
        else "experimental"
    )
    report = TruthAtlasReport(
        target_slug=target.slug,
        target_name=target.name,
        repo_path=str(repo_root),
        stack_profile=target.stack_profile_slug,
        stack_profile_status=profile_maturity,  # type: ignore[arg-type]
        coverage_complete=coverage_complete,
        source_commit=commit_sha,
        worktree_dirty=None if dirty_count is None else dirty_count > 0,
        dirty_path_count=dirty_count,
        observed_at=observed,
        valid_until=valid_until_from(observed),
        observation_source=obs_source,
        content_digest=digest,
        scan_notes=scan_notes,
        summary=stats,
        nodes=all_nodes,
        edges=all_edges,
        chains=chains,
        findings=findings,
        gate=gate,
        legacy_bridge=legacy_summary,
        rulings=rulings,
        page_routes=page_routes,
    )

    zoom1_post_specs = [
        s
        for s in discovered_specs
        if s.kind != "stratum_inspector" and s.stratum_expand_hook is None
    ]
    stratum_post_specs = [
        s
        for s in discovered_specs
        if s.kind == "stratum_inspector" or s.stratum_expand_hook is not None
    ]

    zoom1_post_exec = run_post_scan_plugins(
        repo_root,
        report,
        plugins=zoom1_post_specs,
        allow_local_plugins=allow_local_plugins,
        local_plugin_modules=local_plugin_modules,
        strict_plugins=strict_artifact_plugins,
    )
    if not report.coverage_complete and coverage_complete:
        coverage_complete = False
    if zoom1_post_exec.findings or not coverage_complete:
        raw_findings = [*raw_findings, *zoom1_post_exec.findings]
        findings, gate = evaluate_findings_and_gate(
            session,
            raw_findings,
            target_id=target.id or None,
            strict=strict_gate,
            coverage_complete=coverage_complete,
            extra_plugin_rules=plugin_rules,
        )
        _apply_post_scan_findings_to_nodes(all_nodes, findings)
        stats.clean_nodes = sum(1 for n in all_nodes if n.status == "clean")
        stats.flagged_nodes = sum(1 for n in all_nodes if n.status != "clean")
        stats.blocking_findings = sum(1 for f in findings if f.blocks_gate)
        stats.warning_findings = sum(1 for f in findings if not f.blocks_gate)
        digest = _compute_zoom1_content_digest(
            commit_sha, all_nodes, all_edges, findings, gate.verdict
        )
        report.findings = findings
        report.gate = gate
        report.content_digest = digest

    stratum_post_exec = run_post_scan_plugins(
        repo_root,
        report,
        plugins=stratum_post_specs,
        allow_local_plugins=allow_local_plugins,
        local_plugin_modules=local_plugin_modules,
        strict_plugins=strict_artifact_plugins,
    )
    if not report.coverage_complete and coverage_complete:
        coverage_complete = False
    if stratum_post_exec.findings or not coverage_complete:
        # Preserve Zoom-1 `content_digest` invariance (`SECURITY.md:107-108`) while updating
        # findings, gate verdict, and flagged node counts for optional Z=2/Z=3 artifacts.
        raw_findings = [*raw_findings, *stratum_post_exec.findings]
        findings, gate = evaluate_findings_and_gate(
            session,
            raw_findings,
            target_id=target.id or None,
            strict=strict_gate,
            coverage_complete=coverage_complete,
            extra_plugin_rules=plugin_rules,
        )
        _apply_post_scan_findings_to_nodes(all_nodes, findings)
        stats.clean_nodes = sum(1 for n in all_nodes if n.status == "clean")
        stats.flagged_nodes = sum(1 for n in all_nodes if n.status != "clean")
        stats.blocking_findings = sum(1 for f in findings if f.blocks_gate)
        stats.warning_findings = sum(1 for f in findings if not f.blocks_gate)
        report.findings = findings
        report.gate = gate

    badge_executed = attach_zoom1_stratum_badges(
        repo_root,
        report,
        plugins=discovered_specs,
        allow_local_plugins=allow_local_plugins,
        local_plugin_modules=local_plugin_modules,
        strict_plugins=strict_artifact_plugins,
    )
    if not report.coverage_complete and coverage_complete:
        coverage_complete = False
        findings, gate = evaluate_findings_and_gate(
            session,
            raw_findings,
            target_id=target.id or None,
            strict=strict_gate,
            coverage_complete=False,
            extra_plugin_rules=plugin_rules,
        )
        report.findings = findings
        report.gate = gate

    report.plugin_runs = build_plugin_runs(
        discovered_specs,
        plugin_diagnostics,
        manipulator_executed=manipulator_executed or (),
        post_scan_execs=[zoom1_post_exec, stratum_post_exec],
        badge_executed=badge_executed or (),
        findings=report.findings,
        strict=strict_artifact_plugins,
    )

    post_scan_check = _inv_svc.capture_scan_input_state(session, target)
    if post_scan_check == pre_scan_state:
        _inv_svc._record_report_tree_sha(repo_root, report.content_digest, pre_scan_state[1])

    if persist_snapshot and target.id:
        snap = ScanSnapshot(
            target_id=target.id,
            source_commit=commit_sha,
            observation_source=obs_source,
            observed_at=observed,
            valid_until=report.valid_until,
            content_digest=digest,
            truth_node_count=sum(1 for n in all_nodes if n.tier == "truth"),
            manipulator_node_count=sum(1 for n in all_nodes if n.tier == "manipulate"),
            display_node_count=sum(1 for n in all_nodes if n.tier == "display"),
            verified_edge_count=stats.verified_edges,
            blocking_finding_count=stats.blocking_findings,
            warning_finding_count=stats.warning_findings,
            payload_json=report.model_dump_json(),
        )
        session.add(snap)
        session.commit()
        session.refresh(snap)
        report.snapshot_id = snap.id
        _inv_svc.record_persisted_snapshot_stamp(
            session,
            target,
            strict_gate=strict_gate,
            snapshot_id=snap.id,
            report=report,
            pre_scan_state=pre_scan_state,
            allow_local_plugins=allow_local_plugins,
            local_plugin_modules=local_plugin_modules,
        )

    return report
