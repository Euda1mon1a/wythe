"""Declarative Solver Kit stage loader, 3-tier Atlas binder, and runtime tracker.

Binds arbitrary user-supplied JSON stage kits onto real scanned `TruthAtlasReport`
nodes/edges and tracks observed execution state across logs and OTLP spans
without hardcoding domain or repository internals.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from app.schemas.atlas import (
    AtlasNode,
    ChronicleFrame,
    TierKind,
    TruthAtlasReport,
    validate_semantic_atlas_id,
)
from wythe_plugin_solver_chronicle.log_parser import (
    ParsedSolverSession,
    describe_solver_progress,
    read_safe_companion_text,
)
from wythe_plugin_solver_chronicle.otel_correlator import CorrelatedTraceBundle, CorrelatedTraceSpan

_CLOCK_TS_RE = re.compile(r"\b(\d{2}:\d{2}:\d{2})\b")
_CPSAT_TIME_RE = re.compile(r"^#(?:\d+|Bound|Done|Model)\s+([\d.]+)s\b", re.IGNORECASE)


def _as_str_tuple(raw: Any) -> tuple[str, ...]:
    if not isinstance(raw, list):
        return ()
    return tuple(str(x).strip() for x in raw if isinstance(x, str) and x.strip())


def _compile_marker_pattern(marker: str) -> re.Pattern[str]:
    if marker.startswith("re:"):
        return re.compile(marker[3:], re.IGNORECASE)
    parts: list[str] = []
    idx = 0
    while idx < len(marker):
        if marker[idx : idx + 2] == "%d":
            parts.append(r"\d+")
            idx += 2
        elif marker[idx : idx + 2] == "%s":
            parts.append(r"[^\n]{1,80}?")
            idx += 2
        else:
            parts.append(re.escape(marker[idx]))
            idx += 1
    return re.compile("".join(parts), re.IGNORECASE)


def _extract_time_label(line: str) -> str | None:
    cm = _CPSAT_TIME_RE.match(line.strip())
    if cm:
        return f"{float(cm.group(1)):.2f}s"
    tm = _CLOCK_TS_RE.search(line)
    if tm:
        return tm.group(1)
    return None


@dataclass(frozen=True)
class SolverKitStageSpec:
    stage_id: str
    label: str
    tier: TierKind = "manipulate"
    summary: str = ""
    source_paths: tuple[str, ...] = ()
    symbol_hints: tuple[str, ...] = ()
    truth_tables: tuple[str, ...] = ()
    route_hints: tuple[str, ...] = ()
    focus_node_ids: tuple[str, ...] = ()
    highlight_edge_ids: tuple[str, ...] = ()
    log_markers: tuple[str, ...] = ()
    otel_span_names: tuple[str, ...] = ()
    edge_kinds: tuple[str, ...] = ()
    verifies_stage: bool = False
    is_solver_stage: bool = False


@dataclass(frozen=True)
class SolverKitSpec:
    kit_name: str
    action_label: str
    summary: str
    stages: tuple[SolverKitStageSpec, ...]


@dataclass(frozen=True)
class ResolvedStageBinding:
    stage: SolverKitStageSpec
    focus_node_ids: tuple[str, ...]
    highlight_edge_ids: tuple[str, ...]
    unresolved_stage_key: bool


def _parse_stage_item(idx: int, item: dict[str, Any]) -> SolverKitStageSpec:
    raw_id = str(
        item.get("stage_id") or item.get("phase_key") or item.get("key") or item.get("id") or f"stage-{idx + 1}"
    ).strip()
    stage_id = validate_semantic_atlas_id(raw_id[:64], field_name="stage_id")
    label = str(item.get("label") or item.get("phase_label") or item.get("title") or stage_id).strip()[:120]
    raw_tier = str(item.get("tier") or "manipulate").strip().lower()
    tier: TierKind = raw_tier if raw_tier in ("truth", "manipulate", "display") else "manipulate"  # type: ignore[assignment]
    markers = _as_str_tuple(item.get("log_markers") or item.get("markers") or item.get("log_patterns"))
    is_solver = bool(
        item.get("is_solver_stage")
        or any("cp-sat" in m.lower() or "solver" in m.lower() for m in markers)
        or "solver" in label.lower()
    )
    return SolverKitStageSpec(
        stage_id=stage_id,
        label=label,
        tier=tier,
        summary=str(item.get("summary") or item.get("description") or "").strip()[:380],
        source_paths=_as_str_tuple(item.get("source_paths") or item.get("file_hints") or item.get("files") or item.get("paths")),
        symbol_hints=_as_str_tuple(item.get("symbol_hints") or item.get("symbols") or item.get("functions")),
        truth_tables=_as_str_tuple(item.get("truth_tables") or item.get("table_hints") or item.get("tables")),
        route_hints=_as_str_tuple(item.get("route_hints") or item.get("routes") or item.get("endpoints")),
        focus_node_ids=_as_str_tuple(item.get("focus_node_ids")),
        highlight_edge_ids=_as_str_tuple(item.get("highlight_edge_ids")),
        log_markers=markers,
        otel_span_names=_as_str_tuple(item.get("otel_span_names") or item.get("span_names") or item.get("spans")),
        edge_kinds=_as_str_tuple(item.get("edge_kinds")),
        verifies_stage=bool(item.get("verifies_stage") or item.get("is_verification")),
        is_solver_stage=is_solver,
    )


def load_solver_kit_spec(
    kit_path: str | Path,
    *,
    repo_root: Path | None = None,
    allow_external: bool = False,
) -> SolverKitSpec:
    """Safely load and validate a declarative Solver Kit JSON blueprint."""
    raw_text = read_safe_companion_text(kit_path, repo_root=repo_root, allow_external=allow_external)
    parsed = json.loads(raw_text)
    if not isinstance(parsed, dict):
        raise TypeError("Solver Kit JSON must decode to a JSON object.")

    container = parsed
    kit_name = str(parsed.get("kit_name") or "").strip()
    if "stages" not in parsed:
        sub_kits = [
            (k, v)
            for k, v in parsed.items()
            if isinstance(v, dict) and isinstance(v.get("stages"), list)
        ]
        if len(sub_kits) != 1:
            raise ValueError("Solver Kit JSON must declare `stages` (or a single named stage-map object).")
        kit_name = kit_name or sub_kits[0][0]
        container = sub_kits[0][1]
    kit_name = str(container.get("kit_name") or kit_name or Path(kit_path).stem).strip()[:80]
    action_label = str(container.get("action_label") or "Follow a solve").strip()[:120]
    summary = str(container.get("summary") or container.get("description") or "").strip()[:300]
    raw_stages = container.get("stages")
    if not isinstance(raw_stages, list) or not (1 <= len(raw_stages) <= 32):
        raise ValueError("Solver Kit `stages` must contain 1..32 stage objects.")
    stages = tuple(_parse_stage_item(i, item) for i, item in enumerate(raw_stages) if isinstance(item, dict))
    if not stages:
        raise ValueError("Solver Kit `stages` contained no valid stage definitions.")
    return SolverKitSpec(kit_name=kit_name, action_label=action_label, summary=summary, stages=stages)


def _node_matches_path(node: AtlasNode, path_hint: str) -> bool:
    norm_node = node.source_file.replace("\\", "/").lstrip("./")
    norm_hint = path_hint.replace("\\", "/").lstrip("./")
    return norm_node == norm_hint or norm_node.endswith("/" + norm_hint) or norm_hint in norm_node


def _node_matches_table(node: AtlasNode, tbl: str) -> bool:
    if node.tier != "truth":
        return False
    low_t = tbl.lower().removeprefix("t:")
    return node.id.lower() in (tbl.lower(), f"t:{low_t}") or node.label.lower() == low_t


def resolve_stage_atlas_bindings(
    report: TruthAtlasReport,
    kit: SolverKitSpec,
) -> list[ResolvedStageBinding]:
    """Bind each declarative kit stage onto real `TruthAtlasReport` nodes and edges."""
    nodes_by_id: dict[str, AtlasNode] = {n.id: n for n in report.nodes}
    bindings: list[ResolvedStageBinding] = []
    for st in kit.stages:
        matched_ids: list[str] = [nid for nid in st.focus_node_ids if nid in nodes_by_id]
        truth_ids: list[str] = [
            n.id for n in report.nodes if any(_node_matches_table(n, t) for t in st.truth_tables)
        ]
        code_candidates: list[AtlasNode] = (
            [n for n in report.nodes if any(_node_matches_path(n, p) for p in st.source_paths)]
            if st.source_paths
            else list(report.nodes)
        )
        sym_matched: list[str] = []
        if st.symbol_hints:
            hints_l = [h.lower() for h in st.symbol_hints]
            candidate_ids = {n.id for n in code_candidates}
            edge_syms_by_node: dict[str, list[str]] = {}
            for edge in report.edges:
                if edge.symbol_links:
                    if edge.source_id in candidate_ids:
                        edge_syms_by_node.setdefault(edge.source_id, []).extend(edge.symbol_links)
                    if edge.target_id in candidate_ids:
                        edge_syms_by_node.setdefault(edge.target_id, []).extend(edge.symbol_links)
            for n in code_candidates:
                edge_hay = " ".join(edge_syms_by_node.get(n.id, ()))
                hay = f"{n.id} {n.label} {n.summary} {edge_hay}".lower()
                if any(h in hay for h in hints_l):
                    sym_matched.append(n.id)
        if sym_matched:
            matched_ids.extend(sym_matched)
            if st.source_paths:
                matched_ids.extend(n.id for n in code_candidates)
        elif st.source_paths:
            matched_ids.extend(n.id for n in code_candidates)

        if st.route_hints:
            for n in report.nodes:
                if any(rh in hp or rh in n.label for rh in st.route_hints for hp in n.http_paths):
                    matched_ids.append(n.id)
        matched_ids.extend(truth_ids)
        unique_nodes = tuple(dict.fromkeys(matched_ids))[:80]
        node_set = set(unique_nodes)
        truth_set = set(truth_ids)

        edge_ids: list[str] = list(st.highlight_edge_ids)
        kind_filter = set(st.edge_kinds)
        for edge in report.edges:
            if kind_filter and edge.kind not in kind_filter:
                continue
            if edge.source_id in node_set and (edge.target_id in node_set or edge.target_id in truth_set):
                edge_ids.append(edge.id)
        unique_edges = tuple(dict.fromkeys(edge_ids))[:120]
        bindings.append(
            ResolvedStageBinding(
                stage=st,
                focus_node_ids=unique_nodes,
                highlight_edge_ids=unique_edges,
                unresolved_stage_key=not unique_nodes,
            )
        )
    return bindings


@dataclass
class _StageRuntimeState:
    hit_lines: list[str] = field(default_factory=list)
    trace_spans: list[CorrelatedTraceSpan] = field(default_factory=list)
    observed_at_label: str | None = None
    last_marker_time_label: str | None = None
    run_index_seen: int | None = None


def _optional_solver_telemetry(
    *,
    session: ParsedSolverSession | None,
    run: Any | None,
    ast_profile: Any | None,
) -> Any | None:
    try:
        from wythe_plugin_solver_telemetry.ortools_hooks import (
            ParsedTelemetryBundle,
            parse_telemetry_jsonl_lines,
        )
        from wythe_plugin_solver_telemetry.trajectory import (
            build_solver_interior_telemetry,
        )
    except ImportError:
        return None
    raw_ev = getattr(session, "telemetry_events", ()) if session is not None else ()
    bundle = parse_telemetry_jsonl_lines(raw_ev) if raw_ev else ParsedTelemetryBundle()
    return build_solver_interior_telemetry(
        session=session,
        run=run,
        ast_profile=ast_profile,
        telemetry_bundle=bundle,
    )


class SolverKitTracker:
    """Tracks ordered execution of declarative kit stages across logs and OTLP spans."""

    def __init__(self, kit: SolverKitSpec, bindings: list[ResolvedStageBinding]) -> None:
        self.kit = kit
        self.bindings = bindings
        self._patterns: list[list[re.Pattern[str]]] = [
            [_compile_marker_pattern(m) for m in b.stage.log_markers] for b in bindings
        ]
        self._states: list[_StageRuntimeState] = [_StageRuntimeState() for _ in bindings]
        self._line_count = 0
        self._highest_hit_idx = -1
        self._solve_run_counter = 0

    def ingest_line(self, raw_line: str) -> None:
        line = raw_line.strip()
        if not line:
            return
        self._line_count += 1
        lower = line.lower()
        if lower.startswith("starting cp-sat solver"):
            self._solve_run_counter += 1
        ts_lbl = _extract_time_label(line)
        for idx, pats in enumerate(self._patterns):
            if any(p.search(line) for p in pats):
                st = self._states[idx]
                st.hit_lines.append(line[:220])
                if ts_lbl and not st.observed_at_label:
                    st.observed_at_label = ts_lbl
                if ts_lbl:
                    st.last_marker_time_label = ts_lbl
                if self.bindings[idx].stage.is_solver_stage and st.run_index_seen is None:
                    st.run_index_seen = max(1, self._solve_run_counter)
                self._highest_hit_idx = max(self._highest_hit_idx, idx)

    def ingest_trace_bundle(self, bundle: CorrelatedTraceBundle | None) -> None:
        if bundle is None or not bundle.spans:
            return
        for sp in bundle.spans:
            for idx, b in enumerate(self.bindings):
                hint_hit = sp.stage_hint and sp.stage_hint == b.stage.stage_id
                name_hit = any(pat.lower() in sp.span_name.lower() for pat in b.stage.otel_span_names)
                if hint_hit or name_hit:
                    st = self._states[idx]
                    st.trace_spans.append(sp)
                    if sp.start_label and not st.observed_at_label:
                        st.observed_at_label = sp.start_label
                    self._highest_hit_idx = max(self._highest_hit_idx, idx)

    def build_frames(
        self,
        *,
        session: ParsedSolverSession | None,
        halted: bool,
        halt_reason: str | None,
        clean_plain_fn: Any,
        ast_profile: Any | None = None,
    ) -> tuple[list[ChronicleFrame], int, str, str, Literal["live_stream", "log_replay", "static_blueprint", "mixed_trace_log"]]:
        has_logs = self._line_count > 0 or (session is not None and session.line_count > 0)
        has_traces = any(bool(s.trace_spans) for s in self._states)
        input_mode: Literal["live_stream", "log_replay", "static_blueprint", "mixed_trace_log"]
        if has_traces:
            input_mode = "mixed_trace_log"
        elif has_logs:
            input_mode = "log_replay"
        else:
            input_mode = "static_blueprint"

        runs_by_idx = {r.run_index: r for r in session.solver_runs} if session else {}
        solver_stage_indices = [i for i, b in enumerate(self.bindings) if b.stage.is_solver_stage]
        frames: list[ChronicleFrame] = []
        failed_idx: int | None = None

        for i, b in enumerate(self.bindings):
            st = self._states[i]
            matched_run = None
            if b.stage.is_solver_stage and session is not None:
                run_pos = st.run_index_seen or (solver_stage_indices.index(i) + 1 if i in solver_stage_indices else 1)
                matched_run = runs_by_idx.get(run_pos)

            observed = bool(st.hit_lines or st.trace_spans or matched_run is not None)
            span_err = any(sp.status_code == "error" for sp in st.trace_spans)
            run_failed = matched_run is not None and matched_run.status in ("MODEL_INVALID", "INFEASIBLE")
            run_unknown = matched_run is not None and matched_run.status == "UNKNOWN"
            run_still_running = matched_run is not None and matched_run.status is None

            ev_status: Literal["observed_log", "observed_trace", "source_inferred", "pending"]
            if st.hit_lines or matched_run is not None:
                ev_status = "observed_log"
            elif st.trace_spans:
                ev_status = "observed_trace"
            elif not has_logs and not has_traces:
                ev_status = "source_inferred"
            else:
                ev_status = "pending"

            if span_err or run_failed:
                f_status: Literal["ok", "warning", "failed", "pending"] = "failed"
                ver_status: Literal["verified", "pending", "unverified", "not_applicable"] = "unverified"
                if failed_idx is None:
                    failed_idx = i
            elif failed_idx is not None:
                f_status = "pending"
                ver_status = "pending"
                ev_status = "pending"
            elif not has_logs and not has_traces:
                f_status = "pending"
                ver_status = "not_applicable"
            elif run_unknown:
                f_status = "warning"
                ver_status = "unverified"
            elif run_still_running or (
                i == self._highest_hit_idx
                and session is not None
                and session.final_status is None
                and not has_traces
                and (
                    b.stage.is_solver_stage
                    or any(r.status is None for r in session.solver_runs)
                    or i < len(self.bindings) - 1
                )
            ):
                f_status = "pending"
                ver_status = "pending"
            elif matched_run is not None and matched_run.status == "FEASIBLE":
                gap = (
                    matched_run.objective is not None
                    and matched_run.best_bound is not None
                    and abs(matched_run.objective - matched_run.best_bound) > 1e-9
                )
                f_status = "warning" if gap else "ok"
                ver_status = "unverified" if gap else "verified"
            elif observed or i < self._highest_hit_idx:
                f_status = "ok"
                ver_status = "verified" if (b.stage.verifies_stage or (matched_run and matched_run.status == "OPTIMAL")) else "not_applicable"
            else:
                f_status = "pending"
                ver_status = "pending"

            substeps: list[str] = []
            for sp in st.trace_spans[:4]:
                dur = f" ({sp.duration_ms:.1f}ms)" if sp.duration_ms is not None else ""
                substeps.append(clean_plain_fn(f"OTel [{sp.service_name}] {sp.span_name}{dur}", 220))
            if matched_run is not None:
                st_str = matched_run.status or "RUNNING"
                obj_s = f"{matched_run.objective:g}" if matched_run.objective is not None else "n/a"
                bnd_s = f"{matched_run.best_bound:g}" if matched_run.best_bound is not None else "n/a"
                substeps.append(
                    f"CP-SAT Run #{matched_run.run_index}: status={st_str}, best={obj_s}, bound={bnd_s}"
                )
                if matched_run.incumbents:
                    inc_last = matched_run.incumbents[-1]
                    substeps.append(
                        f"{len(matched_run.incumbents)} incumbent(s); latest #{inc_last.step_index} @ {inc_last.wall_time:.2f}s ({inc_last.worker})"
                    )
            for hl in st.hit_lines[:4]:
                substeps.append(clean_plain_fn(f"Log: {hl}", 220))
            if not substeps:
                substeps.append(
                    clean_plain_fn(
                        b.stage.summary or f"Mapped {len(b.focus_node_ids)} Atlas node(s).",
                        220,
                    )
                )
            if b.unresolved_stage_key:
                substeps.append("Note: no Atlas nodes matched stage source/table hints on current branch.")

            last_imp: float | None = None
            if matched_run is not None and matched_run.incumbents:
                last_imp = matched_run.incumbents[-1].wall_time
            elif st.observed_at_label and st.observed_at_label.endswith("s"):
                try:
                    last_imp = float(st.observed_at_label[:-1])
                except ValueError:
                    last_imp = None

            if f_status == "failed" and halt_reason:
                cap = halt_reason
            elif st.hit_lines:
                cap = st.hit_lines[-1]
            elif matched_run is not None:
                cap = f"CP-SAT {matched_run.status or 'searching'}: best={matched_run.objective if matched_run.objective is not None else 'n/a'}, bound={matched_run.best_bound if matched_run.best_bound is not None else 'n/a'}"
            elif st.trace_spans:
                cap = f"Observed via {len(st.trace_spans)} OTel span(s) in {st.trace_spans[0].service_name}"
            else:
                cap = b.stage.summary or b.stage.label

            solver_tel = (
                _optional_solver_telemetry(session=session, run=matched_run, ast_profile=ast_profile)
                if b.stage.is_solver_stage and matched_run is not None
                else None
            )
            frames.append(
                ChronicleFrame(
                    phase_index=i,
                    phase_key=b.stage.stage_id,
                    phase_label=clean_plain_fn(f"[{i + 1}.{b.stage.stage_id}] {b.stage.label}", 118),
                    tier=b.stage.tier,
                    focus_node_ids=list(b.focus_node_ids),
                    highlight_edge_ids=list(b.highlight_edge_ids),
                    status=f_status,
                    caption=clean_plain_fn(cap, 385),
                    substeps=substeps[:12],
                    evidence_status=ev_status,
                    verification_status=ver_status,
                    observed_at_label=st.last_marker_time_label or st.observed_at_label,
                    last_improvement_sec=last_imp,
                    solver_telemetry=solver_tel,
                )
            )

        active_idx = failed_idx if failed_idx is not None else max(self._highest_hit_idx, 0)
        headline, ver_summary = describe_solver_progress(session)
        if not has_logs and not has_traces:
            headline = f"{self.kit.kit_name}: static pipeline ready ({len(frames)} stages mapped)"
            ver_summary = "Static blueprint — attach a log or trace to observe a run"
        elif (
            session
            and session.final_status == "OPTIMAL"
            and any(
                f.verification_status == "verified" and b.stage.verifies_stage
                for f, b in zip(frames, self.bindings, strict=True)
            )
        ):
            ver_summary = "Verified optimal + stage validation gate passed"
        return frames, active_idx, headline, ver_summary, input_mode
