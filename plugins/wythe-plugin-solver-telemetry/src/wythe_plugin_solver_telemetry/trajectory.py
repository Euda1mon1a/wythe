"""Solver Interior `Z=2` trajectory, Hopfield basin & worker attribution builder (#87)."""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from typing import Any, Literal

from app.schemas.atlas import (
    SolverBrickEnergySample,
    SolverFrustrationTransfer,
    SolverInteriorTelemetry,
    SolverTrajectoryKeyframe,
    SolverWorkerSample,
)
from wythe_plugin_solver_telemetry.ortools_hooks import (
    ParsedTelemetryBundle,
    SolutionTelemetrySnapshot,
)


@dataclass(frozen=True)
class _FallbackIncumbentStep:
    step_index: int
    wall_time: float
    objective: float
    best_bound: float | None = None
    worker: str = "portfolio"
    line_no: int | None = None


@dataclass(frozen=True)
class _IncumbentKeyframeMeta:
    kf_idx: int
    inc_ord: int
    step_n: int
    wall_time: float
    objective: float | None
    clock_label: str
    worker: str


def _worker_angle_rad(worker: str) -> float:
    digest = hashlib.sha256(worker.encode("utf-8")).digest()
    return (int.from_bytes(digest[:2], "big") / 65535.0) * (2.0 * math.pi)


def _compute_gap(obj: float | None, bound: float | None) -> tuple[float | None, float | None]:
    if obj is None or bound is None:
        return None, None
    gap = abs(bound - obj)
    ratio = gap / max(1.0, abs(obj), abs(bound))
    return round(gap, 6), round(ratio, 6)


def _infer_direction(
    explicit_dir: str | None,
    incumbents: tuple[Any, ...],
    bound_updates: tuple[Any, ...],
) -> Literal["maximize", "minimize", "unknown"]:
    if explicit_dir in ("maximize", "minimize"):
        return explicit_dir  # type: ignore[return-value]
    for step in (*incumbents, *bound_updates):
        obj = getattr(step, "objective", None)
        bnd = getattr(step, "best_bound", None)
        if obj is not None and bnd is not None and abs(bnd - obj) > 1e-9:
            return "maximize" if bnd > obj else "minimize"
    return "unknown"


def _format_num(value: float) -> str:
    if math.isfinite(value) and abs(value) < 1e15 and float(value).is_integer():
        return str(int(value))
    return f"{value:g}"


def _valid_line_no(raw: Any) -> int | None:
    if isinstance(raw, int) and not isinstance(raw, bool) and 1 <= raw <= 10_000_000:
        return int(raw)
    return None


def _make_incumbent_source_label(
    line_no: int | None,
    step_n: int,
    clock_lbl: str,
    obj: float | None,
    worker: str,
) -> str:
    prefix = f"line {line_no}: " if line_no is not None else ""
    best_txt = _format_num(obj) if obj is not None else "n/a"
    return f"{prefix}#{step_n} {clock_lbl} best:{best_txt} via {worker}"[:200]


def _make_bound_source_label(
    line_no: int | None,
    clock_lbl: str,
    obj: float | None,
    bnd: float | None,
    worker: str,
    is_proof: bool,
) -> str:
    prefix = f"line {line_no}: " if line_no is not None else ""
    best_txt = _format_num(obj) if obj is not None else "n/a"
    bnd_txt = _format_num(bnd) if bnd is not None else "n/a"
    kind_word = "proved" if is_proof else "bound"
    return f"{prefix}#Bound {clock_lbl} best:{best_txt} {kind_word}:{bnd_txt} via {worker}"[:200]


def _objectives_compatible(a: float | None, b: float | None) -> bool:
    if a is None or b is None:
        return True
    return math.isclose(a, b, rel_tol=1e-6, abs_tol=1e-6)


def _match_snapshots_to_keyframes(
    keyframes: list[SolverTrajectoryKeyframe],
    inc_meta: list[_IncumbentKeyframeMeta],
    snapshots: tuple[SolutionTelemetrySnapshot, ...],
) -> None:
    if not snapshots or not inc_meta:
        return
    matched: dict[int, SolutionTelemetrySnapshot] = {}
    used_snaps: set[int] = set()
    used_kfs: set[int] = set()

    for snap_idx, snap in enumerate(snapshots):
        if snap.solution_index is None:
            continue
        cand = next(
            (
                m
                for m in inc_meta
                if m.kf_idx not in used_kfs
                and m.step_n == snap.solution_index
                and _objectives_compatible(snap.objective, m.objective)
            ),
            None,
        )
        if cand is None:
            cand = next(
                (
                    m
                    for m in inc_meta
                    if m.kf_idx not in used_kfs
                    and m.inc_ord == snap.solution_index
                    and _objectives_compatible(snap.objective, m.objective)
                ),
                None,
            )
        if cand is not None:
            matched[cand.kf_idx] = snap
            used_kfs.add(cand.kf_idx)
            used_snaps.add(snap_idx)

    pairs: list[tuple[tuple[int, float, float, int, int], int, int]] = []
    for snap_idx, snap in enumerate(snapshots):
        if snap_idx in used_snaps:
            continue
        for m in inc_meta:
            if m.kf_idx in used_kfs:
                continue
            time_diff = abs(snap.wall_time - m.wall_time)
            if snap.objective is not None and m.objective is not None:
                obj_diff = abs(snap.objective - m.objective)
                score = (0 if obj_diff <= 1e-6 else 1, obj_diff, time_diff, snap_idx, m.kf_idx)
            else:
                score = (0, 0.0, time_diff, snap_idx, m.kf_idx)
            pairs.append((score, snap_idx, m.kf_idx))

    pairs.sort(key=lambda item: item[0])
    for _score, snap_idx, kf_idx in pairs:
        if snap_idx in used_snaps or kf_idx in used_kfs:
            continue
        matched[kf_idx] = snapshots[snap_idx]
        used_snaps.add(snap_idx)
        used_kfs.add(kf_idx)

    meta_by_kf = {m.kf_idx: m for m in inc_meta}
    for kf_idx, snap in matched.items():
        kf = keyframes[kf_idx]
        m = meta_by_kf[kf_idx]
        updates: dict[str, Any] = {
            "changed_choices": list(snap.changed_choices)[:24],
            "forced_ripples": list(snap.forced_ripples)[:24],
            "bricks": list(snap.bricks)[:32],
            "frustration_transfers": list(snap.frustration_transfers)[:24],
        }
        if kf.source_line is None and snap.line_no is not None:
            updates["source_line"] = snap.line_no
            updates["source_label"] = _make_incumbent_source_label(
                snap.line_no, m.step_n, m.clock_label, m.objective, m.worker
            )
        keyframes[kf_idx] = kf.model_copy(update=updates)


def build_solver_interior_telemetry(
    *,
    session: Any | None = None,
    run: Any | None = None,
    ast_profile: Any | None = None,
    telemetry_bundle: ParsedTelemetryBundle | None = None,
) -> SolverInteriorTelemetry:
    """Build deterministic `SolverInteriorTelemetry` for one solver invocation (`Z=2`)."""
    del ast_profile
    bundle = telemetry_bundle or ParsedTelemetryBundle()
    src = run if run is not None else session
    incumbents: tuple[Any, ...] = tuple(getattr(src, "incumbents", ()) or ()) if src else ()
    bound_updates: tuple[Any, ...] = tuple(getattr(src, "bound_updates", ()) or ()) if src else ()
    if not incumbents and not bound_updates and bundle.solution_snapshots:
        incumbents = tuple(
            _FallbackIncumbentStep(
                step_index=s.solution_index or (idx + 1),
                wall_time=s.wall_time,
                objective=s.objective,
                best_bound=s.best_bound,
                worker=s.worker,
                line_no=s.line_no,
            )
            for idx, s in enumerate(bundle.solution_snapshots)
            if s.objective is not None
        )
    subsolvers: tuple[str, ...] = tuple(
        getattr(src, "portfolio_subsolvers", ())
        or getattr(session, "portfolio_subsolvers", ())
        or ()
    )
    status = str(
        (getattr(src, "status", None) if run is not None else getattr(src, "final_status", None))
        or "RUNNING"
    ).upper()
    model_name = str(
        getattr(src, "model_name", None) or getattr(session, "model_name", None) or ""
    )[:120]
    workers_cfg = getattr(src, "workers_configured", None) or getattr(session, "workers_configured", None)
    eff_dir = _infer_direction(getattr(src, "optimization_direction", None), incumbents, bound_updates)

    raw_events: list[tuple[float, int, int, str, Any]] = []
    inc_sigs: set[tuple[float, int | None]] = set()
    for idx, inc in enumerate(incumbents):
        wt = max(0.0, float(getattr(inc, "wall_time", 0.0)))
        lno = getattr(inc, "line_no", None)
        inc_sigs.add((round(wt, 6), lno))
        raw_events.append((wt, 0, idx, "incumbent", inc))

    for idx, bnd in enumerate(bound_updates):
        wt = max(0.0, float(getattr(bnd, "wall_time", 0.0)))
        lno = getattr(bnd, "line_no", None)
        if (round(wt, 6), lno) in inc_sigs:
            continue
        raw_events.append((wt, 1, idx, "bound_tightening", bnd))

    raw_events.sort(key=lambda item: (item[0], item[1], item[2]))

    keyframes: list[SolverTrajectoryKeyframe] = []
    inc_meta: list[_IncumbentKeyframeMeta] = []
    basin_u, basin_v, energy_level = 0.0, 0.0, 0.85
    cur_obj: float | None = None
    cur_bnd: float | None = None
    first_gap: float | None = None
    inc_count_seen = 0
    total_inc = max(1, len(incumbents))

    if not raw_events or raw_events[0][0] > 0.0:
        keyframes.append(
            SolverTrajectoryKeyframe(
                step_index=0,
                event_kind="search_start",
                wall_time_sec=0.0,
                recorded_clock_label="0.00s",
                worker="portfolio",
                incumbent_objective=None,
                best_bound=None,
                gap_abs=None,
                gap_ratio=None,
                schedule_moved=False,
                basin_u=0.0,
                basin_v=0.0,
                energy_level=0.95,
                caption="Portfolio search initialized; exploring initial energy basin.",
                source_line=None,
                source_label="search_start @ 0.00s",
            )
        )

    worker_inc_counts: dict[str, int] = {}
    worker_bnd_counts: dict[str, int] = {}

    for wt, _pri, _ord, kind, ev_obj in raw_events:
        worker = str(getattr(ev_obj, "worker", "portfolio") or "portfolio")[:80]
        clock_lbl = f"{wt:.2f}s"
        line_no = _valid_line_no(getattr(ev_obj, "line_no", None))
        if kind == "incumbent":
            inc_count_seen += 1
            worker_inc_counts[worker] = worker_inc_counts.get(worker, 0) + 1
            cur_obj = getattr(ev_obj, "objective", cur_obj)
            bnd_ev = getattr(ev_obj, "best_bound", None)
            if bnd_ev is not None:
                cur_bnd = bnd_ev
            gap_abs, gap_ratio = _compute_gap(cur_obj, cur_bnd)
            if first_gap is None and gap_abs is not None and gap_abs > 0:
                first_gap = gap_abs
            frac_rem = max(0.05, 1.0 - (inc_count_seen / (total_inc + 0.5)))
            angle = _worker_angle_rad(worker)
            basin_u = round(max(-0.95, min(0.95, math.cos(angle) * frac_rem * 0.8)), 4)
            basin_v = round(max(-0.95, min(0.95, math.sin(angle) * frac_rem * 0.8)), 4)
            if first_gap and gap_abs is not None:
                energy_level = round(max(0.05, min(0.9, gap_abs / first_gap * 0.75 + 0.08)), 4)
            else:
                energy_level = round(max(0.08, 0.85 * frac_rem), 4)
            step_n = int(getattr(ev_obj, "step_index", inc_count_seen))
            kf_idx = len(keyframes)
            keyframes.append(
                SolverTrajectoryKeyframe(
                    step_index=kf_idx,
                    event_kind="incumbent",
                    wall_time_sec=wt,
                    recorded_clock_label=clock_lbl,
                    worker=worker,
                    incumbent_objective=cur_obj,
                    best_bound=cur_bnd,
                    gap_abs=gap_abs,
                    gap_ratio=gap_ratio,
                    schedule_moved=True,
                    basin_u=basin_u,
                    basin_v=basin_v,
                    energy_level=energy_level,
                    caption=f"#{step_n} New best schedule ({cur_obj:g}) via {worker}; bound={cur_bnd if cur_bnd is not None else 'n/a'}.",
                    source_line=line_no,
                    source_label=_make_incumbent_source_label(line_no, step_n, clock_lbl, cur_obj, worker),
                )
            )
            inc_meta.append(
                _IncumbentKeyframeMeta(
                    kf_idx=kf_idx,
                    inc_ord=inc_count_seen,
                    step_n=step_n,
                    wall_time=wt,
                    objective=cur_obj,
                    clock_label=clock_lbl,
                    worker=worker,
                )
            )
        else:
            # Pure bound tightening: best incumbent schedule stays STRICTLY STATIONARY!
            worker_bnd_counts[worker] = worker_bnd_counts.get(worker, 0) + 1
            if ev_obj.objective is not None and cur_obj is None:
                cur_obj = ev_obj.objective
            cur_bnd = getattr(ev_obj, "best_bound", cur_bnd)
            gap_abs, gap_ratio = _compute_gap(cur_obj, cur_bnd)
            is_proof = bool(gap_abs == 0.0 and cur_obj is not None)
            keyframes.append(
                SolverTrajectoryKeyframe(
                    step_index=len(keyframes),
                    event_kind="optimal_proof" if is_proof else "bound_tightening",
                    wall_time_sec=wt,
                    recorded_clock_label=clock_lbl,
                    worker=worker,
                    incumbent_objective=cur_obj,
                    best_bound=cur_bnd,
                    gap_abs=gap_abs,
                    gap_ratio=gap_ratio,
                    schedule_moved=False,
                    basin_u=basin_u,
                    basin_v=basin_v,
                    energy_level=energy_level,
                    caption=(
                        f"Optimal proved by {worker} — bound met best schedule at {cur_obj:g}."
                        if is_proof
                        else f"Bound tightened to {cur_bnd:g} by {worker} (best schedule unchanged at {cur_obj if cur_obj is not None else 'n/a'})."
                    ),
                    source_line=line_no,
                    source_label=_make_bound_source_label(
                        line_no, clock_lbl, cur_obj, cur_bnd, worker, is_proof
                    ),
                )
            )

    fin_obj = (
        getattr(src, "objective", None) if run is not None else getattr(src, "final_objective", None)
    )
    if fin_obj is None:
        fin_obj = cur_obj
    fin_bnd = (
        getattr(src, "best_bound", None) if run is not None else getattr(src, "final_best_bound", None)
    )
    if fin_bnd is None:
        fin_bnd = cur_bnd
    fin_wt = (
        getattr(src, "walltime", None) if run is not None else getattr(src, "final_walltime", None)
    ) or getattr(src, "max_observed_walltime", 0.0) or (keyframes[-1].wall_time_sec if keyframes else 0.0)

    optimal_proved = status == "OPTIMAL"
    if optimal_proved and (not keyframes or keyframes[-1].event_kind != "optimal_proof"):
        gap_a, gap_r = _compute_gap(fin_obj, fin_bnd if fin_bnd is not None else fin_obj)
        fin_obj_txt = _format_num(fin_obj) if fin_obj is not None else "n/a"
        keyframes.append(
            SolverTrajectoryKeyframe(
                step_index=len(keyframes),
                event_kind="optimal_proof",
                wall_time_sec=max(0.0, float(fin_wt)),
                recorded_clock_label=f"{float(fin_wt):.2f}s",
                worker=keyframes[-1].worker if keyframes else "portfolio",
                incumbent_objective=fin_obj,
                best_bound=fin_bnd if fin_bnd is not None else fin_obj,
                gap_abs=0.0 if gap_a is None else gap_a,
                gap_ratio=0.0 if gap_r is None else gap_r,
                schedule_moved=False,
                basin_u=basin_u,
                basin_v=basin_v,
                energy_level=energy_level,
                caption="Optimality proved — zero gap between best schedule and proved bound.",
                source_line=None,
                source_label=f"summary {float(fin_wt):.2f}s OPTIMAL best:{fin_obj_txt}"[:200],
            )
        )
    elif status in ("INFEASIBLE", "MODEL_INVALID") and (not keyframes or keyframes[-1].event_kind != "halt"):
        keyframes.append(
            SolverTrajectoryKeyframe(
                step_index=len(keyframes),
                event_kind="halt",
                wall_time_sec=max(0.0, float(fin_wt)),
                recorded_clock_label=f"{float(fin_wt):.2f}s",
                worker="presolve" if status == "INFEASIBLE" else "validator",
                incumbent_objective=fin_obj,
                best_bound=fin_bnd,
                gap_abs=None,
                gap_ratio=None,
                schedule_moved=False,
                basin_u=basin_u,
                basin_v=basin_v,
                energy_level=0.98,
                caption=f"Solver halted with status {status}.",
                source_line=None,
                source_label=f"summary {float(fin_wt):.2f}s {status}"[:200],
            )
        )

    _match_snapshots_to_keyframes(keyframes, inc_meta, bundle.solution_snapshots)

    hz_by_worker: dict[str, float] = {}
    for sample in bundle.conflict_samples:
        hz_by_worker[sample.worker] = max(hz_by_worker.get(sample.worker, 0.0), sample.conflicts_hz)

    all_worker_names = list(
        dict.fromkeys([*worker_inc_counts.keys(), *worker_bnd_counts.keys(), *subsolvers, *hz_by_worker.keys()])
    )[:32]
    total_contributions = max(1, sum(worker_inc_counts.values()) + sum(worker_bnd_counts.values()))
    workers: list[SolverWorkerSample] = []
    for wn in all_worker_names:
        in_c = worker_inc_counts.get(wn, 0)
        bn_c = worker_bnd_counts.get(wn, 0)
        acc_t = bundle.worker_lns_stats.get(wn)
        role = "lns" if "lns" in wn.lower() else ("bound" if bn_c > in_c or "lp" in wn.lower() or "reduced" in wn.lower() else "portfolio")
        workers.append(
            SolverWorkerSample(
                worker=wn,
                role=role,
                incumbents_found=in_c,
                bound_tightenings=bn_c,
                share_ratio=round((in_c + bn_c) / total_contributions, 4),
                accepted_moves=acc_t[0] if acc_t else None,
                trial_moves=acc_t[1] if acc_t else None,
                conflicts_hz=hz_by_worker.get(wn),
            )
        )

    if bundle.telemetry_tier == "stock_log" or not bundle.bricks:
        bricks: list[SolverBrickEnergySample] = []
    elif bundle.solution_snapshots and bundle.solution_snapshots[-1].bricks:
        bricks = [bundle.bricks.get(b.brick_id, b) for b in bundle.solution_snapshots[-1].bricks][:64]
    else:
        bricks = list(bundle.bricks.values())[:64]

    if bundle.solution_snapshots and (
        bundle.solution_snapshots[-1].has_transfers_field
        or any(s.frustration_transfers for s in bundle.solution_snapshots)
    ):
        top_transfers: list[SolverFrustrationTransfer] = list(
            bundle.solution_snapshots[-1].frustration_transfers
        )[:48]
    else:
        top_transfers = list(bundle.transfers)[:48]

    return SolverInteriorTelemetry(
        telemetry_tier=bundle.telemetry_tier,
        optimization_direction=eff_dir,
        status=status,
        model_name=model_name,
        workers_configured=workers_cfg,
        best_objective=fin_obj,
        best_bound=fin_bnd,
        optimal_proved=optimal_proved,
        automated_security_audit=False,
        workers=workers,
        bricks=bricks,
        frustration_transfers=top_transfers,
        keyframes=keyframes[:256],
    )
