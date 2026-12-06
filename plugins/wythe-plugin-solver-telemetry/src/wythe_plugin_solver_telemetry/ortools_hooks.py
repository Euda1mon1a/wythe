"""Tier 2/3 passive JSONL readers for CP-SAT callbacks, LNS frustration, and Ising macro-spins.

Strictly passive: reads existing JSONL telemetry artifacts without executing target code.
All diagnostics set `automated_security_audit=False` (`SECURITY.md`).
"""

from __future__ import annotations

import json
import math
import os
import stat
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Literal

from app.schemas.atlas import (
    SolverBrickEnergySample,
    SolverFrustrationTransfer,
    sanitize_viewport_plain_text,
)

MAX_TELEMETRY_BYTES: Final[int] = 16 * 1024 * 1024
_SNAPSHOT_EVENT_NAMES: Final[frozenset[str]] = frozenset(
    {"incumbent", "incumbent_snapshot", "solution_snapshot"}
)


@dataclass(frozen=True)
class ConflictRateSample:
    wall_time: float
    conflicts_hz: float
    branches_hz: float = 0.0
    worker: str = "portfolio"


@dataclass(frozen=True)
class SolutionTelemetrySnapshot:
    solution_index: int | None = None
    wall_time: float = 0.0
    objective: float | None = None
    best_bound: float | None = None
    worker: str = "portfolio"
    line_no: int | None = None
    changed_choices: tuple[str, ...] = ()
    forced_ripples: tuple[str, ...] = ()
    bricks: tuple[SolverBrickEnergySample, ...] = ()
    frustration_transfers: tuple[SolverFrustrationTransfer, ...] = ()
    has_transfers_field: bool = False


@dataclass(frozen=True)
class ParsedTelemetryBundle:
    telemetry_tier: Literal["stock_log", "python_callback", "cpp_instrumentation"] = "stock_log"
    automated_security_audit: Literal[False] = False
    raw_events: tuple[dict[str, Any], ...] = ()
    bricks: dict[str, SolverBrickEnergySample] = field(default_factory=dict)
    transfers: list[SolverFrustrationTransfer] = field(default_factory=list)
    conflict_samples: list[ConflictRateSample] = field(default_factory=list)
    worker_lns_stats: dict[str, tuple[int, int]] = field(default_factory=dict)
    soft_slack_detected: bool = False
    solution_snapshots: tuple[SolutionTelemetrySnapshot, ...] = ()


def _clamp_unit(val: float) -> float:
    return max(-1.0, min(1.0, float(val)))


def _clamp_01(val: float) -> float:
    return max(0.0, min(1.0, float(val)))


def read_safe_telemetry_jsonl(
    raw_path: str | Path,
    *,
    repo_root: Path | None = None,
    allow_external: bool = False,
) -> list[str]:
    """Safely read bounded non-symlink telemetry JSONL lines."""
    raw_s = str(raw_path).strip()
    if not raw_s or "\x00" in raw_s:
        raise ValueError("Telemetry path must be non-empty without NUL bytes.")
    cand = Path(raw_s).expanduser()
    if ".." in cand.parts:
        raise ValueError(f"Path traversal '..' rejected in telemetry path '{raw_s}'.")
    real_root = repo_root.resolve() if repo_root is not None else None
    target = (real_root / cand) if (real_root is not None and not cand.is_absolute()) else cand
    if real_root is not None and not allow_external and not target.resolve().is_relative_to(real_root):
        raise ValueError(f"Telemetry path '{raw_s}' escapes repository root.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(target, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Telemetry path '{raw_s}' must be a regular file.")
        if st.st_size > MAX_TELEMETRY_BYTES:
            raise ValueError(f"Telemetry path '{raw_s}' exceeds {MAX_TELEMETRY_BYTES} byte limit.")
        with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read().splitlines()
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _safe_finite_float(val: Any) -> float | None:
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        fval = float(val)
        if math.isfinite(fval):
            return fval
    return None


def _safe_pos_int(val: Any) -> int | None:
    if isinstance(val, int) and not isinstance(val, bool) and val >= 1:
        return int(val)
    return None


def _parse_plain_text_list(
    raw_items: Any,
    *,
    field_name: str,
    max_items: int = 24,
    max_len: int = 160,
) -> tuple[str, ...]:
    if not isinstance(raw_items, list):
        return ()
    out: list[str] = []
    for item in raw_items[:max_items]:
        if item is None:
            continue
        cleaned = sanitize_viewport_plain_text(str(item), field_name=field_name)[:max_len].strip()
        if cleaned:
            out.append(cleaned)
    return tuple(out)


def _parse_brick_samples(
    raw_bricks: Any,
    *,
    max_items: int = 64,
) -> tuple[list[SolverBrickEnergySample], bool, bool]:
    if not isinstance(raw_bricks, list):
        return [], False, False
    parsed: list[SolverBrickEnergySample] = []
    saw_cpp = False
    saw_slack = False
    for b_item in raw_bricks[:max_items]:
        if not isinstance(b_item, dict):
            continue
        bid = str(b_item.get("brick_id") or b_item.get("id") or "").strip()[:120]
        if not bid:
            continue
        lbl = sanitize_viewport_plain_text(str(b_item.get("label") or bid), field_name="label")[:140] or bid
        en = _safe_finite_float(b_item.get("energy")) or 0.0
        de = _safe_finite_float(b_item.get("delta_energy")) or 0.0
        slack = max(0.0, _safe_finite_float(b_item.get("soft_slack_violation")) or 0.0)
        if slack > 0:
            saw_slack = True
        ms_raw = _safe_finite_float(b_item.get("macro_spin"))
        if ms_raw is not None:
            saw_cpp = True
            ms = _clamp_unit(ms_raw)
        else:
            ms = _clamp_unit(0.0 if en == 0 else (-1.0 if de > 0 else 1.0))
        nh_raw = _safe_finite_float(b_item.get("normalized_heat"))
        heat = _clamp_01(nh_raw if nh_raw is not None else min(1.0, (abs(en) + slack) / 100.0))
        raw_nid = b_item.get("node_id")
        node_id = str(raw_nid).strip()[:200] if isinstance(raw_nid, str) and raw_nid.strip() else None
        parsed.append(
            SolverBrickEnergySample(
                brick_id=bid,
                label=lbl,
                node_id=node_id,
                energy=en,
                normalized_heat=heat,
                delta_energy=de,
                macro_spin=ms,
                soft_slack_violation=slack,
            )
        )
    return parsed, saw_cpp, saw_slack


def _parse_transfer_items(
    raw_xfers: Any,
    *,
    max_items: int = 48,
) -> list[SolverFrustrationTransfer]:
    if not isinstance(raw_xfers, list):
        return []
    out: list[SolverFrustrationTransfer] = []
    for xf in raw_xfers[:max_items]:
        if not isinstance(xf, dict):
            continue
        src_b = str(xf.get("from_brick_id") or xf.get("from_brick") or "").strip()[:120]
        dst_b = str(xf.get("to_brick_id") or xf.get("to_brick") or "").strip()[:120]
        if not src_b or not dst_b or src_b == dst_b:
            continue
        mag = abs(_safe_finite_float(xf.get("magnitude")) or 1.0)
        d_from = _safe_finite_float(xf.get("delta_from")) if "delta_from" in xf else -mag
        d_to = _safe_finite_float(xf.get("delta_to")) if "delta_to" in xf else mag
        if d_from is None or d_to is None or d_from > 0.0 or d_to < 0.0:
            continue
        cw = _safe_finite_float(xf.get("coupling_weight"))
        out.append(
            SolverFrustrationTransfer(
                from_brick_id=src_b,
                to_brick_id=dst_b,
                delta_from=d_from,
                delta_to=d_to,
                coupling_weight=max(0.0, min(1e6, cw if cw is not None else 1.0)),
            )
        )
    return out


def parse_telemetry_jsonl_lines(
    lines: Iterable[str | dict[str, Any]],
) -> ParsedTelemetryBundle:
    """Ingest Tier 2 Python callback + Tier 3 C++ rate / Ising macro-spin telemetry events."""
    raw_events: list[dict[str, Any]] = []
    bricks: dict[str, SolverBrickEnergySample] = {}
    transfers: list[SolverFrustrationTransfer] = []
    conflicts: list[ConflictRateSample] = []
    lns_stats: dict[str, tuple[int, int]] = {}
    snapshots: list[SolutionTelemetrySnapshot] = []
    has_py = False
    has_cpp = False
    soft_slack_detected = False

    for entry in lines:
        if isinstance(entry, dict):
            obj = entry
        else:
            s = entry.strip()
            if not s or not s.startswith("{"):
                continue
            try:
                dec = json.loads(s[:65536])
            except (ValueError, RecursionError):
                continue
            if not isinstance(dec, dict):
                continue
            obj = dec

        raw_events.append(obj)
        ev = str(obj.get("event") or "").lower()
        tier_tag = str(obj.get("telemetry_tier") or obj.get("tier") or "").lower()
        worker = sanitize_viewport_plain_text(str(obj.get("worker") or "portfolio"), field_name="worker") or "portfolio"
        wt_raw = obj.get("wall_time") if "wall_time" in obj else obj.get("walltime")
        wt = max(0.0, _safe_finite_float(wt_raw) or 0.0)

        lns_acc = obj.get("lns_accepted")
        lns_tot = obj.get("lns_trials")
        if isinstance(lns_acc, int) and not isinstance(lns_acc, bool) and isinstance(lns_tot, int) and not isinstance(lns_tot, bool) and lns_acc >= 0 and lns_tot >= 0:
            has_py = True
            prev_a, prev_t = lns_stats.get(worker, (0, 0))
            lns_stats[worker] = (max(prev_a, lns_acc), max(prev_t, lns_tot))

        hz_raw = _safe_finite_float(obj.get("conflicts_hz"))
        if hz_raw is not None and hz_raw >= 0:
            has_cpp = True
            br_hz = _safe_finite_float(obj.get("branches_hz"))
            conflicts.append(
                ConflictRateSample(
                    wall_time=wt,
                    conflicts_hz=hz_raw,
                    branches_hz=br_hz if br_hz is not None else 0.0,
                    worker=worker,
                )
            )

        if ev in ("soft_slack", "infeasible_soft_slack") or "soft_slack_violation" in obj:
            has_py = True
            soft_slack_detected = True

        parsed_bricks, brick_cpp, brick_slack = _parse_brick_samples(
            obj.get("bricks") or obj.get("brick_energies")
        )
        if parsed_bricks:
            has_py = True
            has_cpp = has_cpp or brick_cpp
            soft_slack_detected = soft_slack_detected or brick_slack
            for b_sample in parsed_bricks:
                bricks[b_sample.brick_id] = b_sample

        raw_spins = obj.get("macro_spins")
        if isinstance(raw_spins, dict):
            has_cpp = True
            for bid_raw, spin_val in list(raw_spins.items())[:64]:
                spin_f = _safe_finite_float(spin_val)
                if spin_f is None:
                    continue
                bid = str(bid_raw)[:120]
                spin = _clamp_unit(spin_f)
                if bid in bricks:
                    bricks[bid] = bricks[bid].model_copy(update={"macro_spin": spin})
                else:
                    bricks[bid] = SolverBrickEnergySample(
                        brick_id=bid,
                        label=sanitize_viewport_plain_text(bid, field_name="label") or bid,
                        energy=max(0.0, 1.0 - spin),
                        normalized_heat=_clamp_01((1.0 - spin) * 0.5),
                        delta_energy=0.0,
                        macro_spin=spin,
                    )

        raw_xfers = obj.get("frustration_transfers") or (
            [obj] if ev == "frustration_transfer" else []
        )
        parsed_xfers = _parse_transfer_items(raw_xfers)
        if parsed_xfers:
            has_py = True
            transfers.extend(parsed_xfers)

        if ev in _SNAPSHOT_EVENT_NAMES:
            has_py = True
            sol_idx = (
                _safe_pos_int(obj.get("solution_index"))
                or _safe_pos_int(obj.get("step_index"))
                or _safe_pos_int(obj.get("step"))
            )
            obj_val = _safe_finite_float(
                obj.get("objective") if "objective" in obj else obj.get("objective_value")
            )
            bnd_val = _safe_finite_float(
                obj.get("best_bound") if "best_bound" in obj else obj.get("best_objective_bound")
            )
            lno = _safe_pos_int(obj.get("line_no"))
            snapshots.append(
                SolutionTelemetrySnapshot(
                    solution_index=sol_idx,
                    wall_time=wt,
                    objective=obj_val,
                    best_bound=bnd_val,
                    worker=worker[:80],
                    line_no=lno,
                    changed_choices=_parse_plain_text_list(
                        obj.get("changed_choices"), field_name="changed_choices"
                    ),
                    forced_ripples=_parse_plain_text_list(
                        obj.get("forced_ripples"), field_name="forced_ripples"
                    ),
                    bricks=tuple(parsed_bricks[:32]),
                    frustration_transfers=tuple(parsed_xfers[:24]),
                    has_transfers_field=("frustration_transfers" in obj),
                )
            )

        if "cpp" in tier_tag:
            has_cpp = True
        elif "python" in tier_tag or "callback" in tier_tag:
            has_py = True

    tier: Literal["stock_log", "python_callback", "cpp_instrumentation"] = (
        "cpp_instrumentation" if has_cpp else ("python_callback" if has_py else "stock_log")
    )
    return ParsedTelemetryBundle(
        telemetry_tier=tier,
        raw_events=tuple(raw_events),
        bricks=bricks,
        transfers=transfers[:48],
        conflict_samples=conflicts,
        worker_lns_stats=lns_stats,
        soft_slack_detected=soft_slack_detected,
        solution_snapshots=tuple(snapshots),
    )
