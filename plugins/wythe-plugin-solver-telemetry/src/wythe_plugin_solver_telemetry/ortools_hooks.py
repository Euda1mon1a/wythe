"""Tier 2/3 passive JSONL readers for CP-SAT callbacks, LNS frustration, and Ising macro-spins.

Strictly passive: reads existing JSONL telemetry artifacts without executing target code.
All diagnostics set `automated_security_audit=False` (`SECURITY.md`).
"""

from __future__ import annotations

import json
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


@dataclass(frozen=True)
class ConflictRateSample:
    wall_time: float
    conflicts_hz: float
    branches_hz: float = 0.0
    worker: str = "portfolio"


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


def parse_telemetry_jsonl_lines(
    lines: Iterable[str | dict[str, Any]],
) -> ParsedTelemetryBundle:
    """Ingest Tier 2 Python callback + Tier 3 C++ rate / Ising macro-spin telemetry events."""
    raw_events: list[dict[str, Any]] = []
    bricks: dict[str, SolverBrickEnergySample] = {}
    transfers: list[SolverFrustrationTransfer] = []
    conflicts: list[ConflictRateSample] = []
    lns_stats: dict[str, tuple[int, int]] = {}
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
        wt = float(wt_raw) if isinstance(wt_raw, (int, float)) and not isinstance(wt_raw, bool) else 0.0

        lns_acc = obj.get("lns_accepted")
        lns_tot = obj.get("lns_trials")
        if isinstance(lns_acc, int) and isinstance(lns_tot, int) and lns_acc >= 0 and lns_tot >= 0:
            has_py = True
            prev_a, prev_t = lns_stats.get(worker, (0, 0))
            lns_stats[worker] = (max(prev_a, lns_acc), max(prev_t, lns_tot))

        hz_raw = obj.get("conflicts_hz")
        if isinstance(hz_raw, (int, float)) and not isinstance(hz_raw, bool) and hz_raw >= 0:
            has_cpp = True
            br_hz = obj.get("branches_hz")
            conflicts.append(
                ConflictRateSample(
                    wall_time=max(0.0, wt),
                    conflicts_hz=float(hz_raw),
                    branches_hz=float(br_hz) if isinstance(br_hz, (int, float)) and not isinstance(br_hz, bool) else 0.0,
                    worker=worker,
                )
            )

        if ev in ("soft_slack", "infeasible_soft_slack") or "soft_slack_violation" in obj:
            has_py = True
            soft_slack_detected = True

        raw_bricks = obj.get("bricks") or obj.get("brick_energies")
        if isinstance(raw_bricks, list):
            has_py = True
            for b_item in raw_bricks[:64]:
                if not isinstance(b_item, dict):
                    continue
                bid = str(b_item.get("brick_id") or b_item.get("id") or "").strip()[:120]
                if not bid:
                    continue
                lbl = sanitize_viewport_plain_text(str(b_item.get("label") or bid), field_name="label")[:140] or bid
                en = float(b_item.get("energy") or 0.0)
                de = float(b_item.get("delta_energy") or 0.0)
                slack = max(0.0, float(b_item.get("soft_slack_violation") or 0.0))
                if slack > 0:
                    soft_slack_detected = True
                ms_raw = b_item.get("macro_spin")
                if isinstance(ms_raw, (int, float)) and not isinstance(ms_raw, bool):
                    has_cpp = True
                    ms = _clamp_unit(float(ms_raw))
                else:
                    ms = _clamp_unit(0.0 if en == 0 else (-1.0 if de > 0 else 1.0))
                heat = _clamp_01(float(b_item.get("normalized_heat") if "normalized_heat" in b_item else min(1.0, (abs(en) + slack) / 100.0)))
                bricks[bid] = SolverBrickEnergySample(
                    brick_id=bid,
                    label=lbl,
                    node_id=str(b_item["node_id"])[:200] if isinstance(b_item.get("node_id"), str) else None,
                    energy=en,
                    normalized_heat=heat,
                    delta_energy=de,
                    macro_spin=ms,
                    soft_slack_violation=slack,
                )

        raw_spins = obj.get("macro_spins")
        if isinstance(raw_spins, dict):
            has_cpp = True
            for bid_raw, spin_val in list(raw_spins.items())[:64]:
                if not isinstance(spin_val, (int, float)) or isinstance(spin_val, bool):
                    continue
                bid = str(bid_raw)[:120]
                spin = _clamp_unit(float(spin_val))
                if bid in bricks:
                    prev = bricks[bid]
                    bricks[bid] = prev.model_copy(update={"macro_spin": spin})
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
        if isinstance(raw_xfers, list):
            for xf in raw_xfers[:48]:
                if not isinstance(xf, dict):
                    continue
                src_b = str(xf.get("from_brick_id") or xf.get("from_brick") or "").strip()[:120]
                dst_b = str(xf.get("to_brick_id") or xf.get("to_brick") or "").strip()[:120]
                if not src_b or not dst_b or src_b == dst_b:
                    continue
                d_from = float(xf.get("delta_from") if "delta_from" in xf else -abs(float(xf.get("magnitude") or 1.0)))
                d_to = float(xf.get("delta_to") if "delta_to" in xf else abs(float(xf.get("magnitude") or 1.0)))
                if d_from <= 0.0 and d_to >= 0.0:
                    has_py = True
                    transfers.append(
                        SolverFrustrationTransfer(
                            from_brick_id=src_b,
                            to_brick_id=dst_b,
                            delta_from=d_from,
                            delta_to=d_to,
                            coupling_weight=max(0.0, min(1e6, float(xf.get("coupling_weight") or 1.0))),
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
    )
