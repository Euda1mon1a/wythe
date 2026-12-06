"""Wythe plugin registration, `PluginViewSpec` handler, and MCP tool for `solver-telemetry`."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, ClassVar, Final

from app.adapters.plugin_registry import PluginViewSpec
from app.schemas.atlas import TruthAtlasReport
from app.services.investigation_service import get_or_run_cached_scan
from app.services.mcp_service import _resolve_target_for_mcp
from wythe_plugin_solver_telemetry.ortools_hooks import (
    ParsedTelemetryBundle,
    parse_telemetry_jsonl_lines,
    read_safe_telemetry_jsonl,
)
from wythe_plugin_solver_telemetry.trajectory import build_solver_interior_telemetry

MCP_SOLVER_TELEMETRY_DEFINITION: Final[dict[str, Any]] = {
    "name": "wythe_solver_telemetry",
    "description": (
        "Build Z=2 Solver Interior trajectory, portfolio worker attribution, Hopfield/Ising brick "
        "energies, and LNS frustration transfer data from passive CP-SAT logs and Tier 2/3 JSONL telemetry."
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
            "target": {"type": "string", "description": "Registered target slug or repository path."},
            "solve_log_path": {"type": "string", "description": "Optional repository-contained CP-SAT solve log path."},
            "solve_log_text": {"type": "string", "description": "Optional inline CP-SAT solve log text."},
            "telemetry_jsonl_path": {"type": "string", "description": "Optional Tier 2/3 JSONL telemetry file path."},
            "run_index": {"type": "integer", "minimum": 1, "maximum": 64, "description": "1-based CpSolver run index when multiple sequential solves exist."},
            "profile": {"type": "string", "default": "auto"},
        },
        "required": ["target"],
        "additionalProperties": False,
    },
}

_ALLOWED_KEYS: Final[frozenset[str]] = frozenset(
    MCP_SOLVER_TELEMETRY_DEFINITION["inputSchema"]["properties"].keys()
)


def _render_solver_interior_view(
    repo_root: Path,
    report: TruthAtlasReport,
    **_kwargs: Any,
) -> dict[str, object]:
    del repo_root, report
    tel = build_solver_interior_telemetry()
    return tel.model_dump()


def handle_mcp_solver_telemetry(session: Any, args: dict[str, Any]) -> str:
    """MCP handler for `wythe_solver_telemetry` (`readOnlyHint=True`)."""
    if not isinstance(args, dict):
        raise TypeError("`arguments` must be a JSON object.")
    unknown = sorted(set(args) - _ALLOWED_KEYS)
    if unknown:
        raise ValueError(f"Unsupported argument(s) for `wythe_solver_telemetry`: {', '.join(unknown)}.")

    raw_ridx = args.get("run_index")
    if raw_ridx is not None and (isinstance(raw_ridx, bool) or not isinstance(raw_ridx, int)):
        raise ValueError("`run_index` must be a positive integer, not boolean.")

    profile = str(args.get("profile") or "auto")
    target = _resolve_target_for_mcp(session, args.get("target"), profile=profile)
    repo_root = Path(target.repo_path).resolve()
    _ = get_or_run_cached_scan(session, target, strict_gate=True)

    bundle = ParsedTelemetryBundle()
    if args.get("telemetry_jsonl_path"):
        lines = read_safe_telemetry_jsonl(str(args["telemetry_jsonl_path"]), repo_root=repo_root)
        bundle = parse_telemetry_jsonl_lines(lines)

    parsed_session = None
    selected_run = None
    log_text = ""
    if args.get("solve_log_path"):
        log_lines = read_safe_telemetry_jsonl(str(args["solve_log_path"]), repo_root=repo_root)
        log_text = "\n".join(log_lines)
    elif args.get("solve_log_text"):
        log_text = str(args["solve_log_text"])

    if log_text:
        from wythe_plugin_solver_chronicle.log_parser import parse_solve_log_text

        parsed_session = parse_solve_log_text(log_text)
        if not args.get("telemetry_jsonl_path") and getattr(parsed_session, "telemetry_events", None):
            bundle = parse_telemetry_jsonl_lines(parsed_session.telemetry_events)
        if raw_ridx is not None and parsed_session.solver_runs:
            selected_run = next((r for r in parsed_session.solver_runs if r.run_index == raw_ridx), None)

    ast_profile = None
    try:
        from wythe_plugin_solver_chronicle.forensics import inspect_repo_solver_ast

        rep = get_or_run_cached_scan(session, target, strict_gate=True)
        ast_profile = inspect_repo_solver_ast(repo_root, rep)
    except ImportError:
        ast_profile = None

    telemetry = build_solver_interior_telemetry(
        session=parsed_session,
        run=selected_run,
        ast_profile=ast_profile,
        telemetry_bundle=bundle,
    )
    return "\n".join(
        [
            f"# Z=2 Solver Interior Telemetry :: `{target.slug}` (`{telemetry.status}`)",
            f"- Tier: `{telemetry.telemetry_tier}` | Direction: `{telemetry.optimization_direction}` | Keyframes: {len(telemetry.keyframes)}",
            f"- Automated Security Audit: `{telemetry.automated_security_audit}`",
            "```json\n" + json.dumps(telemetry.model_dump(), indent=2) + "\n```",
        ]
    )


class SolverTelemetryPlugin:
    """First-party Wythe plugin providing `Z=2` Solver Interior trajectories (#87)."""

    name: str = "solver-telemetry"
    version: str = "0.1.0"
    description: str = (
        "3-tier CP-SAT, LNS frustration transfer, and Ising/Hopfield Z=2 solver-interior telemetry."
    )
    enabled_by_default: bool = True
    supported_zooms: ClassVar[tuple[int, ...]] = (2,)
    views: ClassVar[tuple[PluginViewSpec, ...]] = (
        PluginViewSpec(
            key="solver-interior-z2",
            title="Z=2 Solver Interior Trajectory & Energy Basin",
            handler=_render_solver_interior_view,
            description=(
                "3-tier CP-SAT, LNS frustration transfer, and Ising/Hopfield solver-interior "
                "landscape view inside StratifiedScene3D (automated_security_audit=False)."
            ),
            schema_id="wythe.solver_interior_telemetry.v1",
        ),
    )
    mcp_tools: ClassVar[tuple[dict[str, Any], ...]] = (
        {
            "name": "wythe_solver_telemetry",
            "definition": MCP_SOLVER_TELEMETRY_DEFINITION,
            "handler": handle_mcp_solver_telemetry,
        },
    )


WYTHE_PLUGIN = SolverTelemetryPlugin()


def register_wythe_plugin() -> SolverTelemetryPlugin:
    """Entry-point hook for `wythe.plugins` (`solver-telemetry`)."""
    return WYTHE_PLUGIN
