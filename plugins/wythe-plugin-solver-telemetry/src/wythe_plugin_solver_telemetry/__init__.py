"""Optional Wythe companion plugin for 3-tier CP-SAT `Z=2` Solver Interior telemetry (#87)."""

from __future__ import annotations

from wythe_plugin_solver_telemetry.ortools_hooks import (
    ParsedTelemetryBundle,
    SolutionTelemetrySnapshot,
    parse_telemetry_jsonl_lines,
    read_safe_telemetry_jsonl,
)
from wythe_plugin_solver_telemetry.plugin import (
    WYTHE_PLUGIN,
    SolverTelemetryPlugin,
    handle_mcp_solver_telemetry,
    register_wythe_plugin,
)
from wythe_plugin_solver_telemetry.trajectory import build_solver_interior_telemetry

__all__ = [
    "WYTHE_PLUGIN",
    "ParsedTelemetryBundle",
    "SolutionTelemetrySnapshot",
    "SolverTelemetryPlugin",
    "build_solver_interior_telemetry",
    "handle_mcp_solver_telemetry",
    "parse_telemetry_jsonl_lines",
    "read_safe_telemetry_jsonl",
    "register_wythe_plugin",
]
