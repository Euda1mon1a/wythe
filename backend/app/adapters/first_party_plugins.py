"""First-party Wythe plugins that ship in this repository's `plugins/` directory (#148).

The plugin inventory lists these as `available` when they are not installed, so the CLI and
GUI can tell "not installed" apart from "installed but blocked". The plugins are not yet
published to PyPI (#131), so the install hint names a checkout path.

`backend/tests/test_plugin_inventory.py` asserts this catalog matches the distribution and
entry-point names declared in `plugins/*/pyproject.toml`, so it cannot drift silently.
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass

from app import __version__
from app.adapters.plugin_registry import normalize_plugin_name


@dataclass(frozen=True)
class FirstPartyPlugin:
    """One installable first-party plugin package."""

    plugin_name: str
    entry_point: str
    distribution: str
    summary: str

    @property
    def directory(self) -> str:
        return f"plugins/{self.distribution}"

    @property
    def keys(self) -> frozenset[str]:
        """Normalized spec, entry-point and distribution names (they differ for some plugins)."""
        return frozenset(
            normalize_plugin_name(n) for n in (self.plugin_name, self.entry_point, self.distribution)
        )

    @property
    def install_command(self) -> str:
        return (
            f"uv tool install --with ./{self.directory} "
            f"'wythe[treesitter]>={__version__}'"
        )


FIRST_PARTY_PLUGINS: tuple[FirstPartyPlugin, ...] = (
    FirstPartyPlugin(
        "agent-discordance",
        "agent-discordance",
        "wythe-plugin-agent-discordance",
        "Cross-channel agent continuity, isolation and missing-receipt checks.",
    ),
    FirstPartyPlugin(
        "agent-harness",
        "agent-harness",
        "wythe-plugin-agent-harness",
        "LLM, SLM and MCP agent-harness checks: prompt-prefix stability, tool-manifest budgets, bounded loops.",
    ),
    FirstPartyPlugin(
        "apple_ipc",
        "apple_ipc",
        "wythe-plugin-apple-ipc",
        "Swift and systems IPC stack profile: CLI, XPC, vsock, gRPC, C-FFI, stores and entitlements.",
    ),
    FirstPartyPlugin(
        "binary",
        "binary",
        "wythe-plugin-binary",
        "Deep zoom into built Mach-O and ELF binaries and their signed entitlements.",
    ),
    FirstPartyPlugin(
        "compiler-ir",
        "compiler_ir",
        "wythe-plugin-compiler-ir",
        "Deep zoom into compiler IR (IndexStoreDB, Swift SIL, LLVM IR) and CPU-to-Metal seams.",
    ),
    FirstPartyPlugin(
        "cpsat",
        "cpsat",
        "wythe-plugin-cpsat",
        "OR-Tools CP-SAT model lineage and solver artifact correlation.",
    ),
    FirstPartyPlugin(
        "hub-topology",
        "hub-topology",
        "wythe-plugin-hub-topology",
        "Hub & Surface Map: hubs, embedded views, peeks, handoffs and their API and table lineage.",
    ),
    FirstPartyPlugin(
        "solver-chronicle",
        "solver-chronicle",
        "wythe-plugin-solver-chronicle",
        "Phase-ordered solver chronicle and the `wythe watch-solver` log watcher.",
    ),
    FirstPartyPlugin(
        "solver-internals",
        "solver_internals",
        "wythe-plugin-solver-internals",
        "Deep zoom into C++ and Protobuf solver-engine internals.",
    ),
    FirstPartyPlugin(
        "solver-telemetry",
        "solver-telemetry",
        "wythe-plugin-solver-telemetry",
        "3-tier CP-SAT, LNS frustration, and Ising/Hopfield Z=2 solver-interior telemetry.",
    ),
    FirstPartyPlugin(
        "wiretap",
        "wiretap",
        "wythe-plugin-wiretap",
        "Runtime trace, heap and port-occupancy correlation from captured artifacts.",
    ),
)


def find_first_party(*names: str | None) -> FirstPartyPlugin | None:
    """The catalog entry matching any of a plugin's names, or None for third-party plugins."""
    wanted = {normalize_plugin_name(n) for n in names if n}
    return next((fp for fp in FIRST_PARTY_PLUGINS if fp.keys & wanted), None)


def uninstalled_first_party(seen_names: Collection[str]) -> list[FirstPartyPlugin]:
    """Catalog entries matching none of the given plugin or distribution names."""
    seen = {normalize_plugin_name(n) for n in seen_names if n}
    return [fp for fp in FIRST_PARTY_PLUGINS if not (fp.keys & seen)]
