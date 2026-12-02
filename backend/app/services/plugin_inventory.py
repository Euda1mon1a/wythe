"""Unified plugin inventory and per-scan plugin runs (#148).

One builder feeds `wythe plugins`, `GET /api/v1/plugins`, the MCP `wythe_plugins` tool and
the GUI, so every surface uses the same states, reasons and next steps.
"""

from __future__ import annotations

import importlib.metadata
import re
import unicodedata
from collections.abc import Iterable, Sequence
from pathlib import Path

from app import __version__
from app.adapters.first_party_plugins import (
    FirstPartyPlugin,
    find_first_party,
    uninstalled_first_party,
)
from app.adapters.plugin_registry import (
    DISABLED_PLUGINS_ENV,
    ENTRY_POINT_GROUP,
    PluginDiagnostic,
    PostScanPluginExecution,
    WythePluginSpec,
    configured_disabled_plugins,
    discover_plugins,
    is_plugin_disabled_by_config,
    normalize_plugin_name,
)
from app.schemas.atlas import (
    BoundaryFinding,
    PluginInventory,
    PluginRunSummary,
    PluginStateCounts,
    PluginStatusItem,
)

ATTENTION_STATES = ("blocked", "failed")
_NO_BYPASS = "Do not pass --allow-local-plugins to get around this."


def spec_is_enabled(spec: WythePluginSpec) -> bool:
    """Whether a registered plugin runs: on by default and not switched off by the operator."""
    return spec.enabled_by_default and not is_plugin_disabled_by_config(spec.name)


def describe_adds(spec: WythePluginSpec) -> list[str]:
    """Plain-language list of what a plugin contributes."""
    adds: list[str] = []
    codes = [r.rule_code for r in spec.rules]
    if codes:
        shown = ", ".join(codes[:4])
        adds.append(f"checks: {shown}{', …' if len(codes) > 4 else ''}")
    elif spec.post_scan_hook is not None:
        adds.append("post-scan checks")
    if spec.manipulator_hook is not None:
        adds.append("scan lineage")
    adds.extend(f"view: {v.title}" for v in spec.views)
    if spec.kind == "stratum_inspector" or spec.stratum_expand_hook is not None:
        zooms = ", ".join(str(z) for z in (spec.supported_zooms or (2, 3)))
        adds.append(f"deep zoom: level {zooms}")
    adds.extend(f"CLI: wythe {name}" for name in sorted(spec.cli_subcommands))
    if spec.mcp_tools:
        adds.append(f"MCP tools: {', '.join(t.name for t in spec.mcp_tools)}")
    adds.extend(f"stack profile: {p.slug}" for p in spec.stack_profiles)
    return adds or ["metadata only"]


# Names, versions and reasons of plugins that were NOT loaded come from package metadata that
# may be planted by the scanned repository. Never build a shell command from them, and strip
# terminal control characters and Markdown backticks before display (#148 review).
# Control (Cc), format incl. bidi overrides (Cf), separators (Zl, Zp), surrogates and
# private-use characters can disguise text in terminals, Markdown and the GUI.
_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Zl", "Zp"})
_MARKDOWN_SPECIAL_RE = re.compile(r"([\\*_\[\]<>()#|!~])")
_PLAIN_PACKAGE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _clean(text: str | None, limit: int = 600) -> str:
    kept = (
        ch
        for ch in (text or "")
        if ch != "`" and unicodedata.category(ch) not in _UNSAFE_CATEGORIES
    )
    return "".join(kept)[:limit]


def _md_escape(text: str) -> str:
    """Escape Markdown so untrusted text cannot become links, images or emphasis in MCP output."""
    return _MARKDOWN_SPECIAL_RE.sub(r"\\\1", text)


def _disable_hint(name: str, verb: str) -> str:
    """`set WYTHE_DISABLED_PLUGINS=name` only when the name is a plain package name."""
    if _PLAIN_PACKAGE_NAME_RE.match(name):
        return f"To {verb} without it, set {DISABLED_PLUGINS_ENV}={name}."
    return f"To {verb} without it, add its name to {DISABLED_PLUGINS_ENV}."


def _install_hint(name: str, distribution: str | None) -> str:
    """A copyable install command, only ever from the static first-party catalog."""
    fp = find_first_party(name, distribution)
    return fp.install_command if fp is not None else ""


def _entry_point_distributions() -> dict[str, str]:
    """Map normalized entry-point names to their distribution names (metadata only)."""
    mapping: dict[str, str] = {}
    for ep in importlib.metadata.entry_points(group=ENTRY_POINT_GROUP):
        dist = getattr(ep, "dist", None)
        dist_name = getattr(dist, "name", None) if dist is not None else None
        if dist_name:
            mapping[normalize_plugin_name(ep.name)] = str(dist_name)
    return mapping


def _registered_item(spec: WythePluginSpec, distribution: str | None) -> PluginStatusItem:
    meta = spec.to_metadata()
    disabled = is_plugin_disabled_by_config(spec.name, distribution)
    off_by_default = not spec.enabled_by_default
    state = "disabled" if (disabled or off_by_default) else "active"
    reason = next_step = ""
    if disabled:
        reason = f"switched off by {DISABLED_PLUGINS_ENV} or --disable-plugin"
        next_step = (
            f"Remove '{spec.name}' from {DISABLED_PLUGINS_ENV} or drop "
            f"--disable-plugin {spec.name} to turn it back on."
        )
    elif off_by_default:
        reason = "the plugin ships switched off by default"
    return PluginStatusItem(
        name=spec.name,
        state=state,
        origin=spec.origin,
        kind=spec.kind,
        version=str(meta["version"]),
        description=spec.description,
        distribution=distribution,
        trusted=spec.origin in ("builtin", "entry_point"),
        enabled_by_default=spec.enabled_by_default,
        reason=reason,
        next_step=next_step,
        adds=describe_adds(spec),
        supported_zooms=list(meta.get("supported_zooms") or []),  # type: ignore[arg-type]
        rules=list(meta["rules"]),  # type: ignore[arg-type]
        mcp_tools=list(meta["mcp_tools"]),  # type: ignore[arg-type]
        views=list(meta["views"]),  # type: ignore[arg-type]
        cli_subcommands=list(meta["cli_subcommands"]),  # type: ignore[arg-type]
        stack_profiles=list(meta["stack_profiles"]),  # type: ignore[arg-type]
        tier_adapters=list(meta["tier_adapters"]),  # type: ignore[arg-type]
        interaction_capabilities=list(meta["interaction_capabilities"]),  # type: ignore[arg-type]
        unsupported_interaction_capabilities=list(
            meta["unsupported_interaction_capabilities"]  # type: ignore[arg-type]
        ),
        evidence_source_kinds=list(meta["evidence_source_kinds"]),  # type: ignore[arg-type]
    )


def _problem_item(diag: PluginDiagnostic) -> PluginStatusItem:
    fp = find_first_party(diag.name, diag.distribution)
    name = _clean(diag.name, 128)
    state: str = diag.state
    command = ""
    source = "" if fp is not None else ", from a source you trust,"
    if diag.state == "blocked" and is_plugin_disabled_by_config(diag.name, diag.distribution):
        # The operator switched it off, so the refusal costs nothing they expected to run.
        state = "disabled"
        next_step = (
            f"Remove it from {DISABLED_PLUGINS_ENV} or drop --disable-plugin once it is "
            "installed where Wythe trusts it."
        )
    elif diag.state == "blocked" and "inside scanned repository" in diag.reason:
        command = _install_hint(diag.name, diag.distribution)
        next_step = (
            "Wythe never loads plugins installed inside the repository it is scanning. "
            f"Install Wythe and the plugin{source} outside it (for example as a uv tool), then "
            f"rerun. {_NO_BYPASS} {_disable_hint(name, 'scan')}"
        )
    elif diag.state == "blocked":
        command = _install_hint(diag.name, diag.distribution)
        next_step = (
            f"Install it{source} into the same environment as Wythe, then restart. "
            f"{_NO_BYPASS} {_disable_hint(name, 'run')}"
        )
    elif diag.state == "failed":
        next_step = "Reinstall or update it; Wythe isolated the error and skipped the plugin."
    else:
        next_step = (
            f"Two plugins share this name and the {diag.winner_origin} one is in use. "
            "Uninstall or rename the other."
        )
    return PluginStatusItem(
        name=name,
        state=state,  # type: ignore[arg-type]
        origin=diag.origin,
        version=_clean(diag.version, 64) or "unknown",
        description=fp.summary if fp is not None else "",
        distribution=_clean(diag.distribution, 128) or None,
        trusted=False if diag.state == "blocked" else None,
        reason=_clean(diag.reason),
        next_step=next_step,
        command=command,
    )


def _available_item(fp: FirstPartyPlugin) -> PluginStatusItem:
    return PluginStatusItem(
        name=fp.plugin_name,
        state="available",
        description=fp.summary,
        distribution=fp.distribution,
        reason="ships in the Wythe repository but is not installed",
        next_step="From a Wythe checkout, install it into the same environment as Wythe, then restart.",
        command=fp.install_command,
    )


def build_plugin_inventory(
    *,
    repo_root: Path | None = None,
    allow_local_plugins: bool = False,
    local_plugin_modules: Sequence[str] | None = None,
) -> PluginInventory:
    """Discover plugins once and classify every one into the shared state vocabulary."""
    diagnostics: list[PluginDiagnostic] = []
    specs = discover_plugins(
        repo_root=repo_root,
        allow_local_plugins=allow_local_plugins,
        local_plugin_modules=local_plugin_modules,
        strict_plugins=False,
        diagnostics_out=diagnostics,
    )
    ep_dists = _entry_point_distributions()
    registered = [
        _registered_item(
            s, ep_dists.get(normalize_plugin_name(s.name)) if s.origin == "entry_point" else None
        )
        for s in specs
    ]
    problems = [_problem_item(d) for d in diagnostics]
    seen_names = [i.name for i in (*registered, *problems)]
    seen_names += [i.distribution for i in (*registered, *problems) if i.distribution]
    available = [_available_item(fp) for fp in uninstalled_first_party(seen_names)]
    every = [*registered, *problems, *available]
    counts = PluginStateCounts(**{st: sum(1 for i in every if i.state == st) for st in PluginStateCounts.model_fields})
    return PluginInventory(
        wythe_version=__version__,
        entry_point_group=ENTRY_POINT_GROUP,
        allow_local_plugins=bool(allow_local_plugins),
        count=len(registered),
        needs_attention=sum(1 for i in problems if i.state in ATTENTION_STATES),
        disabled_by_config=sorted(configured_disabled_plugins()),
        counts=counts,
        plugins=registered,
        problems=problems,
        available=available,
    )


# --------------------------------------------------------------------------------------
# Rendering: CLI text and MCP Markdown share the same grouping and words.
# --------------------------------------------------------------------------------------

_ORIGIN_LABELS = {"builtin": "built-in", "entry_point": "installed", "local_opt_in": "local opt-in"}


def _origin_label(item: PluginStatusItem) -> str:
    return _ORIGIN_LABELS.get(item.origin or "", "not installed")


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def attention_line(inv: PluginInventory) -> str | None:
    """One line for `scan`, `gate` and `serve` when a plugin is blocked or failed."""
    flagged = [i for i in inv.problems if i.state in ATTENTION_STATES]
    if not flagged:
        return None
    named = ", ".join(f"{i.name} ({i.state})" for i in flagged)
    verb = "needs" if len(flagged) == 1 else "need"
    return f"{_plural(len(flagged), 'plugin')} {verb} attention: {named}. Run 'wythe plugins' for details."


def render_plugin_inventory_text(inv: PluginInventory, *, show_available: bool = False) -> str:
    lines = [f"Wythe {inv.wythe_version} plugins (entry-point group {inv.entry_point_group})"]
    attention = [i for i in inv.problems if i.state in ATTENTION_STATES]
    shadowed = [i for i in inv.problems if i.state == "shadowed"]
    active = [i for i in inv.plugins if i.state == "active"]
    disabled = [i for i in (*inv.plugins, *inv.problems) if i.state == "disabled"]
    width = max((len(i.name) for i in (*inv.plugins, *inv.problems)), default=12) + 2

    def _rows(title: str, items: list[PluginStatusItem], *, detail: bool) -> None:
        if not items:
            return
        lines.append("")
        lines.append(f"{title} ({len(items)})")
        for i in items:
            if detail:
                lines.append(f"  {i.name:<{width}}{i.state:<10}{i.reason}")
                if i.next_step:
                    lines.append(f"  {'':<{width}}next: {i.next_step}")
                if i.command:
                    lines.append(f"  {'':<{width}}run:  {i.command}")
            else:
                lines.append(
                    f"  {i.name:<{width}}v{i.version:<10}{_origin_label(i):<12}{'; '.join(i.adds)}"
                )

    _rows("Needs attention", attention, detail=True)
    _rows("Active", active, detail=False)
    _rows("Disabled", disabled, detail=True)
    _rows("Not loaded (duplicate name)", shadowed, detail=True)
    if inv.available:
        lines.append("")
        if show_available:
            lines.append(f"Available, not installed ({len(inv.available)})")
            for i in inv.available:
                lines.append(f"  {i.name:<{width}}{i.description}")
                lines.append(f"  {'':<{width}}run:  {i.command}")
        else:
            names = ", ".join(i.name for i in inv.available)
            lines.append(
                f"Available, not installed ({len(inv.available)}): {names}. "
                "Run 'wythe plugins --all' for install commands."
            )
    return "\n".join(lines)


def render_plugin_inventory_markdown(inv: PluginInventory) -> str:
    c = inv.counts
    boundary = (
        f"> Security boundary: `local_plugins_allowed={str(inv.allow_local_plugins).lower()}` "
        "(untrusted repo code is never imported)."
    )
    tally = (
        f"{c.active} active · {inv.needs_attention} need attention · {c.disabled} disabled · "
        f"{c.available} available, not installed"
    )
    lines = [f"# Wythe Plugins (v{inv.wythe_version})", boundary, tally]

    def _section(title: str, items: Iterable[PluginStatusItem], *, registered: bool) -> None:
        rows = list(items)
        if not rows:
            return
        lines.append(f"\n## {title} ({len(rows)})")
        for i in rows:
            if registered:
                zoom_tag = (
                    f" | StratumPlugin zooms={','.join(str(z) for z in i.supported_zooms)}"
                    if i.supported_zooms
                    else ""
                )
                lines.append(
                    f"- `{i.name}` [{i.kind} | {_origin_label(i)} | v{i.version} | {i.state}{zoom_tag}] "
                    f"— {i.description} Adds: {'; '.join(i.adds)}."
                )
                if i.state != "active" and i.next_step:
                    lines.append(f"  - Next: {i.next_step}")
            else:
                lines.append(f"- `{i.name}` **{i.state}**: {_md_escape(i.reason)}")
                lines.append(f"  - Next: {i.next_step}")
                if i.command:
                    lines.append(f"  - Command: `{i.command}`")

    _section("Needs attention", (i for i in inv.problems if i.state in ATTENTION_STATES), registered=False)
    _section("Active", (i for i in inv.plugins if i.state == "active"), registered=True)
    _section("Disabled", (i for i in inv.plugins if i.state == "disabled"), registered=True)
    _section(
        "Disabled and not loaded",
        (i for i in inv.problems if i.state == "disabled"),
        registered=False,
    )
    _section("Not loaded (duplicate name)", (i for i in inv.problems if i.state == "shadowed"), registered=False)
    _section("Available, not installed", inv.available, registered=False)
    return "\n".join(lines)


# --------------------------------------------------------------------------------------
# Per-scan plugin runs ("in use").
# --------------------------------------------------------------------------------------


def build_plugin_runs(
    specs: Sequence[WythePluginSpec],
    diagnostics: Sequence[PluginDiagnostic],
    *,
    manipulator_executed: Iterable[str],
    post_scan_execs: Sequence[PostScanPluginExecution],
    badge_executed: Iterable[str],
    findings: Sequence[BoundaryFinding],
    strict: bool = False,
) -> list[PluginRunSummary]:
    """Record what each plugin did in one scan, from data the run functions already return."""
    manip = set(manipulator_executed)
    badges = set(badge_executed)
    post_ran = {n for ex in post_scan_execs for n in ex.executed_plugins}
    post_failed = {n for ex in post_scan_execs for n in ex.failed_plugins}
    raw_counts: dict[str, int] = {}
    for ex in post_scan_execs:
        for name, n in ex.findings_by_plugin.items():
            raw_counts[name] = raw_counts.get(name, 0) + n

    runs: list[PluginRunSummary] = []
    for spec in specs:
        base = {"name": spec.name, "version": spec.version or "unknown", "origin": spec.origin}
        if not spec_is_enabled(spec):
            note = (
                "switched off by configuration"
                if is_plugin_disabled_by_config(spec.name)
                else "off by default"
            )
            runs.append(PluginRunSummary(**base, outcome="disabled", note=note))
            continue
        phases = [
            phase
            for phase, ran in (
                ("manipulator", spec.name in manip),
                ("post_scan", spec.name in post_ran),
                ("stratum_badges", spec.name in badges),
            )
            if ran
        ]
        manip_failed = spec.manipulator_hook is not None and spec.name not in manip and not strict
        failed = spec.name in post_failed or manip_failed
        declared = {r.rule_code for r in spec.rules}
        count = (
            sum(1 for f in findings if f.rule_code in declared)
            if declared
            else raw_counts.get(spec.name, 0)
        )
        if failed:
            outcome = "failed"
            note = "a scan-time hook raised and was isolated; see scan notes"
        elif phases:
            outcome, note = "ran", ""
        else:
            outcome, note = "on_demand", "contributes only when asked (views, CLI, MCP or deep zoom)"
        runs.append(
            PluginRunSummary(**base, outcome=outcome, phases=phases, finding_count=count, note=note)
        )
    for diag in diagnostics:
        if diag.state == "shadowed":
            continue
        switched_off = is_plugin_disabled_by_config(diag.name, diag.distribution)
        runs.append(
            PluginRunSummary(
                name=_clean(diag.name, 128),
                version=_clean(diag.version, 64) or "unknown",
                origin=diag.origin,
                outcome="disabled" if switched_off else diag.state,
                note=(
                    f"switched off by configuration; also {diag.state}: {_clean(diag.reason)}"
                    if switched_off
                    else _clean(diag.reason)
                ),
            )
        )
    return runs


def summarize_plugin_runs(runs: Sequence[PluginRunSummary]) -> str:
    """Compact one-line summary for the scan report printout."""
    if not runs:
        return "none"
    parts: list[str] = []
    ran = [r for r in runs if r.outcome == "ran"]
    if ran:
        found = sum(r.finding_count for r in ran)
        parts.append(f"{len(ran)} ran ({_plural(found, 'finding')})")
    for outcome, label in (
        ("on_demand", "on demand"),
        ("disabled", "disabled"),
        ("blocked", "blocked"),
        ("failed", "failed"),
    ):
        n = sum(1 for r in runs if r.outcome == outcome)
        if n:
            parts.append(f"{n} {label}")
    return ", ".join(parts)
