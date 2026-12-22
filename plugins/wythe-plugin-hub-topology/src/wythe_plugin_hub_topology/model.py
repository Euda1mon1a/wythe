"""Shared vocabulary and internal records for the hub-topology plugin."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

SCHEMA_ID = "wythe.hub-topology/v1"
VIEW_KEY = "hub-topology"
MANIFEST_REL_PATH = ".wythe/hubs.yaml"

SurfaceKind = Literal["embeds_view", "opens_peek", "hands_off_to"]
PeekStyle = Literal["center_peek", "side_peek"]
EvidenceStrength = Literal["ast_exact", "structural_match", "heuristic"]
# `handler`: every listed table is linked to the endpoint's own handler. `module`: at least one
# is known only for the route module (or a helper module) as a whole.
AttributionScope = Literal["handler", "module"]
HubOrigin = Literal[
    "manifest",
    "next_app_router",
    "next_pages_router",
    "route_dir",
    "feature_dir",
]

HUB_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

# Container components whose children render as an in-context overlay. Matching is on the
# JSX tag's last member segment (`Dialog.Panel` -> `Panel` is NOT a container; the
# `Dialog` ancestor is), so `DialogContent`/`ModalBody` count through their prefixes.
CENTER_PEEK_TOKENS: tuple[str, ...] = ("Dialog", "Modal", "Lightbox")
SIDE_PEEK_TOKENS: tuple[str, ...] = (
    "Drawer",
    "Sheet",
    "SlideOver",
    "Slideover",
    "SidePanel",
    "SidePeek",
    "Offcanvas",
    "Flyout",
)
SIDE_PLACEMENT_VALUES = frozenset({"left", "right", "start", "end"})
SIDE_PLACEMENT_ATTRS = frozenset({"side", "placement", "anchor", "position", "direction"})

# Imported callables whose names read as URL builders (`swapsHref(id)`, `rosterPath()`).
ROUTE_BUILDER_RE = re.compile(r"(?:Href|Url|URL|Path|Route|Link)$")
NAV_CALLEE_NAMES = frozenset({"navigate", "redirect", "permanentRedirect"})
NAV_MEMBER_METHODS = frozenset({"push", "replace", "navigate", "prefetch"})
LINK_ATTRS = frozenset({"href", "to"})
PEEK_OPENER_RE = re.compile(r"^(?:open|show|present|push)\w*(?:Dialog|Modal|Drawer|Sheet|Peek|Panel)$")


@dataclass
class HubDef:
    """One human-facing hub (workspace) and the rules that assign files to it."""

    key: str
    name: str
    origin: HubOrigin
    topic: str | None = None
    route_prefixes: list[str] = field(default_factory=list)
    path_globs: list[str] = field(default_factory=list)

    @property
    def hub_id(self) -> str:
        return f"hub:{self.key}"


@dataclass
class SurfaceHit:
    """One cross-hub UI connection observed in a source file."""

    kind: SurfaceKind
    source_hub: str
    target_hub: str
    source_file: str
    line: int
    label: str
    evidence: str
    strength: EvidenceStrength
    peek_style: PeekStyle | None = None
    container: str | None = None
    target_files: tuple[str, ...] = ()
    target_route: str | None = None


def title_from_key(key: str) -> str:
    words = [w for w in re.split(r"[-_\s]+", key) if w]
    return " ".join(w[:1].upper() + w[1:] for w in words) or key


def slugify_key(raw: str) -> str | None:
    """Turn a route segment or directory name into a hub key, or None if it is not one."""
    cleaned = re.sub(r"[^a-z0-9_-]+", "-", raw.strip().lower()).strip("-_")
    return cleaned if cleaned and HUB_KEY_RE.fullmatch(cleaned) else None


def key_variants(key: str) -> set[str]:
    """Singular/plural spellings so `features/swap` joins the `/swaps` hub."""
    base = key.replace("_", "-")
    out = {base}
    if base.endswith("ies") and len(base) > 3:
        out.add(base[:-3] + "y")
    elif base.endswith("s") and len(base) > 1:
        out.add(base[:-1])
    else:
        out.add(base + "s")
        if base.endswith("y"):
            out.add(base[:-1] + "ies")
    return out
