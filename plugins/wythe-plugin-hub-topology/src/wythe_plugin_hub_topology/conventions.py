"""Zero-config hub discovery from route trees, feature directories and navigation maps."""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from app.adapters.ts_workspace import safe_resolve_contained_path
from wythe_plugin_hub_topology.manifest import glob_match, glob_specificity
from wythe_plugin_hub_topology.model import (
    HubDef,
    HubOrigin,
    key_variants,
    slugify_key,
    title_from_key,
)

FEATURE_DIR_NAMES = frozenset({"features", "feature", "modules", "domains"})
ROUTE_DIR_NAMES = frozenset({"routes", "views", "screens"})
_PAGES_SKIP_STEMS = frozenset({"_app", "_document", "_error", "404", "500"})
_DYNAMIC_SEG_RE = re.compile(r"^(?:\[.*\]|\$.*|:.*|\{.*\})$")
_NAV_FILE_RE = re.compile(r"(?:nav|navigation|sidebar|menu|sitemap|topics?|routes?)", re.IGNORECASE)
_NAV_OBJ_RE = re.compile(r"\{[^{}]{0,400}\}")
_NAV_ROUTE_RE = re.compile(r"""\b(?:href|path|to|route)\s*:\s*['"`](?P<route>/[^'"`\s]{0,120})['"`]""")
_NAV_LABEL_RE = re.compile(r"""\b(?:label|title|name|text)\s*:\s*['"](?P<label>[^'"\n]{1,60})['"]""")
_NAV_TOPIC_RE = re.compile(r"""\b(?:group|section|topic|category)\s*:\s*['"](?P<topic>[^'"\n]{1,60})['"]""")
MAX_NAV_FILE_BYTES = 512 * 1024


@dataclass(frozen=True)
class RouteRoot:
    """A directory whose descendants map onto URL routes (`.../app`, `.../pages`)."""

    prefix: str  # repo-relative POSIX directory
    origin: HubOrigin


@dataclass
class RouteTree:
    roots: list[RouteRoot] = field(default_factory=list)

    def route_for_file(self, rel_path: str) -> str | None:
        """URL route that `rel_path` serves or lives beside, or None if outside route roots."""
        best: RouteRoot | None = None
        for root in self.roots:
            if rel_path.startswith(root.prefix + "/") and (
                best is None or len(root.prefix) > len(best.prefix)
            ):
                best = root
        if best is None:
            return None
        rest = rel_path[len(best.prefix) + 1 :].split("/")
        dirs, filename = rest[:-1], rest[-1]
        stem = PurePosixPath(filename).stem
        segs: list[str] = []
        for seg in dirs:
            if seg.startswith("_") or seg == "api":
                return None if not segs else _join(segs)
            if (seg.startswith("(") and seg.endswith(")")) or seg.startswith("@"):
                continue
            segs.append(re.sub(r"^\(\.{1,3}\)+", "", seg))
        if best.origin == "next_app_router" and not segs and stem != "page":
            return None  # root layout/loading/error/providers are the shared shell
        if best.origin == "next_pages_router" and stem not in ("index",) and not segs:
            if stem in _PAGES_SKIP_STEMS or stem.startswith("_"):
                return None
            segs.append(stem)
        elif best.origin == "route_dir" and not segs and stem not in ("index", "route", "_index"):
            segs.append(stem.split(".")[0].lstrip("_"))
        return _join(segs)


def _join(segs: Sequence[str]) -> str:
    return "/" + "/".join(s for s in segs if s) if segs else "/"


def _route_root_for_page(rel_path: str) -> RouteRoot | None:
    parts = rel_path.split("/")
    stem = PurePosixPath(parts[-1]).stem
    for idx in range(len(parts) - 2, -1, -1):
        seg = parts[idx]
        if seg == "app" and stem == "page":
            return RouteRoot("/".join(parts[: idx + 1]), "next_app_router")
        if seg == "pages":
            return RouteRoot("/".join(parts[: idx + 1]), "next_pages_router")
        if seg in ROUTE_DIR_NAMES:
            return RouteRoot("/".join(parts[: idx + 1]), "route_dir")
    return None


def first_static_segment(route: str) -> str | None:
    for seg in route.strip("/").split("/"):
        if seg and not _DYNAMIC_SEG_RE.match(seg):
            return seg
    return None


def hub_route_prefix(route: str) -> str | None:
    """Route prefix through the first static segment (`/[org]/swaps/[id]` -> `/[org]/swaps`)."""
    kept: list[str] = []
    for seg in route.strip("/").split("/"):
        if not seg:
            continue
        kept.append(seg)
        if not _DYNAMIC_SEG_RE.match(seg):
            return "/" + "/".join(kept)
    return None


def build_route_tree(page_files: Iterable[str]) -> RouteTree:
    seen: dict[str, RouteRoot] = {}
    for rel in sorted(set(page_files)):
        root = _route_root_for_page(rel)
        if root is not None and root.prefix not in seen:
            seen[root.prefix] = root
    return RouteTree(roots=sorted(seen.values(), key=lambda r: r.prefix))


def _route_hubs(tree: RouteTree, page_files: Iterable[str]) -> dict[str, HubDef]:
    hubs: dict[str, HubDef] = {}
    for rel in sorted(set(page_files)):
        route = tree.route_for_file(rel)
        if route is None:
            continue
        root = next(r for r in tree.roots if rel.startswith(r.prefix + "/"))
        seg = first_static_segment(route)
        key = "home" if route == "/" else (slugify_key(seg) if seg else None)
        if key is None:
            continue
        prefix = "/" if key == "home" else (hub_route_prefix(route) or f"/{seg}")
        hub = hubs.setdefault(
            key, HubDef(key=key, name=title_from_key(key), origin=root.origin)
        )
        if prefix not in hub.route_prefixes:
            hub.route_prefixes.append(prefix)
    return hubs


def _feature_dirs(display_files: Iterable[str]) -> dict[str, str]:
    """Map `<prefix>/features/<name>` directory -> raw `<name>`."""
    found: dict[str, str] = {}
    for rel in display_files:
        parts = rel.split("/")
        for idx, seg in enumerate(parts[:-2]):
            if seg in FEATURE_DIR_NAMES:
                found.setdefault("/".join(parts[: idx + 2]), parts[idx + 1])
                break
    return found


def discover_convention_hubs(
    page_files: Sequence[str],
    display_files: Sequence[str],
) -> tuple[list[HubDef], RouteTree]:
    tree = build_route_tree(page_files)
    hubs = _route_hubs(tree, page_files)
    variant_index = {v: key for key in hubs for v in key_variants(key)}
    for feat_dir, raw_name in sorted(_feature_dirs(display_files).items()):
        key = slugify_key(raw_name)
        if key is None:
            continue
        owner = next((variant_index[v] for v in sorted(key_variants(key)) if v in variant_index), None)
        if owner is None:
            owner = key
            hubs.setdefault(key, HubDef(key=key, name=title_from_key(key), origin="feature_dir"))
            for v in key_variants(key):
                variant_index.setdefault(v, key)
        glob = f"{feat_dir}/**"
        if glob not in hubs[owner].path_globs:
            hubs[owner].path_globs.append(glob)
    return [hubs[k] for k in sorted(hubs)], tree


def extract_nav_labels(repo_root: Path, display_files: Sequence[str]) -> dict[str, tuple[str, str | None]]:
    """Read `{ href: '/x', label: 'X', group: 'Topic' }` literals from navigation modules."""
    out: dict[str, tuple[str, str | None]] = {}
    for rel in sorted(set(display_files)):
        if not _NAV_FILE_RE.search(PurePosixPath(rel).name):
            continue
        safe = safe_resolve_contained_path(repo_root / rel, repo_root)
        try:
            if safe is None or not safe.is_file() or safe.stat().st_size > MAX_NAV_FILE_BYTES:
                continue
            text = safe.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for obj in _NAV_OBJ_RE.finditer(text):
            body = obj.group(0)
            route_m = _NAV_ROUTE_RE.search(body)
            label_m = _NAV_LABEL_RE.search(body)
            if not route_m or not label_m:
                continue
            topic_m = _NAV_TOPIC_RE.search(body)
            route = route_m.group("route").split("?", 1)[0].split("#", 1)[0].rstrip("/") or "/"
            out.setdefault(route, (label_m.group("label").strip(), topic_m.group("topic").strip() if topic_m else None))
    return out


def normalize_route(raw: str) -> str | None:
    """Normalize a link target to a same-origin path, or None for external/API targets."""
    val = raw.strip()
    if not val.startswith("/") or val.startswith("//"):
        return None
    val = re.sub(r"\$\{[^}]*\}", "[param]", val)
    val = val.split("?", 1)[0].split("#", 1)[0]
    val = re.sub(r"/{2,}", "/", val).rstrip("/") or "/"
    if val == "/api" or val.startswith(("/api/", "/_next/")):
        return None
    return val


def _prefix_matches(route_segs: list[str], prefix: str) -> int:
    pref_segs = [s for s in prefix.strip("/").split("/") if s]
    if not pref_segs:
        return 0 if route_segs else 1
    if len(pref_segs) > len(route_segs):
        return -1
    for want, got in zip(pref_segs, route_segs, strict=False):
        if _DYNAMIC_SEG_RE.match(want) or _DYNAMIC_SEG_RE.match(got) or want == "[param]":
            continue
        if want.lower() != got.lower():
            return -1
    return len(pref_segs) + 1


class HubResolver:
    """Assign repo-relative files and URL routes to hub keys (None means shared/unowned)."""

    def __init__(self, hubs: Sequence[HubDef], shared_globs: Sequence[str], tree: RouteTree) -> None:
        self.hubs = {h.key: h for h in hubs}
        self.shared_globs = list(shared_globs)
        self.tree = tree
        self._globs = sorted(
            ((g, h.key) for h in hubs for g in h.path_globs),
            key=lambda item: (-glob_specificity(item[0]), item[0]),
        )

    def hub_for_route(self, route: str | None) -> str | None:
        if not route:
            return None
        segs = [s for s in route.strip("/").split("/") if s]
        best_key, best_score = None, 0
        for hub in self.hubs.values():
            for prefix in hub.route_prefixes:
                score = _prefix_matches(segs, prefix)
                if score > best_score:
                    best_key, best_score = hub.key, score
        return best_key

    def hub_for_file(self, rel_path: str) -> str | None:
        if any(glob_match(rel_path, g) for g in self.shared_globs):
            return None
        for glob, key in self._globs:
            if glob_match(rel_path, glob):
                return key
        return self.hub_for_route(self.tree.route_for_file(rel_path))
