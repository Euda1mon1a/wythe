"""Optional `.wythe/hubs.yaml` manifest: explicit hub names, routes, paths and shared code."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from app.adapters.ts_workspace import safe_resolve_contained_path
from wythe_plugin_hub_topology.model import (
    HUB_KEY_RE,
    MANIFEST_REL_PATH,
    HubDef,
    title_from_key,
)

MAX_MANIFEST_BYTES = 256 * 1024
MAX_MANIFEST_HUBS = 200
# Globs come from scanned (possibly untrusted) repositories and compile to regexes, so bound
# their size and wildcard count to keep matching linear-ish on long paths.
MAX_GLOB_CHARS = 256
MAX_GLOB_WILDCARDS = 8
MAX_GLOBS_TOTAL = 512
_ROUTE_PREFIX_RE = re.compile(r"^/[A-Za-z0-9_\-./\[\]:$@()]*$")
_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")


@dataclass
class HubManifest:
    """Parsed manifest, or the reasons it could not be used."""

    path: str = MANIFEST_REL_PATH
    status: str = "absent"  # absent | loaded | invalid
    hubs: list[HubDef] = field(default_factory=list)
    shared_globs: list[str] = field(default_factory=list)
    include_conventions: bool = False
    extra_center_containers: tuple[str, ...] = ()
    extra_side_containers: tuple[str, ...] = ()
    errors: list[str] = field(default_factory=list)


@lru_cache(maxsize=512)
def _glob_regex(pattern: str) -> re.Pattern[str]:
    """Compile a repo-relative POSIX glob where `**` spans directories and `*` does not."""
    out: list[str] = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif ch == "*":
            out.append("[^/]*")
            i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(ch))
            i += 1
    return re.compile("^" + "".join(out) + "$")


def glob_match(rel_path: str, pattern: str) -> bool:
    return bool(_glob_regex(pattern).match(rel_path))


def glob_specificity(pattern: str) -> int:
    """Length of the literal prefix before the first wildcard; longer wins ties."""
    cut = len(pattern)
    for tok in ("*", "?"):
        idx = pattern.find(tok)
        if idx != -1:
            cut = min(cut, idx)
    return cut


def _str_list(raw: Any, label: str, errors: list[str]) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
        errors.append(f"`{label}` must be a string or a list of strings.")
        return []
    return [x.strip() for x in raw if x.strip()]


def _clean_glob(raw: str, label: str, errors: list[str]) -> str | None:
    norm = raw.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    if norm.startswith("/") or ".." in norm.split("/") or "\x00" in norm:
        errors.append(f"`{label}` path `{raw[:80]}` must be repo-relative without `..`.")
        return None
    # `**/**/x` matches exactly what `**/x` matches; collapse runs before compiling.
    norm = re.sub(r"(?:\*\*/)+", "**/", norm)
    norm = re.sub(r"\*{3,}", "**", norm)
    if len(norm) > MAX_GLOB_CHARS or norm.count("*") + norm.count("?") > MAX_GLOB_WILDCARDS:
        errors.append(
            f"`{label}` glob `{raw[:80]}` exceeds {MAX_GLOB_CHARS} characters or "
            f"{MAX_GLOB_WILDCARDS} wildcards."
        )
        return None
    return norm


def _parse_hub(idx: int, raw: Any, errors: list[str]) -> HubDef | None:
    where = f"hubs[{idx}]"
    if not isinstance(raw, dict):
        errors.append(f"`{where}` must be a mapping.")
        return None
    key = str(raw.get("key") or raw.get("id") or "").strip()
    if not HUB_KEY_RE.fullmatch(key):
        errors.append(f"`{where}.key` {key!r} must be a lowercase slug (a-z, 0-9, -, _).")
        return None
    routes: list[str] = []
    for route in _str_list(raw.get("routes"), f"{where}.routes", errors):
        if not _ROUTE_PREFIX_RE.fullmatch(route) or route.startswith("//"):
            errors.append(f"`{where}.routes` entry `{route}` must be a path starting with `/`.")
            continue
        routes.append(route.rstrip("/") or "/")
    globs = [
        g
        for g in (
            _clean_glob(p, f"{where}.paths", errors)
            for p in _str_list(raw.get("paths"), f"{where}.paths", errors)
        )
        if g
    ]
    if not routes and not globs:
        errors.append(f"`{where}` ({key}) needs at least one of `routes` or `paths`.")
        return None
    name = str(raw.get("name") or "").strip() or title_from_key(key)
    topic = str(raw.get("topic") or "").strip() or None
    return HubDef(
        key=key,
        name=name[:80],
        origin="manifest",
        topic=topic[:120] if topic else None,
        route_prefixes=routes,
        path_globs=globs,
    )


def _container_names(raw: Any, label: str, errors: list[str]) -> tuple[str, ...]:
    names = _str_list(raw, label, errors)
    bad = [n for n in names if not _NAME_RE.fullmatch(n)]
    if bad:
        errors.append(f"`{label}` entries must be component names; rejected {bad[:3]}.")
    return tuple(n for n in names if _NAME_RE.fullmatch(n))


def load_hub_manifest(repo_root: Path) -> HubManifest:
    """Load `.wythe/hubs.yaml` without following symlinks out of the repository."""
    manifest = HubManifest()
    cand = repo_root / MANIFEST_REL_PATH
    try:
        if not cand.exists() and not cand.is_symlink():
            return manifest
    except OSError:
        return manifest
    safe = safe_resolve_contained_path(cand, repo_root)
    if safe is None or not safe.is_file():
        manifest.status = "invalid"
        manifest.errors.append(f"`{MANIFEST_REL_PATH}` is not a regular file inside the repository.")
        return manifest
    try:
        if safe.stat().st_size > MAX_MANIFEST_BYTES:
            raise ValueError(f"larger than {MAX_MANIFEST_BYTES} bytes")
        data = yaml.safe_load(safe.read_text(encoding="utf-8"))
    except (OSError, ValueError, yaml.YAMLError) as exc:
        manifest.status = "invalid"
        manifest.errors.append(f"`{MANIFEST_REL_PATH}` could not be read: {exc}")
        return manifest
    if not isinstance(data, dict):
        manifest.status = "invalid"
        manifest.errors.append(f"`{MANIFEST_REL_PATH}` must be a mapping with a `hubs` list.")
        return manifest
    errors: list[str] = []
    version = data.get("version", 1)
    if version != 1:
        errors.append(f"Unsupported manifest `version: {version}` (expected 1).")
    raw_hubs = data.get("hubs")
    if not isinstance(raw_hubs, list) or not raw_hubs:
        errors.append("`hubs` must be a non-empty list.")
        raw_hubs = []
    seen: set[str] = set()
    for idx, raw in enumerate(raw_hubs[:MAX_MANIFEST_HUBS]):
        hub = _parse_hub(idx, raw, errors)
        if hub is None:
            continue
        if hub.key in seen:
            errors.append(f"Duplicate hub key `{hub.key}`.")
            continue
        seen.add(hub.key)
        manifest.hubs.append(hub)
    total_globs = sum(len(h.path_globs) for h in manifest.hubs)
    if total_globs > MAX_GLOBS_TOTAL:
        errors.append(f"Manifest declares {total_globs} path globs; at most {MAX_GLOBS_TOTAL} are allowed.")
        manifest.hubs = []
    manifest.shared_globs = [
        g
        for g in (_clean_glob(p, "shared", errors) for p in _str_list(data.get("shared"), "shared", errors))
        if g
    ][:MAX_GLOBS_TOTAL]
    manifest.include_conventions = bool(data.get("include_conventions", False))
    containers = data.get("peek_containers") or {}
    if isinstance(containers, dict):
        manifest.extra_center_containers = _container_names(
            containers.get("center"), "peek_containers.center", errors
        )
        manifest.extra_side_containers = _container_names(
            containers.get("side"), "peek_containers.side", errors
        )
    else:
        errors.append("`peek_containers` must be a mapping with `center` / `side` lists.")
    manifest.errors = errors
    manifest.status = "invalid" if errors and not manifest.hubs else "loaded"
    return manifest
