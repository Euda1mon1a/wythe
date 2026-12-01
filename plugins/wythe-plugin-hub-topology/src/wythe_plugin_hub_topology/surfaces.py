"""Tree-sitter CST classifier for cross-hub Embedded Views, Peeks and Contextual Handoffs."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from app.adapters.frontend_common import resolve_frontend_import
from app.adapters.treesitter_engine import _get_parser, has_treesitter
from app.adapters.ts_workspace import safe_resolve_contained_path
from wythe_plugin_hub_topology.conventions import HubResolver, normalize_route
from wythe_plugin_hub_topology.model import (
    CENTER_PEEK_TOKENS,
    LINK_ATTRS,
    NAV_CALLEE_NAMES,
    NAV_MEMBER_METHODS,
    PEEK_OPENER_RE,
    ROUTE_BUILDER_RE,
    SIDE_PEEK_TOKENS,
    SIDE_PLACEMENT_ATTRS,
    SIDE_PLACEMENT_VALUES,
    PeekStyle,
    SurfaceHit,
)

MAX_SOURCE_BYTES = 1024 * 1024
MAX_CST_NODES = 200_000
_EXTS = (".tsx", ".ts", ".jsx", ".js", ".mjs", ".mts")
_LANG_BY_SUFFIX = {".tsx": "tsx", ".ts": "ts", ".mts": "ts", ".cts": "ts", ".jsx": "js", ".js": "js", ".mjs": "js"}
_WORD_RE = re.compile(r"[A-Z][a-z0-9]*|[a-z0-9]+")
_NAV_OBJECT_RE = re.compile(r"(?i)(router|history|navigat|\bnav\b)")
# Bounded clause + Python-side name check keeps barrel parsing linear on hostile files.
_BARREL_NAMED_RE = re.compile(r"""export\s*\{(?P<clause>[^{}]{0,2000})\}\s*from\s*['"](?P<spec>[^'"]{1,512})['"]""")
_BARREL_STAR_RE = re.compile(r"""export\s*\*\s*from\s*['"](?P<spec>[^'"]{1,512})['"]""")


def _read_bounded(path: Path) -> str | None:
    """Read a source file only if it is a regular file within `MAX_SOURCE_BYTES`."""
    try:
        if not path.is_file() or path.stat().st_size > MAX_SOURCE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _clause_exports(clause: str, name: str) -> bool:
    for item in clause.split(","):
        parts = item.strip().split()
        if parts and (parts[-1] == name or parts[0] == name):
            return True
    return False


@dataclass(frozen=True)
class ImportRef:
    spec: str
    imported: str  # exported name, "default", or "*" for namespace imports
    target_rel: str | None
    target_hub: str | None


def _words(name: str) -> list[str]:
    return [w.lower() for w in _WORD_RE.findall(name)]


def _has_token(name: str, tokens: tuple[str, ...]) -> bool:
    words = _words(name)
    for tok in tokens:
        tw = _words(tok)
        for i in range(len(words) - len(tw) + 1):
            if words[i : i + len(tw)] == tw:
                return True
    return False


def _text(raw: bytes, node: Any) -> str:
    return raw[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _string_value(raw: bytes, node: Any) -> str | None:
    """Static text of a string/template literal; `${expr}` placeholders stay as `${}`."""
    if node is None:
        return None
    if node.type == "string":
        txt = _text(raw, node)
        return txt[1:-1] if len(txt) >= 2 else None
    if node.type == "template_string":
        txt = _text(raw, node)
        return re.sub(r"\$\{[^}]*\}", "${}", txt[1:-1]) if len(txt) >= 2 else None
    return None


class SurfaceClassifier:
    """Classify one hub's display files against every other hub (read-only, never executes)."""

    def __init__(
        self,
        repo_root: Path,
        resolver: HubResolver,
        *,
        extra_center: tuple[str, ...] = (),
        extra_side: tuple[str, ...] = (),
    ) -> None:
        self.repo_root = repo_root.resolve()
        self.resolver = resolver
        self.center_tokens = CENTER_PEEK_TOKENS + tuple(extra_center)
        self.side_tokens = SIDE_PEEK_TOKENS + tuple(extra_side)
        self.notes: list[str] = []

    @staticmethod
    def available() -> bool:
        return has_treesitter()

    # -- import resolution -------------------------------------------------------------
    def _rel(self, path: Path) -> str | None:
        try:
            return path.resolve().relative_to(self.repo_root).as_posix()
        except (OSError, ValueError):
            return None

    def _src_roots(self, abs_file: Path) -> list[Path]:
        roots: list[Path] = []
        for anc in abs_file.parents:
            if anc == self.repo_root or self.repo_root not in anc.parents:
                break
            if anc.name == "src" and anc not in roots:
                roots.append(anc)
            if (anc / "tsconfig.json").is_file() or (anc / "package.json").is_file():
                roots.append(anc)
                break
        return roots or [abs_file.parent]

    def _resolve_spec(self, spec: str, abs_file: Path) -> Path | None:
        for src_root in self._src_roots(abs_file):
            hit = resolve_frontend_import(spec, abs_file, src_root, _EXTS, repo_root=self.repo_root)
            if hit is not None:
                return hit
        return None

    def _follow_barrel(self, target: Path, name: str, depth: int = 0) -> Path:
        """Follow `export { name } from` / `export * from` index re-exports up to 3 hops."""
        if depth >= 3 or target.stem != "index" or name in ("*", "default"):
            return target
        text = _read_bounded(target)
        if text is None:
            return target
        named = next(
            (m for m in _BARREL_NAMED_RE.finditer(text) if _clause_exports(m.group("clause"), name)),
            None,
        )
        specs = [named.group("spec")] if named else [m.group("spec") for m in _BARREL_STAR_RE.finditer(text)]
        for spec in specs[:12]:
            nxt = self._resolve_spec(spec, target)
            if nxt is not None and (named or self._exports_name(nxt, name)):
                return self._follow_barrel(nxt, name, depth + 1)
        return target

    @staticmethod
    def _exports_name(path: Path, name: str) -> bool:
        text = _read_bounded(path)
        if text is None:
            return False
        return bool(re.search(rf"export\s+(?:default\s+)?(?:const|function|class|let)\s+{re.escape(name)}\b", text))

    def _collect_imports(self, raw: bytes, root: Any, abs_file: Path) -> dict[str, ImportRef]:
        out: dict[str, ImportRef] = {}
        for stmt in root.children:
            if stmt.type != "import_statement" or any(c.type == "type" for c in stmt.children):
                continue
            spec_node = stmt.child_by_field_name("source")
            spec = _string_value(raw, spec_node) if spec_node is not None else None
            clause = next((c for c in stmt.children if c.type == "import_clause"), None)
            if not spec or clause is None:
                continue
            pairs: list[tuple[str, str]] = []
            for part in clause.children:
                if part.type == "identifier":
                    pairs.append((_text(raw, part), "default"))
                elif part.type == "namespace_import":
                    ident = next((c for c in part.children if c.type == "identifier"), None)
                    if ident is not None:
                        pairs.append((_text(raw, ident), "*"))
                elif part.type == "named_imports":
                    for sp in part.children:
                        if sp.type != "import_specifier" or any(c.type == "type" for c in sp.children):
                            continue
                        name_n = sp.child_by_field_name("name")
                        alias_n = sp.child_by_field_name("alias")
                        if name_n is not None:
                            imported = _text(raw, name_n)
                            pairs.append((_text(raw, alias_n) if alias_n is not None else imported, imported))
            resolved = self._resolve_spec(spec, abs_file)
            for local, imported in pairs:
                target = self._follow_barrel(resolved, imported) if resolved is not None else None
                rel = self._rel(target) if target is not None else None
                hub = self.resolver.hub_for_file(rel) if rel else None
                out[local] = ImportRef(spec=spec, imported=imported, target_rel=rel, target_hub=hub)
        return out

    # -- peek container detection ------------------------------------------------------
    def _tag_parts(self, raw: bytes, el: Any) -> tuple[str, dict[str, str]]:
        name_n = el.child_by_field_name("name")
        name = _text(raw, name_n) if name_n is not None else ""
        attrs: dict[str, str] = {}
        for attr in el.children:
            if attr.type != "jsx_attribute" or not attr.children:
                continue
            key = _text(raw, attr.children[0])
            val_node = attr.children[-1] if len(attr.children) >= 3 else None
            if val_node is not None and val_node.type == "jsx_expression" and val_node.named_children:
                val_node = val_node.named_children[0]
            attrs[key] = (_string_value(raw, val_node) or "true") if val_node is not None else "true"
        return name, attrs

    def peek_style_for(self, name: str, attrs: dict[str, str]) -> PeekStyle | None:
        side_placed = any(
            attrs.get(a, "").strip().lower() in SIDE_PLACEMENT_VALUES for a in SIDE_PLACEMENT_ATTRS
        )
        segs = [s for s in name.split(".") if s]
        if any(_has_token(s, self.side_tokens) for s in segs):
            return "side_peek"
        if name == "dialog" or any(_has_token(s, self.center_tokens) for s in segs):
            return "side_peek" if side_placed else "center_peek"
        role = attrs.get("role", "").lower()
        if role in ("dialog", "alertdialog") or attrs.get("aria-modal", "false").lower() == "true":
            return "side_peek" if side_placed else "center_peek"
        return None

    def enclosing_peek(self, raw: bytes, element_node: Any) -> tuple[PeekStyle, str] | None:
        cur = element_node.parent
        while cur is not None:
            tag = None
            if cur.type == "jsx_element":
                tag = cur.child_by_field_name("open_tag")
            elif cur.type in ("jsx_self_closing_element", "jsx_opening_element"):
                tag = cur
            if tag is not None:
                name, attrs = self._tag_parts(raw, tag)
                style = self.peek_style_for(name, attrs)
                if style is not None:
                    return style, name or "dialog"
            cur = cur.parent
        return None

    # -- route / navigation analysis -----------------------------------------------------
    def _route_targets(self, raw: bytes, node: Any, imports: dict[str, ImportRef]) -> list[tuple[str, str]]:
        """Return `(label, target_hub)` pairs a link/navigation argument points at."""
        if node is None:
            return []
        if node.type in ("jsx_expression", "parenthesized_expression", "await_expression") and node.named_children:
            return self._route_targets(raw, node.named_children[0], imports)
        text_val = _string_value(raw, node)
        if text_val is not None:
            route = normalize_route(text_val.replace("${}", "${x}"))
            hub = self.resolver.hub_for_route(route)
            return [(route, hub)] if route and hub else []
        if node.type == "binary_expression" and node.named_children:
            return self._route_targets(raw, node.named_children[0], imports)
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            if fn is not None and fn.type == "identifier":
                ref = imports.get(_text(raw, fn))
                if ref and ref.target_hub and ROUTE_BUILDER_RE.search(ref.imported):
                    return [(f"{_text(raw, fn)}()", ref.target_hub)]
        if node.type == "object":
            for pair in node.named_children:
                key_n = pair.child_by_field_name("key") if pair.type == "pair" else None
                if key_n is not None and _text(raw, key_n).strip("'\"") == "pathname":
                    return self._route_targets(raw, pair.child_by_field_name("value"), imports)
        return []

    def _first_arg(self, call: Any) -> Any:
        args = call.child_by_field_name("arguments")
        return args.named_children[0] if args is not None and args.named_children else None

    def classify_file(self, rel_path: str, hub_key: str) -> list[SurfaceHit]:
        """Return cross-hub surfaces found in `rel_path` (owned by `hub_key`)."""
        lang = _LANG_BY_SUFFIX.get(PurePosixPath(rel_path).suffix)
        abs_file = safe_resolve_contained_path(self.repo_root / rel_path, self.repo_root)
        if lang is None or abs_file is None or not has_treesitter():
            return []
        try:
            if not abs_file.is_file() or abs_file.stat().st_size > MAX_SOURCE_BYTES:
                return []
            raw = abs_file.read_bytes()
        except OSError:
            return []
        if lang == "ts" and b"<" in raw and b"/>" in raw:
            lang = "tsx"  # JSX in a `.ts` file is invalid TS; try the TSX grammar instead.
        root = _get_parser(lang).parse(raw).root_node
        imports = self._collect_imports(raw, root, abs_file)
        hits: list[SurfaceHit] = []

        def foreign(local: str) -> ImportRef | None:
            ref = imports.get(local)
            if ref and ref.target_hub and ref.target_hub != hub_key:
                return ref
            return None

        def add_handoffs(node: Any, targets: list[tuple[str, str]], via: str) -> None:
            for label, tgt in targets:
                if tgt != hub_key:
                    hits.append(SurfaceHit(
                        kind="hands_off_to", source_hub=hub_key, target_hub=tgt, source_file=rel_path,
                        line=node.start_point[0] + 1, label=label, evidence=via,
                        strength="ast_exact", target_route=label if label.startswith("/") else None,
                    ))

        stack: list[Any] = [root]
        steps = 0
        while stack and steps < MAX_CST_NODES:
            node = stack.pop()
            steps += 1
            ntype = node.type
            if ntype in ("jsx_self_closing_element", "jsx_opening_element"):
                name, _attrs = self._tag_parts(raw, node)
                ref = foreign(name.split(".")[0]) if name[:1].isupper() else None
                if ref is not None:
                    element = node if ntype == "jsx_self_closing_element" else node.parent
                    own_style = self.peek_style_for(name, {})
                    enclosing = None if own_style else self.enclosing_peek(raw, element)
                    style, container = (own_style, name) if own_style else (enclosing or (None, None))
                    hits.append(SurfaceHit(
                        kind="opens_peek" if style else "embeds_view", source_hub=hub_key,
                        target_hub=ref.target_hub or "", source_file=rel_path,
                        line=node.start_point[0] + 1, label=name,
                        evidence=f"<{container}> > <{name}>" if style and container != name else f"<{name}>",
                        strength="ast_exact", peek_style=style, container=container,
                        target_files=(ref.target_rel,) if ref.target_rel else (),
                    ))
                for attr in node.children:
                    if attr.type == "jsx_attribute" and attr.children and _text(raw, attr.children[0]) in LINK_ATTRS:
                        val = attr.children[-1] if len(attr.children) >= 3 else None
                        add_handoffs(attr, self._route_targets(raw, val, imports), f"<{name or 'a'} {_text(raw, attr.children[0])}=…>")
            elif ntype == "call_expression":
                fn = node.child_by_field_name("function")
                fn_txt = _text(raw, fn) if fn is not None else ""
                prop = fn.child_by_field_name("property") if fn is not None and fn.type == "member_expression" else None
                obj = fn.child_by_field_name("object") if prop is not None else None
                method = _text(raw, prop) if prop is not None else fn_txt
                if (fn is not None and fn.type == "identifier" and fn_txt in NAV_CALLEE_NAMES) or (
                    prop is not None and method in NAV_MEMBER_METHODS and obj is not None
                    and _NAV_OBJECT_RE.search(_text(raw, obj))
                ) or (prop is not None and method in ("assign", "replace") and _text(raw, obj or prop).endswith("location")):
                    add_handoffs(node, self._route_targets(raw, self._first_arg(node), imports), f"{fn_txt}(…)")
                elif fn is not None and fn.type == "identifier" and foreign(fn_txt) and ROUTE_BUILDER_RE.search(imports[fn_txt].imported):
                    add_handoffs(node, [(f"{fn_txt}()", imports[fn_txt].target_hub or "")], f"{fn_txt}(…)")
                elif PEEK_OPENER_RE.match(method):
                    args = node.child_by_field_name("arguments")
                    for arg in (args.named_children if args is not None else []):
                        local = _text(raw, arg) if arg.type == "identifier" else ""
                        ref = foreign(local) if local[:1].isupper() else None
                        if ref is not None:
                            style: PeekStyle = "side_peek" if _has_token(method, self.side_tokens + ("Panel",)) else "center_peek"
                            hits.append(SurfaceHit(
                                kind="opens_peek", source_hub=hub_key, target_hub=ref.target_hub or "",
                                source_file=rel_path, line=node.start_point[0] + 1, label=local,
                                evidence=f"{fn_txt}({local})", strength="ast_exact", peek_style=style,
                                container=method, target_files=(ref.target_rel,) if ref.target_rel else (),
                            ))
            elif ntype == "assignment_expression":
                left = node.child_by_field_name("left")
                if left is not None and re.search(r"location(?:\.href)?$", _text(raw, left)):
                    add_handoffs(node, self._route_targets(raw, node.child_by_field_name("right"), imports), f"{_text(raw, left)} = …")
            stack.extend(reversed(node.children))
        if steps >= MAX_CST_NODES:
            self.notes.append(f"`{rel_path}` exceeded {MAX_CST_NODES} CST nodes; surfaces past that point were not read.")
        return hits
