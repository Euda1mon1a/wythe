"""Optional Tree-sitter Concrete Syntax Tree (CST) grammar engine for non-Python adapters.

When `wythe[treesitter]` is installed (`tree-sitter` + official `tree-sitter-typescript`,
`tree-sitter-javascript`, `tree-sitter-rust`, and `tree-sitter-go` wheels), adapters upgrade
from regex/character scanners to true CST traversal:
  - Preserves `"https://..."` URLs, regex literals, raw strings, and template strings without
    false `//` comment truncation.
  - Resolves TypeScript 5 generic route/HTTP calls (`app.post<Dto>('/orders', ...)`,
    `api.get<Order[]>('/api/orders')`), chained Hono/Express `.basePath()`/`.route()`, and
    distinguishes `import type` from runtime module edges.
  - Resolves multi-scope Rust `axum::Router::nest(...)` subtrees and multi-attribute handlers
    (`#[tracing::instrument]` + `#[post("/orders")]` / `#[tauri::command]`).
  - Resolves nested Go `chi`/`echo` `r.Route("/v1", func(r chi.Router) { ... })` closures.

Set `WYTHE_DISABLE_TREESITTER=1` (or omit the optional extra) to exercise the pure-Python
scanner fallback deterministically.
"""

from __future__ import annotations

import os
import re
import threading
from functools import lru_cache
from typing import Any

try:
    import tree_sitter as _ts
    import tree_sitter_go as _ts_go
    import tree_sitter_javascript as _ts_js
    import tree_sitter_rust as _ts_rust
    import tree_sitter_typescript as _ts_typescript

    _TS_IMPORT_OK = True
except ImportError:  # pragma: no cover
    _ts = None  # type: ignore[assignment]
    _ts_go = None  # type: ignore[assignment]
    _ts_js = None  # type: ignore[assignment]
    _ts_rust = None  # type: ignore[assignment]
    _ts_typescript = None  # type: ignore[assignment]
    _TS_IMPORT_OK = False

_HTTP_VERBS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
_FETCH_HTTP_VERBS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_FETCH_HELPERS = frozenset({"fetch", "ofetch", "$fetch", "useFetch", "useLazyFetch", "apiRequest", "request", "httpClient"})
_CALLEE_WRAPPERS = frozenset({"await_expression", "parenthesized_expression", "non_null_expression"})
_TAURI_READ_PREFIXES = ("get_", "list_", "fetch_", "load_", "find_", "query_", "read_", "detect_", "estimate_", "scope_")
_MAX_CST_DEPTH = 4096
_MAX_CST_NODES = 250_000


def has_treesitter() -> bool:
    """Return True if official tree-sitter grammar wheels are installed and enabled."""
    if os.environ.get("WYTHE_DISABLE_TREESITTER") == "1" or os.environ.get("TRUTH_ATLAS_DISABLE_TREESITTER") == "1":
        return False
    return _TS_IMPORT_OK


@lru_cache(maxsize=8)
def _get_language(lang_key: str) -> Any:
    lang_fn = {
        "ts": _ts_typescript.language_typescript,
        "tsx": _ts_typescript.language_tsx,
        "js": _ts_js.language,
        "rust": _ts_rust.language,
        "go": _ts_go.language,
    }[lang_key]
    return _ts.Language(lang_fn())


_THREAD_PARSERS = threading.local()


def _get_parser(lang_key: str) -> Any:
    """Return the calling thread's parser for `lang_key`; never hand it to another thread.

    A `Language` is immutable and shared. A `Parser` is mutable, and Tree-sitter raises "the parser
    is already in use" when two threads parse with the same one (#159).
    """
    if not _TS_IMPORT_OK:
        return None
    parsers = _THREAD_PARSERS.__dict__
    if lang_key not in parsers:
        parsers[lang_key] = _ts.Parser(_get_language(lang_key))
    return parsers[lang_key]


_MAX_TS_REPAIR_PARSES = 4
# Valid TypeScript that tree-sitter-typescript 0.23.2 rejects: a bare `&` in JSX text or a JSX
# attribute string (never `&&`, `&=`, or a character reference the grammar accepts) ...
_TS_BARE_AMP_RE = re.compile(rb"(?<!&)&(?!&|=|#(?:[xX][0-9a-fA-F]{1,6}|[0-9]{1,5});|[A-Za-z]{1,30};)")
# ... `export type * [as ns] from './m'`, and `import('./m').T` used as a type operand.
_TS_TYPE_MODULE_RE = re.compile(
    rb"""(?<![\w$.])export\s+type(?P<star>\s*\*\s*(?:as\s+[\w$]+\s*)?)from\s*['"]"""
    rb"""|(?<![\w$.])(?<!typeof )(?P<imp>import[ \t]*\(\s*(?:'[^'\\\r\n]*'|"[^"\\\r\n]*")\s*\))"""
    rb"""\s*\.(?!\s*(?:then|catch|finally)\b)"""
)
# An attribute string that ends in `&`: the grammar runs past its closing quote, so the error can
# surface anywhere later in the file.
_TS_ATTR_END_AMP_RE = re.compile(rb"""=[ \t]*(?:"[^"\r\n]*&"|'[^'\r\n]*&')""")
_AMP_MASK = b"\x01"


def _update_ts_masks(root: Any, raw: bytes, masks: dict[int, bytes]) -> bool:
    """Add or withdraw `{offset: same_length_mask}` entries in `masks`; return False if none changed.

    Only text the tree's error nodes point at is considered. Each mask parses only where the
    construct is legal, so an error-free tree proves the guess right: a control byte is ordinary
    JSX, string, or comment text but never an operator, and `keyof _` is a type but never an
    expression.
    """
    spans: list[tuple[int, int]] = []
    before = dict(masks)
    stack = [root]
    steps = 0
    while stack:
        node = stack.pop()
        steps += 1
        if steps > _MAX_CST_NODES:
            return False
        if node.type == "ERROR" or node.is_missing:
            spans.append((node.start_byte, node.end_byte))
            if before and not node.child_count:
                # A byte the lexer cannot read as code: an `&` masked here is an operator.
                for pos in range(node.start_byte, node.end_byte):
                    if before.get(pos) == _AMP_MASK:
                        del masks[pos]
        if node.has_error:
            stack.extend(node.children)

    if spans and not before:
        for match in _TS_ATTR_END_AMP_RE.finditer(raw):
            if _TS_BARE_AMP_RE.match(raw, match.end() - 2):
                masks[match.end() - 2] = _AMP_MASK

    # `seen` and `line` only move forward, so nested or same-line errors never rescan a byte.
    seen = line = 0
    for start, end in sorted(spans):
        pos = raw.find(b"&", max(seen, start), end)
        while pos >= 0:
            if pos not in before and _TS_BARE_AMP_RE.match(raw, pos):
                masks[pos] = _AMP_MASK
            pos = raw.find(b"&", pos + 1, end)
        seen = max(seen, end)
        if end < line:
            continue
        first = max(line, raw.rfind(b"\n", line, start) + 1)
        line = max(first, end)
        for _ in range(2):  # through the line after the error, where the statement may wrap
            newline = raw.find(b"\n", line)
            line = len(raw) if newline < 0 else newline + 1
        for match in _TS_TYPE_MODULE_RE.finditer(raw, first, line):
            kind = match.lastgroup or ""
            pos, mask = match.start(kind), re.sub(rb"[^\r\n]", b" ", match.group(kind))
            if kind == "imp":
                mask = b"keyof _" + mask[7:]
            elif (gap := mask.rfind(b"  ")) >= 0:
                # An empty clause keeps the statement a type-only re-export of the same module.
                mask = mask[:gap] + b"{}" + mask[gap + 2 :]
            if pos not in before:
                masks[pos] = mask
    return masks != before


def _jsx_tags_match(root: Any, raw: bytes) -> bool:
    """Return True when every JSX element closes with its own name, which the grammar never checks."""
    stack = [root]
    steps = 0
    while stack:
        node = stack.pop()
        steps += 1
        if steps > _MAX_CST_NODES:
            return False
        if node.type == "jsx_element":
            names = [
                tag.child_by_field_name("name")
                for tag in (node.child_by_field_name("open_tag"), node.child_by_field_name("close_tag"))
                if tag is not None
            ]
            texts = [raw[n.start_byte : n.end_byte] if n is not None else b"" for n in names]
            if len(texts) != 2 or texts[0] != texts[1]:
                return False
        stack.extend(node.children)
    return True


def parse_ts_source(parser: Any, raw: bytes) -> Any:
    """Parse TS/TSX/JS, retrying valid syntax the grammar rejects on a same-length masked copy.

    The masked tree is returned only when it has no errors. Its byte offsets and rows are those of
    `raw`, so read node text from `raw`, never from `node.text`. Otherwise the caller gets the tree
    of the unmodified source, errors included.
    """
    first = tree = parser.parse(raw)
    masks: dict[int, bytes] = {}
    for _ in range(_MAX_TS_REPAIR_PARSES):
        if not tree.root_node.has_error:
            break
        if not _update_ts_masks(tree.root_node, raw, masks) or not masks:
            return first
        masked = bytearray(raw)
        for pos, mask in masks.items():
            masked[pos : pos + len(mask)] = mask
        tree = parser.parse(bytes(masked))
    if tree is first or (not tree.root_node.has_error and _jsx_tags_match(tree.root_node, raw)):
        return tree
    return first


def blank_comments_cst(source: str, lang_key: str) -> str | None:
    """Blank ONLY real CST comment nodes while preserving exact byte offsets & line numbers."""
    if not has_treesitter():
        return None
    parser = _get_parser(lang_key)
    raw = source.encode("utf-8")
    tree = parse_ts_source(parser, raw) if lang_key in ("ts", "tsx", "js") else parser.parse(raw)
    buf = bytearray(raw)
    comment_types = {"comment", "line_comment", "block_comment"}

    stack: list[tuple[Any, int]] = [(tree.root_node, 0)]
    steps = 0
    while stack and steps < _MAX_CST_NODES:
        node, depth = stack.pop()
        steps += 1
        if node.type in comment_types:
            for idx in range(node.start_byte, node.end_byte):
                if buf[idx] != 0x0A:  # preserve '\n'
                    buf[idx] = 0x20
        elif depth < _MAX_CST_DEPTH:
            for ch in reversed(node.children):
                stack.append((ch, depth + 1))
    return buf.decode("utf-8", errors="replace")


def _unquote_node(raw: bytes, node: Any) -> str:
    txt = raw[node.start_byte : node.end_byte].decode("utf-8", errors="replace").strip()
    if len(txt) >= 2 and txt[0] in ("'", '"', "`") and txt[-1] == txt[0]:
        return txt[1:-1]
    if txt.startswith('r#"') and txt.endswith('"#') and len(txt) >= 5:
        return txt[3:-2]
    return txt


def extract_ts_imports_cst(source: str, *, is_tsx: bool = False) -> tuple[list[str], list[str]] | None:
    """Return `(runtime_import_specs, all_import_specs_including_type_only)` via TS/TSX CST."""
    if not has_treesitter():
        return None
    parser = _get_parser("tsx" if is_tsx else "ts")
    raw = source.encode("utf-8")
    tree = parse_ts_source(parser, raw)
    runtime_specs: list[str] = []
    all_specs: list[str] = []

    for child in tree.root_node.children:
        if child.type in ("import_statement", "export_statement"):
            is_type_only = any(c.type == "type" for c in child.children)
            str_node = next((c for c in child.children if c.type == "string"), None)
            if str_node is not None:
                spec = _unquote_node(raw, str_node)
                if spec:
                    all_specs.append(spec)
                    if not is_type_only:
                        runtime_specs.append(spec)
    return runtime_specs, all_specs


def _resolve_ts_chain_prefix(raw: bytes, expr: Any, var_prefixes: dict[str, str]) -> str:
    chain_subs: list[str] = []
    cur = expr
    steps = 0
    base_pref = ""
    while cur is not None and steps < 512:
        steps += 1
        if cur.type == "identifier":
            ident = raw[cur.start_byte : cur.end_byte].decode("utf-8", errors="replace")
            base_pref = var_prefixes.get(ident, "")
            break
        if cur.type == "call_expression":
            fn_node = cur.children[0] if cur.children else None
            args_node = next((c for c in cur.children if c.type == "arguments"), None)
            if fn_node is not None and fn_node.type == "member_expression" and len(fn_node.children) >= 3:
                obj_node = fn_node.children[0]
                prop_node = fn_node.children[-1]
                prop = raw[prop_node.start_byte : prop_node.end_byte].decode("utf-8", errors="replace")
                if prop in ("basePath", "route") and args_node is not None:
                    first_str = next((c for c in args_node.children if c.type in ("string", "template_string")), None)
                    if first_str is not None:
                        sub = _unquote_node(raw, first_str)
                        if sub:
                            chain_subs.append(sub)
                cur = obj_node
                continue
        break
    pref = base_pref
    for sub in reversed(chain_subs):
        pref = f"{pref.rstrip('/')}/{sub.lstrip('/')}"
    return pref


def extract_ts_backend_routes_cst(source: str, mount_prefix: str = "") -> list[tuple[str, str, int]] | None:
    """Extract `(http_method, raw_path, lineno)` for generic/chained Express, Hono, & Fastify CSTs."""
    if not has_treesitter():
        return None
    parser = _get_parser("ts")
    raw = source.encode("utf-8")
    tree = parse_ts_source(parser, raw)
    var_prefixes: dict[str, str] = {}
    found: list[tuple[str, str, int]] = []

    stack: list[tuple[Any, int]] = [(tree.root_node, 0)]
    steps = 0
    while stack and steps < _MAX_CST_NODES:
        node, depth = stack.pop()
        steps += 1
        if node.type == "variable_declarator" and len(node.children) >= 3:
            id_node = node.children[0]
            val_node = node.children[-1]
            if id_node.type == "identifier":
                pref = _resolve_ts_chain_prefix(raw, val_node, var_prefixes)
                if pref:
                    vname = raw[id_node.start_byte : id_node.end_byte].decode("utf-8", errors="replace")
                    var_prefixes[vname] = pref
        elif node.type == "call_expression" and node.children:
            fn_node = node.children[0]
            args_node = next((c for c in node.children if c.type == "arguments"), None)
            if fn_node.type == "member_expression" and len(fn_node.children) >= 3 and args_node is not None:
                obj_node = fn_node.children[0]
                prop_node = fn_node.children[-1]
                prop = raw[prop_node.start_byte : prop_node.end_byte].decode("utf-8", errors="replace")
                verb = "DELETE" if prop.lower() == "del" else prop.upper()
                if verb in _HTTP_VERBS:
                    chain_pref = _resolve_ts_chain_prefix(raw, obj_node, var_prefixes)
                    arg_items = [c for c in args_node.children if c.type not in ("(", ")", ",")]
                    first_arg = arg_items[0] if arg_items else None
                    if first_arg is not None and first_arg.type in ("string", "template_string"):
                        sub_p = _unquote_node(raw, first_arg)
                        if sub_p.startswith("/"):
                            full_p = "/".join(p.strip("/") for p in (mount_prefix, chain_pref, sub_p) if p and p.strip("/"))
                            found.append((verb, "/" + full_p, prop_node.start_point[0] + 1))
                    elif chain_pref.startswith("/"):
                        # `router.route('/orders').get(listOrders).post(createOrder)`
                        full_p = "/".join(p.strip("/") for p in (mount_prefix, chain_pref) if p and p.strip("/"))
                        found.append((verb, "/" + full_p, prop_node.start_point[0] + 1))
        if depth < _MAX_CST_DEPTH:
            for ch in reversed(node.children):
                stack.append((ch, depth + 1))

    return found


_TEMPLATE_PLACEHOLDER_RE = re.compile(r"\$\{\s*(?P<name>[A-Za-z_$][\w$]*)\s*\}")
_LEADING_MOUNT_INTERP_RE = re.compile(
    r"\$\{\s*(?P<expr>(?:this\.)?[A-Za-z_$][\w$.]*)\s*\}(?=/api/|/)"
)
_MOUNT_EXPR_RE = re.compile(r"^(?:this\.)?[A-Za-z_$][\w$.]*$")
_ENV_MOUNT_RHS_RE = re.compile(
    r"^(?:import\.meta\.env\.[A-Za-z_$][\w$]*|process\.env\.[A-Za-z_$][\w$]*)(?:\s*(?:\?\?|\|\|)\s*['\"`]{2})?$"
)


def is_same_origin_url_path(val: str) -> bool:
    """True when `val` is a same-origin root-relative path (never `//host` or scheme URL)."""
    return val.startswith("/") and not val.startswith("//")


def is_resolvable_url_const_value(val: str) -> bool:
    """True when `val` is a static URL/path piece (`""`, `/...`, `//...`, or scheme URL)."""
    return val == "" or val.startswith(("/", "http://", "https://", "ws://", "wss://"))


def resolve_url_const_head(
    url_val: str,
    url_consts: dict[str, str] | None,
    *,
    strip_unresolved_mount: bool = True,
    blocked_names: set[str] | frozenset[str] | None = None,
) -> str:
    """Expand statically known `${NAME}` URL pieces and normalize leading mount-prefix interpolations."""
    if "${" not in url_val:
        return url_val
    cur = url_val
    if url_consts:
        for _ in range(4):
            changed = False

            def _repl(m: re.Match[str]) -> str:
                nonlocal changed
                name = m.group("name")
                if name in url_consts:
                    changed = True
                    return url_consts[name]
                return m.group(0)

            cur = _TEMPLATE_PLACEHOLDER_RE.sub(_repl, cur)
            if not changed or "${" not in cur:
                break
    if strip_unresolved_mount and cur.startswith("${"):
        mm = _LEADING_MOUNT_INTERP_RE.match(cur)
        if mm is not None:
            expr = mm.group("expr")
            is_location = expr.startswith(
                ("window.location", "document.location", "location.", "self.location")
            )
            root_ident = expr.split(".", 1)[0]
            is_blocked = (
                root_ident != "this"
                and blocked_names is not None
                and root_ident in blocked_names
            )
            if not is_location and not is_blocked:
                cur = cur[mm.end() :]
    return cur


_PARAM_CONTAINERS = frozenset(
    {
        "formal_parameters",
        "required_parameter",
        "optional_parameter",
        "rest_pattern",
        "object_pattern",
        "array_pattern",
    }
)


def _collect_cst_pattern_idents(raw: bytes, node: Any, out: set[str]) -> None:
    """Collect identifiers bound by a parameter or destructuring pattern (ignoring types/defaults)."""
    stack: list[tuple[Any, int]] = [(node, 0)]
    steps = 0
    while stack and steps < _MAX_CST_NODES:
        cur, depth = stack.pop()
        steps += 1
        ntype = cur.type
        if ntype in ("identifier", "shorthand_property_identifier_pattern"):
            out.add(raw[cur.start_byte : cur.end_byte].decode("utf-8", errors="replace"))
            continue
        if ntype in ("type_annotation", "opting_type_annotation") or depth >= _MAX_CST_DEPTH:
            continue
        if ntype == "assignment_pattern":
            left = cur.child_by_field_name("left") or (cur.named_children[0] if cur.named_children else None)
            if left is not None:
                stack.append((left, depth + 1))
            continue
        if ntype == "pair_pattern":
            val = cur.child_by_field_name("value") or (cur.named_children[-1] if cur.named_children else None)
            if val is not None:
                stack.append((val, depth + 1))
            continue
        if ntype in ("required_parameter", "optional_parameter"):
            pat = cur.child_by_field_name("pattern") or (cur.named_children[0] if cur.named_children else None)
            if pat is not None:
                stack.append((pat, depth + 1))
            continue
        if ntype in _PARAM_CONTAINERS:
            for ch in reversed(cur.named_children):
                stack.append((ch, depth + 1))


def _cst_url_template_from_expr(raw: bytes, node: Any, depth: int = 0) -> str | None:
    """Turn a static string, template string, identifier alias, or `+` concat into a template string."""
    if depth > 6 or node is None:
        return None
    cur = node
    while cur is not None and cur.named_children and cur.type in (
        "parenthesized_expression",
        "as_expression",
        "satisfies_expression",
        "non_null_expression",
    ):
        cur = cur.named_children[0]
    if cur is None:
        return None
    if cur.type == "string":
        val = _unquote_node(raw, cur)
        return None if "${" in val else val
    if cur.type == "template_string":
        return _unquote_node(raw, cur)
    raw_txt = raw[cur.start_byte : cur.end_byte].decode("utf-8", errors="replace").strip()
    if _ENV_MOUNT_RHS_RE.fullmatch(raw_txt):
        return ""
    if cur.type == "identifier":
        return f"${{{raw_txt}}}"
    if (
        cur.type == "member_expression"
        and _MOUNT_EXPR_RE.fullmatch(raw_txt)
        and not raw_txt.startswith(
            ("window.location", "document.location", "location.", "self.location")
        )
    ):
        return f"${{{raw_txt}}}"
    if cur.type == "binary_expression" and len(cur.named_children) >= 2:
        op_node = cur.child_by_field_name("operator") or (
            cur.children[1] if len(cur.children) >= 3 else None
        )
        if op_node is not None and raw[op_node.start_byte : op_node.end_byte] == b"+":
            left = _cst_url_template_from_expr(raw, cur.named_children[0], depth + 1)
            right = _cst_url_template_from_expr(raw, cur.named_children[1], depth + 1)
            if left is not None and right is not None:
                return left + right
    return None


def _collect_cst_var_decl(raw: bytes, decl_node: Any, raw_local: dict[str, str | None]) -> None:
    is_const = decl_node.type == "lexical_declaration" and any(
        tok.type == "const" for tok in decl_node.children
    )
    for decl in decl_node.named_children:
        if decl.type != "variable_declarator":
            continue
        lhs = decl.child_by_field_name("name") or (
            decl.named_children[0] if decl.named_children else None
        )
        rhs = decl.child_by_field_name("value")
        val = _cst_url_template_from_expr(raw, rhs) if (is_const and rhs is not None) else None
        if is_const and lhs is not None and lhs.type == "identifier" and val is not None:
            ident = raw[lhs.start_byte : lhs.end_byte].decode("utf-8", errors="replace")
            raw_local[ident] = val if raw_local.get(ident, val) == val else None
        elif lhs is not None:
            bound: set[str] = set()
            _collect_cst_pattern_idents(raw, lhs, bound)
            for b in bound:
                raw_local[b] = None


def _merge_cst_local_consts(
    outer_consts: dict[str, str],
    raw_local: dict[str, str | None],
    outer_blocked: frozenset[str] = frozenset(),
) -> tuple[dict[str, str], frozenset[str]]:
    if not raw_local:
        return outer_consts, outer_blocked
    merged = {k: v for k, v in outer_consts.items() if k not in raw_local}
    local_invalid = {k for k, v in raw_local.items() if v is None}
    pending = {k: v for k, v in raw_local.items() if v is not None}
    cur_blocked = (outer_blocked - set(pending)) | local_invalid
    if not pending:
        return merged, frozenset(cur_blocked)
    working = {**merged, **pending}
    for _ in range(4):
        for k in list(pending):
            working[k] = resolve_url_const_head(
                working[k],
                {ok: ov for ok, ov in working.items() if ok != k and is_resolvable_url_const_value(ov)},
                strip_unresolved_mount=False,
            )
    unresolved_pending = {k for k in pending if not is_resolvable_url_const_value(working[k])}
    eff_blocked = cur_blocked | unresolved_pending
    for k in list(pending):
        working[k] = resolve_url_const_head(
            working[k],
            {ok: ov for ok, ov in working.items() if ok != k and is_resolvable_url_const_value(ov)},
            strip_unresolved_mount=True,
            blocked_names=eff_blocked,
        )
    final_blocked = set(cur_blocked)
    for k in pending:
        if is_resolvable_url_const_value(working[k]):
            merged[k] = working[k]
            final_blocked.discard(k)
        else:
            final_blocked.add(k)
    return merged, frozenset(final_blocked)


def _collect_hoisted_cst_vars(raw: bytes, root: Any, out: set[str]) -> None:
    stack: list[tuple[Any, int]] = [(ch, 1) for ch in reversed(root.named_children)]
    steps = 0
    while stack and steps < _MAX_CST_NODES:
        n, depth = stack.pop()
        steps += 1
        if n.type in (
            "function_declaration",
            "generator_function_declaration",
            "function",
            "function_expression",
            "arrow_function",
            "method_definition",
        ):
            continue
        if n.type == "variable_declaration":
            for decl in n.named_children:
                if decl.type == "variable_declarator":
                    lhs = decl.child_by_field_name("name") or (
                        decl.named_children[0] if decl.named_children else None
                    )
                    if lhs is not None:
                        _collect_cst_pattern_idents(raw, lhs, out)
            continue
        if n.type == "for_in_statement" and any(tok.type == "var" for tok in n.children):
            left = n.child_by_field_name("left")
            if left is not None:
                _collect_cst_pattern_idents(raw, left, out)
        if depth < _MAX_CST_DEPTH:
            for ch in reversed(n.named_children):
                stack.append((ch, depth + 1))


def _cst_block_lexical_bindings(raw: bytes, scope_node: Any) -> set[str]:
    """Collect block-scoped (`let`, `const`, `catch`, `function`, `class`) names bound in `scope_node`."""
    names: set[str] = set()
    if scope_node.type == "catch_clause":
        c_param = scope_node.child_by_field_name("parameter")
        if c_param is not None:
            _collect_cst_pattern_idents(raw, c_param, names)
        return names
    if scope_node.type == "for_in_statement":
        if any(tok.type in ("let", "const") for tok in scope_node.children):
            left = scope_node.child_by_field_name("left")
            if left is not None:
                _collect_cst_pattern_idents(raw, left, names)
        return names
    if scope_node.type == "for_statement":
        init_node = scope_node.child_by_field_name("initializer")
        if init_node is not None and init_node.type == "lexical_declaration":
            for d in init_node.named_children:
                if d.type == "variable_declarator":
                    lhs = d.child_by_field_name("name") or (d.named_children[0] if d.named_children else None)
                    if lhs is not None:
                        _collect_cst_pattern_idents(raw, lhs, names)
        return names

    candidates = list(scope_node.named_children)
    if scope_node.type == "switch_body":
        candidates = [
            stmt
            for clause in scope_node.named_children
            if clause.type in ("switch_case", "switch_default")
            for stmt in clause.named_children
        ]
    for ch in candidates:
        decl_node = (
            (ch.child_by_field_name("declaration") or (ch.named_children[0] if ch.named_children else None))
            if ch.type == "export_statement"
            else ch
        )
        if decl_node is None:
            continue
        if decl_node.type == "lexical_declaration":
            for d in decl_node.named_children:
                if d.type == "variable_declarator":
                    lhs = d.child_by_field_name("name") or (d.named_children[0] if d.named_children else None)
                    if lhs is not None:
                        _collect_cst_pattern_idents(raw, lhs, names)
        elif decl_node.type in ("function_declaration", "generator_function_declaration", "class_declaration"):
            fn_id = decl_node.child_by_field_name("name")
            if fn_id is not None:
                _collect_cst_pattern_idents(raw, fn_id, names)
    return names


def _collect_mutated_cst_vars(raw: bytes, container: Any, out: set[str]) -> None:
    """Record outer-scope identifiers reassigned inside `container`, respecting nested lexical shadowing."""
    stack: list[tuple[Any, frozenset[str], int]] = [
        (ch, frozenset(), 1) for ch in reversed(container.named_children)
    ]
    steps = 0
    while stack and steps < _MAX_CST_NODES:
        n, shadowed, depth = stack.pop()
        steps += 1
        if n.type in (
            "function_declaration",
            "generator_function_declaration",
            "function",
            "function_expression",
            "arrow_function",
            "method_definition",
        ):
            continue
        next_shadowed = shadowed
        if n.type in ("statement_block", "for_statement", "for_in_statement", "catch_clause", "switch_body"):
            lex = _cst_block_lexical_bindings(raw, n)
            if lex:
                next_shadowed = shadowed | lex
        if n.type in ("assignment_expression", "augmented_assignment_expression"):
            lhs = n.child_by_field_name("left") or (n.named_children[0] if n.named_children else None)
            if lhs is not None:
                hits: set[str] = set()
                _collect_cst_pattern_idents(raw, lhs, hits)
                out.update(hits - next_shadowed)
        elif n.type == "update_expression":
            arg = n.child_by_field_name("argument") or (n.named_children[0] if n.named_children else None)
            if arg is not None:
                hits = set()
                _collect_cst_pattern_idents(raw, arg, hits)
                out.update(hits - next_shadowed)
        if depth < _MAX_CST_DEPTH:
            for ch in reversed(n.named_children):
                stack.append((ch, next_shadowed, depth + 1))


def _collect_cst_imported_idents(raw: bytes, root_node: Any) -> set[str]:
    names: set[str] = set()
    for ch in root_node.named_children:
        if ch.type != "import_statement":
            continue
        for sub in ch.named_children:
            if sub.type == "import_clause":
                for ic in sub.named_children:
                    if ic.type == "identifier":
                        names.add(raw[ic.start_byte : ic.end_byte].decode("utf-8", errors="replace"))
                    elif ic.type == "namespace_import":
                        for ns_c in ic.named_children:
                            if ns_c.type == "identifier":
                                names.add(raw[ns_c.start_byte : ns_c.end_byte].decode("utf-8", errors="replace"))
                    elif ic.type == "named_imports":
                        for sp in ic.named_children:
                            if sp.type == "import_specifier":
                                al = sp.child_by_field_name("alias") or sp.child_by_field_name("name")
                                if al is not None:
                                    names.add(raw[al.start_byte : al.end_byte].decode("utf-8", errors="replace"))
    return names


def _apply_cst_block_decls(
    raw: bytes,
    container: Any,
    outer_consts: dict[str, str],
    outer_blocked: frozenset[str] = frozenset(),
) -> tuple[dict[str, str], frozenset[str]]:
    """Update `outer_consts` with lexical local `const X = '/...'` bindings and drop shadowed ones."""
    raw_local: dict[str, str | None] = {}
    for ch in container.named_children:
        decl_node = (
            (ch.child_by_field_name("declaration") or (ch.named_children[0] if ch.named_children else None))
            if ch.type == "export_statement"
            else ch
        )
        if decl_node is None:
            continue
        if decl_node.type in ("lexical_declaration", "variable_declaration"):
            _collect_cst_var_decl(raw, decl_node, raw_local)
        elif decl_node.type in ("function_declaration", "generator_function_declaration", "class_declaration"):
            fn_id = decl_node.child_by_field_name("name")
            if fn_id is not None:
                bound_fn: set[str] = set()
                _collect_cst_pattern_idents(raw, fn_id, bound_fn)
                for b in bound_fn:
                    raw_local[b] = None
    mutated: set[str] = set()
    _collect_mutated_cst_vars(raw, container, mutated)
    for b in mutated:
        raw_local[b] = None
    return _merge_cst_local_consts(outer_consts, raw_local, outer_blocked)


def _unwrap_cst_expr(node: Any) -> Any:
    cur = node
    while cur is not None and cur.named_children:
        if cur.type in ("parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression"):
            cur = cur.named_children[0]
        elif cur.type == "type_assertion":
            cur = cur.named_children[-1]
        else:
            break
    return cur


def _cst_static_pair_key(raw: bytes, pair_node: Any) -> tuple[str, Any] | None:
    """Extract `(key_name, value_node)` for an object-literal `pair` with a static key."""
    if pair_node.type != "pair":
        return None
    k_node = pair_node.child_by_field_name("key") or (pair_node.named_children[0] if pair_node.named_children else None)
    v_node = pair_node.child_by_field_name("value") or (
        pair_node.named_children[-1] if len(pair_node.named_children) >= 2 else None
    )
    if k_node is None or v_node is None:
        return None
    key_name = ""
    if k_node.type in ("property_identifier", "identifier"):
        key_name = raw[k_node.start_byte : k_node.end_byte].decode("utf-8", errors="replace")
    elif k_node.type in ("string", "template_string") and not any(
        c.type == "template_substitution" for c in k_node.children
    ):
        key_name = _unquote_node(raw, k_node)
    elif k_node.type == "computed_property_name" and k_node.named_children:
        inner_k = _unwrap_cst_expr(k_node.named_children[0])
        if inner_k is not None and inner_k.type in ("string", "template_string") and not any(
            c.type == "template_substitution" for c in inner_k.children
        ):
            key_name = _unquote_node(raw, inner_k)
    return (key_name, v_node) if key_name else None


def _extract_cst_fetch_method(raw: bytes, opt_node: Any) -> str:
    """Read HTTP method only from a top-level `method` property on the options object literal."""
    obj = _unwrap_cst_expr(opt_node)
    if obj is None or obj.type != "object":
        return "GET"
    verb = "GET"
    for ch in obj.named_children:
        pair = _cst_static_pair_key(raw, ch)
        if pair is None or pair[0] != "method":
            continue
        val = _unwrap_cst_expr(pair[1])
        if (
            val is not None
            and val.type in ("string", "template_string")
            and not any(c.type == "template_substitution" for c in val.children)
        ):
            cand = _unquote_node(raw, val).strip().upper()
            verb = cand if cand in _FETCH_HTTP_VERBS else "GET"
        else:
            verb = "GET"
    return verb


def _extract_cst_object_request(
    raw: bytes,
    obj_node: Any,
    scope_consts: dict[str, str],
    *,
    verb_from_callee: str | None,
    blocked_names: frozenset[str] = frozenset(),
) -> tuple[str, str] | None:
    """Extract `(http_method, raw_url)` from `{ url: '/api/...', ...options }` SDK/axios request objects."""
    obj = _unwrap_cst_expr(obj_node)
    if obj is None or obj.type != "object":
        return None
    url_val: str | None = None
    explicit_method: str | None = None
    method_dynamic = False
    for ch in obj.named_children:
        pair = _cst_static_pair_key(raw, ch)
        if pair is None:
            continue
        key_name, v_node = pair
        if key_name == "url":
            tpl = _cst_url_template_from_expr(raw, v_node)
            cand = (
                resolve_url_const_head(tpl, scope_consts, blocked_names=blocked_names)
                if tpl is not None
                else ""
            )
            if cand and is_same_origin_url_path(cand):
                url_val = cand
            else:
                # A later dynamic/external `url:` overrides an earlier literal URL.
                url_val = None
        elif key_name == "method":
            val = _unwrap_cst_expr(v_node)
            if (
                val is not None
                and val.type in ("string", "template_string")
                and not any(c.type == "template_substitution" for c in val.children)
            ):
                cand_m = _unquote_node(raw, val).strip().upper()
                explicit_method = cand_m if cand_m in _FETCH_HTTP_VERBS else "GET"
                method_dynamic = False
            else:
                explicit_method = "GET"
                method_dynamic = True
    if not url_val:
        return None
    if explicit_method is not None and not method_dynamic:
        final_verb = explicit_method
    elif verb_from_callee is not None:
        final_verb = verb_from_callee
    else:
        final_verb = explicit_method or "GET"
    return final_verb, url_val


def extract_ts_http_calls_cst(
    source: str,
    *,
    is_tsx: bool = True,
    url_consts: dict[str, str] | None = None,
) -> list[tuple[str, str, int]] | None:
    """Extract `(http_method, raw_url, lineno)` from TS/TSX CST `call_expression` nodes.

    `url_consts` maps same-file string constants (`const BASE = '/things'`) to their values so
    `` get(`${BASE}/${id}`) `` and `get(BASE)` resolve to a path unless shadowed in a local scope.
    """
    if not has_treesitter():
        return None
    parser = _get_parser("tsx" if is_tsx else "ts")
    raw = source.encode("utf-8")
    tree = parse_ts_source(parser, raw)
    has_tauri_import = b"@tauri-apps" in raw or b"__TAURI__" in raw
    found: list[tuple[str, str, int]] = []
    init_consts = dict(url_consts or {})
    init_blocked = frozenset(_collect_cst_imported_idents(raw, tree.root_node) - set(init_consts))
    root_consts, root_blocked = _apply_cst_block_decls(raw, tree.root_node, init_consts, init_blocked)
    hoisted_root_vars: set[str] = set()
    _collect_hoisted_cst_vars(raw, tree.root_node, hoisted_root_vars)
    if hoisted_root_vars:
        root_consts = {k: v for k, v in root_consts.items() if k not in hoisted_root_vars}
        root_blocked = root_blocked | frozenset(hoisted_root_vars)

    stack: list[tuple[Any, dict[str, str], frozenset[str], int]] = [
        (tree.root_node, root_consts, root_blocked, 0)
    ]
    steps = 0
    while stack and steps < _MAX_CST_NODES:
        node, scope_consts, scope_blocked, depth = stack.pop()
        steps += 1
        ntype = node.type
        if ntype in (
            "function_declaration",
            "generator_function_declaration",
            "function",
            "function_expression",
            "arrow_function",
            "method_definition",
        ):
            bound: set[str] = set()
            params = node.child_by_field_name("parameters")
            if params is not None:
                _collect_cst_pattern_idents(raw, params, bound)
            else:
                single = node.child_by_field_name("parameter")
                if single is not None:
                    _collect_cst_pattern_idents(raw, single, bound)
            _collect_hoisted_cst_vars(raw, node, bound)
            if bound:
                scope_consts = {k: v for k, v in scope_consts.items() if k not in bound}
                scope_blocked = scope_blocked | frozenset(bound)
        elif ntype == "catch_clause":
            c_param = node.child_by_field_name("parameter")
            if c_param is not None:
                c_bound: set[str] = set()
                _collect_cst_pattern_idents(raw, c_param, c_bound)
                if c_bound:
                    scope_consts = {k: v for k, v in scope_consts.items() if k not in c_bound}
                    scope_blocked = scope_blocked | frozenset(c_bound)
        elif ntype == "for_in_statement":
            left = node.child_by_field_name("left")
            if left is not None:
                f_bound: set[str] = set()
                _collect_cst_pattern_idents(raw, left, f_bound)
                if f_bound:
                    scope_consts = {k: v for k, v in scope_consts.items() if k not in f_bound}
                    scope_blocked = scope_blocked | frozenset(f_bound)
        elif ntype == "for_statement":
            init_node = node.child_by_field_name("initializer")
            if init_node is not None and init_node.type in ("lexical_declaration", "variable_declaration"):
                for_local: dict[str, str | None] = {}
                _collect_cst_var_decl(raw, init_node, for_local)
                for_mutated: set[str] = set()
                _collect_mutated_cst_vars(raw, node, for_mutated)
                for b in for_mutated:
                    if b in for_local:
                        for_local[b] = None
                scope_consts, scope_blocked = _merge_cst_local_consts(
                    scope_consts, for_local, scope_blocked
                )
        elif ntype == "statement_block":
            scope_consts, scope_blocked = _apply_cst_block_decls(
                raw, node, scope_consts, scope_blocked
            )

        if ntype == "new_expression" and node.children:
            ctor_node = node.child_by_field_name("constructor") or (
                node.named_children[0] if node.named_children else None
            )
            while ctor_node is not None and ctor_node.type in _CALLEE_WRAPPERS and ctor_node.named_children:
                ctor_node = ctor_node.named_children[-1]
            ctor_name = ""
            if ctor_node is not None:
                if ctor_node.type == "identifier":
                    ctor_name = raw[ctor_node.start_byte : ctor_node.end_byte].decode("utf-8", errors="replace")
                elif ctor_node.type == "member_expression" and ctor_node.children:
                    prop_c = ctor_node.children[-1]
                    ctor_name = raw[prop_c.start_byte : prop_c.end_byte].decode("utf-8", errors="replace")
            if ctor_name == "EventSource":
                args_node = node.child_by_field_name("arguments") or next(
                    (c for c in node.children if c.type == "arguments"), None
                )
                if args_node is not None:
                    arg_items = [c for c in args_node.children if c.type not in ("(", ")", ",")]
                    first_arg = arg_items[0] if arg_items else None
                    if first_arg is not None:
                        tpl = _cst_url_template_from_expr(raw, first_arg)
                        url_val = (
                            resolve_url_const_head(tpl, scope_consts, blocked_names=scope_blocked)
                            if tpl is not None
                            else ""
                        )
                        if is_same_origin_url_path(url_val):
                            found.append(("GET", url_val, ctor_node.start_point[0] + 1))

        if ntype == "call_expression" and node.children:
            fn_node = node.children[0]
            # tree-sitter-typescript parses `await post<T>(url)` as a call whose function is
            # `await post`; unwrap await/parens/non-null so generic calls are not missed.
            while fn_node.type in _CALLEE_WRAPPERS and fn_node.named_children:
                fn_node = fn_node.named_children[-1]
            args_node = next((c for c in node.children if c.type == "arguments"), None)
            if args_node is not None:
                arg_items = [c for c in args_node.children if c.type not in ("(", ")", ",")]
                callee_name = ""
                if fn_node.type == "identifier":
                    callee_name = raw[fn_node.start_byte : fn_node.end_byte].decode("utf-8", errors="replace")
                elif fn_node.type == "member_expression" and fn_node.children:
                    prop_n = fn_node.children[-1]
                    callee_name = raw[prop_n.start_byte : prop_n.end_byte].decode("utf-8", errors="replace")

                first_arg = arg_items[0] if arg_items else None
                if callee_name == "invoke" and has_tauri_import and first_arg is not None and first_arg.type == "string":
                    cmd = _unquote_node(raw, first_arg)
                    if cmd:
                        tverb = "GET" if cmd.startswith(_TAURI_READ_PREFIXES) else "POST"
                        found.append((tverb, f"/tauri/{cmd}", fn_node.start_point[0] + 1))
                elif first_arg is not None:
                    tpl = _cst_url_template_from_expr(raw, first_arg)
                    url_val = (
                        resolve_url_const_head(tpl, scope_consts, blocked_names=scope_blocked)
                        if tpl is not None
                        else ""
                    )
                    upper_c = "DELETE" if callee_name.lower() == "del" else callee_name.upper()
                    if is_same_origin_url_path(url_val):
                        if upper_c in _HTTP_VERBS:
                            found.append((upper_c, url_val, fn_node.start_point[0] + 1))
                        elif callee_name in _FETCH_HELPERS:
                            verb = _extract_cst_fetch_method(raw, arg_items[1]) if len(arg_items) >= 2 else "GET"
                            found.append((verb, url_val, fn_node.start_point[0] + 1))
                    elif upper_c in _HTTP_VERBS or callee_name in _FETCH_HELPERS or callee_name == "axios":
                        obj_req = _extract_cst_object_request(
                            raw,
                            first_arg,
                            scope_consts,
                            verb_from_callee=upper_c if upper_c in _HTTP_VERBS else None,
                            blocked_names=scope_blocked,
                        )
                        if obj_req is not None:
                            found.append((obj_req[0], obj_req[1], fn_node.start_point[0] + 1))
        if depth < _MAX_CST_DEPTH:
            for ch in reversed(node.children):
                stack.append((ch, scope_consts, scope_blocked, depth + 1))

    return found


_RUST_AXUM_VERB_RE = re.compile(r"\b(?P<verb>get|post|put|patch|delete)\s*\(\s*(?P<fn>[A-Za-z_][\w:]*)")
_RUST_ATTR_VERB_RE = re.compile(
    r"""^\s*#\[\s*(?:actix_web::|rocket::)?(?P<verb>get|post|put|patch|delete)\s*\(\s*"(?P<path>/[^"]*)" """.strip()
)


def extract_rust_routes_cst(
    source: str,
    normalize_fn: Any,
) -> list[tuple[str, str, int, set[str]]] | None:
    """Extract Rust `axum` (including multi-scope `.nest`), `actix`/`rocket`, & `Tauri` routes via CST."""
    if not has_treesitter():
        return None
    parser = _get_parser("rust")
    raw = source.encode("utf-8")
    tree = parser.parse(raw)
    found: list[tuple[str, str, int, set[str]]] = []

    actix_scopes = re.findall(r'web::scope\(\s*"(/[^"]*)"', source)
    attr_default_scope = actix_scopes[0] if len(actix_scopes) == 1 else ""

    # 1. Attribute-attached `function_item` nodes (handles stacked `#[instrument]` + `#[post(...)]` / `#[tauri::command]`)
    item_stack: list[tuple[Any, str, int]] = [(tree.root_node, attr_default_scope, 0)]
    item_steps = 0
    while item_stack and item_steps < _MAX_CST_NODES:
        parent, scope_prefix, depth = item_stack.pop()
        item_steps += 1
        pending_attrs: list[str] = []
        pending_lines: list[int] = []
        nested_items: list[tuple[Any, str, int]] = []
        for ch in parent.children:
            if ch.type == "attribute_item":
                pending_attrs.append(raw[ch.start_byte : ch.end_byte].decode("utf-8", errors="replace"))
                pending_lines.append(ch.start_point[0] + 1)
                continue
            if ch.type == "function_item" and pending_attrs:
                fn_id_node = next((c for c in ch.children if c.type == "identifier"), None)
                fn_name = (
                    raw[fn_id_node.start_byte : fn_id_node.end_byte].decode("utf-8", errors="replace")
                    if fn_id_node is not None
                    else ""
                )
                for attr_txt, attr_line in zip(pending_attrs, pending_lines, strict=False):
                    if "tauri::command" in attr_txt and fn_name:
                        tverb = "GET" if fn_name.startswith(_TAURI_READ_PREFIXES) else "POST"
                        found.append((tverb, f"/tauri/{fn_name}", attr_line, {fn_name}))
                    else:
                        am = _RUST_ATTR_VERB_RE.search(attr_txt)
                        if am:
                            verb = am.group("verb").upper()
                            sub_p = am.group("path")
                            full_p = normalize_fn(sub_p) if sub_p.startswith("/api") else normalize_fn(scope_prefix, sub_p)
                            syms = {fn_name} if fn_name else set()
                            found.append((verb, full_p, attr_line, syms))
            pending_attrs.clear()
            pending_lines.clear()
            if ch.type in ("mod_item", "declaration_list") and depth < _MAX_CST_DEPTH:
                nested_items.append((ch, scope_prefix, depth + 1))
        item_stack.extend(reversed(nested_items))

    # 2. Scoped `axum::Router` `.nest(prefix, inner)` & `actix_web` `web::scope(prefix)` CST walk
    visited_calls: set[int] = set()
    expr_stack: list[tuple[Any, str, int]] = [(tree.root_node, "", 0)]
    expr_steps = 0
    while expr_stack and expr_steps < _MAX_CST_NODES:
        node, active_prefix, depth = expr_stack.pop()
        expr_steps += 1
        if node.type == "call_expression" and node.id not in visited_calls and node.children:
            fn_node = node.children[0]
            args_node = next((c for c in node.children if c.type == "arguments"), None)
            if args_node is not None:
                arg_items = [c for c in args_node.children if c.type not in ("(", ")", ",")]
                fn_txt = raw[fn_node.start_byte : fn_node.end_byte].decode("utf-8", errors="replace")
                if fn_node.type == "field_expression" and fn_node.children:
                    recv_node = fn_node.children[0]
                    field_node = fn_node.children[-1]
                    method_name = raw[field_node.start_byte : field_node.end_byte].decode("utf-8", errors="replace")
                    if method_name == "nest" and len(arg_items) >= 2 and arg_items[0].type == "string_literal":
                        visited_calls.add(node.id)
                        nested_pref = normalize_fn(active_prefix, _unquote_node(raw, arg_items[0]))
                        if depth < _MAX_CST_DEPTH:
                            expr_stack.append((arg_items[1], nested_pref, depth + 1))
                            expr_stack.append((recv_node, active_prefix, depth + 1))
                        continue
                    if method_name == "route" and len(arg_items) >= 2 and arg_items[0].type == "string_literal":
                        visited_calls.add(node.id)
                        sub_p = _unquote_node(raw, arg_items[0])
                        full_p = normalize_fn(sub_p) if sub_p.startswith("/api") else normalize_fn(active_prefix, sub_p)
                        arg2_txt = raw[arg_items[1].start_byte : arg_items[1].end_byte].decode("utf-8", errors="replace")
                        for vm in _RUST_AXUM_VERB_RE.finditer(arg2_txt):
                            found.append((vm.group("verb").upper(), full_p, field_node.start_point[0] + 1, {vm.group("fn").split("::")[-1]}))
                        if depth < _MAX_CST_DEPTH:
                            expr_stack.append((recv_node, active_prefix, depth + 1))
                        continue
                elif fn_txt.endswith("web::scope") and arg_items and arg_items[0].type == "string_literal":
                    visited_calls.add(node.id)
                    scoped_pref = normalize_fn(active_prefix, _unquote_node(raw, arg_items[0]))
                    if node.parent and depth < _MAX_CST_DEPTH:
                        for ch in reversed(node.parent.children):
                            if ch.id != node.id:
                                expr_stack.append((ch, scoped_pref, depth + 1))
                    continue
        if depth < _MAX_CST_DEPTH:
            for ch in reversed(node.children):
                expr_stack.append((ch, active_prefix, depth + 1))

    return found


def extract_go_routes_cst(source: str, norm_fn: Any) -> list[tuple[str, str, int]] | None:
    """Extract Go `net/http`, `chi`, `gin`, & `echo` routes with nested `r.Route` closure prefixes via CST."""
    if not has_treesitter():
        return None
    parser = _get_parser("go")
    raw = source.encode("utf-8")
    tree = parser.parse(raw)
    group_vars: dict[str, str] = {}
    found: list[tuple[str, str, int]] = []

    stack: list[tuple[Any, str, int]] = [(tree.root_node, "", 0)]
    steps = 0
    while stack and steps < _MAX_CST_NODES:
        node, closure_prefix, depth = stack.pop()
        steps += 1
        if node.type == "short_var_declaration" and len(node.children) >= 3:
            lhs = raw[node.children[0].start_byte : node.children[0].end_byte].decode("utf-8", errors="replace").strip()
            rhs = node.children[-1]
            if rhs.type == "call_expression" and rhs.children:
                sel = rhs.children[0]
                args = next((c for c in rhs.children if c.type == "argument_list"), None)
                if sel.type == "selector_expression" and args is not None and len(sel.children) >= 2:
                    parent_var = raw[sel.children[0].start_byte : sel.children[0].end_byte].decode("utf-8", errors="replace")
                    mname = raw[sel.children[-1].start_byte : sel.children[-1].end_byte].decode("utf-8", errors="replace")
                    str_arg = next((c for c in args.children if "string_literal" in c.type), None)
                    if mname in ("Group", "Route") and str_arg is not None:
                        base_p = group_vars.get(parent_var, closure_prefix)
                        group_vars[lhs] = norm_fn(base_p, _unquote_node(raw, str_arg))
        elif node.type == "call_expression" and node.children:
            sel = node.children[0]
            args = next((c for c in node.children if c.type == "argument_list"), None)
            if sel.type == "selector_expression" and args is not None and len(sel.children) >= 2:
                recv = raw[sel.children[0].start_byte : sel.children[0].end_byte].decode("utf-8", errors="replace")
                mname = raw[sel.children[-1].start_byte : sel.children[-1].end_byte].decode("utf-8", errors="replace")
                arg_items = [c for c in args.children if c.type not in ("(", ")", ",")]
                first_str = arg_items[0] if arg_items and "string_literal" in arg_items[0].type else None
                if mname in ("Route", "Group") and first_str is not None:
                    base_p = group_vars.get(recv, closure_prefix)
                    sub_pref = norm_fn(base_p, _unquote_node(raw, first_str))
                    if depth < _MAX_CST_DEPTH:
                        for extra in reversed(arg_items[1:]):
                            stack.append((extra, sub_pref, depth + 1))
                    continue
                if mname in ("HandleFunc", "Handle") and first_str is not None:
                    lit = _unquote_node(raw, first_str)
                    parts = lit.split(None, 1)
                    if len(parts) == 2 and parts[0].upper() in _HTTP_VERBS:
                        found.append((parts[0].upper(), norm_fn(closure_prefix, parts[1]), sel.children[-1].start_point[0] + 1))
                elif mname.upper() in _HTTP_VERBS and first_str is not None:
                    base_p = group_vars.get(recv, closure_prefix)
                    found.append((mname.upper(), norm_fn(base_p, _unquote_node(raw, first_str)), sel.children[-1].start_point[0] + 1))
        if depth < _MAX_CST_DEPTH:
            for ch in reversed(node.children):
                stack.append((ch, closure_prefix, depth + 1))

    return found
