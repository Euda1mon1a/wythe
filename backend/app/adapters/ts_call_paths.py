"""Read the frontend HTTP call paths that the main extractor leaves behind.

`_extract_ts_http_calls` records a call when its path argument is a literal, a template, or a
concatenation. This pass looks at every other HTTP call in the module. It reads paths built by a
simple local helper or a conditional, and it reports what still cannot be read, so a missing route
is never mistaken for a page that calls nothing.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from app.adapters.base import UnresolvedHttpCall
from app.adapters.treesitter_engine import (
    _CALLEE_WRAPPERS,
    _ENV_MOUNT_RHS_RE,
    _FETCH_HELPERS,
    _FETCH_HTTP_VERBS,
    _HTTP_VERBS,
    _MAX_CST_DEPTH,
    _MAX_CST_NODES,
    _MOUNT_EXPR_RE,
    _collect_cst_pattern_idents,
    _collect_hoisted_cst_vars,
    _cst_block_lexical_bindings,
    _cst_static_pair_key,
    _get_parser,
    _unquote_node,
    _unwrap_cst_expr,
    has_treesitter,
    is_same_origin_url_path,
)
from app.adapters.ts_reachability import MODULE_SYMBOL, ReachabilityIndex

if TYPE_CHECKING:
    from app.schemas.atlas import AtlasNode

_MAX_READ_DEPTH = 12
_MAX_ALTERNATIVES = 12
# One path argument. Constants that repeat each other would otherwise multiply at every level.
_MAX_READ_STEPS = 1000
_MAX_EXPRESSION_CHARS = 300

_CALL_HINT_RE = re.compile(
    r"\b(?:get|post|put|patch|del|delete|o?fetch|useFetch|useLazyFetch|apiRequest|request|httpClient|axios"
    r"|EventSource)\b",
    re.IGNORECASE,
)
_REDIRECT_HINT_RE = re.compile(r"\b(?:redirect|permanentRedirect|useRouter|useNavigate|Navigate|Redirect)\b")
_FUNCTION_TYPES = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "function",
        "function_expression",
        "generator_function",
        "arrow_function",
        "method_definition",
    }
)
_ALWAYS_HTTP = frozenset({"fetch", "$fetch", "ofetch", "useFetch", "useLazyFetch"})
_GLOBAL_OBJECTS = frozenset({"window", "globalThis", "self"})
_HTTP_PACKAGES = frozenset(
    {"axios", "ky", "got", "superagent", "ofetch", "undici", "wretch", "cross-fetch", "node-fetch"}
)
_CLIENT_FACTORY_RE = re.compile(r"^(?:await\s+)?(?:axios|ky|got|ofetch|superagent)\s*\.\s*(?:create|extend)\s*\(")
_EXTERNAL_URL_RE = re.compile(r"(?:[a-z][a-z0-9+.-]*:|//)", re.IGNORECASE)
_LOCATION_RE = re.compile(r"(?:^|\.)location(?:\.|$)")
# A parameter or property that carries a whole path into a client function.
_PATH_NAME_RE = re.compile(r"(?:path|pathname|url|uri|endpoint|href|route|input|resource)$", re.IGNORECASE)
_CLIENT_NAME_RE = re.compile(r"^(?:api|http|axios|ky|rest|client)$|(?:Api|Http|Axios|Rest|Client)$")


@dataclass(frozen=True)
class PathCarrier:
    """A function that is handed the path it requests, such as `send(path)` or `send({ url })`."""

    function: str
    # Position of the parameter, and the property that holds the path when it is an object.
    index: int
    prop: str | None = None


@dataclass(frozen=True)
class UnreadCall:
    """An HTTP-shaped call whose path argument could not be read."""

    name: str
    receiver: str | None
    http_method: str
    path_expression: str
    line: int
    # True when the callee is a known HTTP transport; otherwise `HttpCallees` decides.
    certain: bool = True
    # Set when the enclosing function is handed the path. The calls to that function say what is
    # requested, and from where.
    carrier: PathCarrier | None = None
    # True for such a call: the path goes to a function that makes the request.
    via_wrapper: bool = False


@dataclass
class CallPathScan:
    """What one module contributes: calls read here, calls left unread, and its client functions."""

    source: str = ""
    resolved: list[tuple[str, str, int]] = field(default_factory=list)
    unread: list[UnreadCall] = field(default_factory=list)
    # `(receiver, name)` of callees that this module calls with a readable path.
    path_callees: set[tuple[str | None, str]] = field(default_factory=set)
    # Functions named like an HTTP call (`get`, `api.get`, `ApiClient.get`), and the subset whose
    # parameter supplies the request path, so their call sites carry the real path.
    client_functions: set[str] = field(default_factory=set)
    path_functions: set[str] = field(default_factory=set)
    # Qualified names of every function in the module.
    functions: set[str] = field(default_factory=set)
    # Top-level names: HTTP client objects, `new X()` instances, and `export default name`.
    clients: set[str] = field(default_factory=set)
    instances: dict[str, str] = field(default_factory=dict)
    aliases: dict[str, str] = field(default_factory=dict)
    top_level: set[str] = field(default_factory=set)


@dataclass(frozen=True)
class _Part:
    """One piece of a path: literal text, or a runtime expression rendered as `${...}`."""

    text: str
    literal: bool
    # A deployment prefix such as `process.env.API_URL` or `this.basePath`.
    mount: bool = False
    # `(function, parameter name, property)` when a parameter supplies this piece.
    supplier: _Supplier | None = field(default=None, compare=False)


_PathParts = tuple[_Part, ...]
_Supplier = tuple[Any, str, str | None]


@dataclass(frozen=True)
class _Binding:
    kind: str  # const | var | param | function | import | opaque
    node: Any = None


def _is_http_name(name: str) -> bool:
    return name.upper() in _HTTP_VERBS or name.lower() == "del" or name in _FETCH_HELPERS or name == "axios"


class _PathReader:
    """Evaluates path expressions of one module with lexical scoping."""

    def __init__(self, raw: bytes, root: Any, url_consts: dict[str, str] | None) -> None:
        self.raw = raw
        self.root = root
        self._url_consts = url_consts or {}
        self._blocks: dict[int, dict[str, _Binding]] = {}
        self._hoisted: dict[int, set[str]] = {}
        self._assigned: set[str] | None = None
        self._steps = 0

    def text(self, node: Any) -> str:
        return self.raw[node.start_byte : node.end_byte].decode("utf-8", errors="replace")

    # -- scopes ---------------------------------------------------------------------------

    def block_bindings(self, container: Any) -> dict[str, _Binding]:
        cached = self._blocks.get(container.id)
        if cached is not None:
            return cached
        out: dict[str, _Binding] = {}
        for child in container.named_children:
            decl = child
            if child.type == "export_statement":
                decl = child.child_by_field_name("declaration")
                if decl is None:
                    continue
            if decl.type == "import_statement":
                names: set[str] = set()
                for clause in decl.named_children:
                    if clause.type == "import_clause":
                        self._import_names(clause, names)
                for name in names:
                    out[name] = _Binding("import", decl)
            elif decl.type in ("lexical_declaration", "variable_declaration"):
                is_const = any(tok.type == "const" for tok in decl.children)
                for item in decl.named_children:
                    lhs = item.child_by_field_name("name") if item.type == "variable_declarator" else None
                    if lhs is None:
                        continue
                    if lhs.type == "identifier":
                        value = item.child_by_field_name("value")
                        kind = "const" if is_const and value is not None else "var"
                        out[self.text(lhs)] = _Binding(kind, value)
                    else:
                        bound: set[str] = set()
                        _collect_cst_pattern_idents(self.raw, lhs, bound)
                        out.update(dict.fromkeys(bound, _Binding("opaque")))
            elif decl.type in ("function_declaration", "generator_function_declaration"):
                name_node = decl.child_by_field_name("name")
                if name_node is not None:
                    out[self.text(name_node)] = _Binding("function", decl)
            else:
                name_node = decl.child_by_field_name("name") if decl.type.endswith("_declaration") else None
                if name_node is not None:
                    out[self.text(name_node)] = _Binding("opaque", decl)
        self._blocks[container.id] = out
        return out

    def _import_names(self, clause: Any, out: set[str]) -> None:
        for item in clause.named_children:
            if item.type == "identifier":
                out.add(self.text(item))
            elif item.type == "namespace_import":
                out.update(self.text(c) for c in item.named_children if c.type == "identifier")
            elif item.type == "named_imports":
                for spec in item.named_children:
                    local = spec.child_by_field_name("alias") or spec.child_by_field_name("name")
                    if local is not None:
                        out.add(self.text(local))

    def lookup(self, node: Any, name: str) -> _Binding | None:
        """The innermost declaration of `name` visible from `node`, or None when it is global."""
        cur = node.parent
        while cur is not None:
            if cur.type in _FUNCTION_TYPES or cur.type == "program":
                params = cur.child_by_field_name("parameters") or cur.child_by_field_name("parameter")
                if params is not None:
                    bound: set[str] = set()
                    _collect_cst_pattern_idents(self.raw, params, bound)
                    if name in bound:
                        return _Binding("param", cur)
            if cur.type in ("statement_block", "program"):
                hit = self.block_bindings(cur).get(name)
                if hit is not None:
                    return hit
            elif cur.type in (
                "catch_clause", "for_in_statement", "for_statement", "switch_body"
            ) and name in _cst_block_lexical_bindings(self.raw, cur):
                return _Binding("opaque")
            if cur.type in _FUNCTION_TYPES or cur.type == "program":
                if cur.id not in self._hoisted:
                    self._hoisted[cur.id] = set()
                    _collect_hoisted_cst_vars(self.raw, cur, self._hoisted[cur.id])
                if name in self._hoisted[cur.id]:
                    return _Binding("opaque")
            cur = cur.parent
        return None

    def _reassigned(self) -> set[str]:
        """Names assigned anywhere in the module, whose imported constant value cannot be trusted."""
        if self._assigned is None:
            self._assigned = set()
            for node in _walk(self.root):
                if node.type in ("assignment_expression", "augmented_assignment_expression"):
                    _collect_cst_pattern_idents(self.raw, node.child_by_field_name("left"), self._assigned)
        return self._assigned

    # -- expressions ----------------------------------------------------------------------

    def read(self, node: Any, frames: dict[int, tuple[dict[str, Any], Any]] | None = None, depth: int = 0) -> list[_PathParts]:
        """Every path `node` can produce. `frames` maps a helper being read to its call's arguments."""
        frames = frames or {}
        cur = self._unwrap(node)
        self._steps = 1 if depth == 0 else self._steps + 1
        if depth > _MAX_READ_DEPTH or self._steps > _MAX_READ_STEPS:
            return [(self._runtime(cur, frames),)]
        kind = cur.type
        paths: list[_PathParts] | None = None
        if kind == "string":
            value = _unquote_node(self.raw, cur)
            paths = None if "${" in value else [(_Part(value, True),)]
        elif kind == "template_string":
            paths = self._read_template(cur, frames, depth)
        elif kind == "binary_expression":
            paths = self._read_binary(cur, frames, depth)
        elif kind == "ternary_expression":
            arms = [cur.child_by_field_name("consequence"), cur.child_by_field_name("alternative")]
            paths = [
                path
                for arm in arms
                if arm is not None and self._unwrap(arm).type not in ("null", "undefined")
                for path in self.read(arm, frames, depth + 1)
            ]
        elif kind in ("identifier", "shorthand_property_identifier"):
            paths = self._read_name(cur, frames, depth)
        elif kind == "member_expression":
            member = self._object_member(cur)
            if member is not None and member.type not in _FUNCTION_TYPES:
                paths = self.read(member, frames, depth + 1)
        elif kind == "call_expression":
            paths = self._read_helper_call(cur, frames, depth)
        if not paths or len(paths) > _MAX_ALTERNATIVES:
            return [(self._runtime(cur, frames),)]
        return list(dict.fromkeys(paths))

    def _unwrap(self, node: Any) -> Any:
        cur = _unwrap_cst_expr(node)
        while cur.type == "await_expression" and cur.named_children:
            cur = _unwrap_cst_expr(cur.named_children[-1])
        return cur

    def _join(self, left: list[_PathParts], right: list[_PathParts]) -> list[_PathParts]:
        joined = [a + b for a in left for b in right]
        return joined[: _MAX_ALTERNATIVES + 1]

    def _read_template(self, node: Any, frames: dict[int, Any], depth: int) -> list[_PathParts]:
        paths: list[_PathParts] = [()]
        pos = node.start_byte + 1
        for sub in node.children:
            if sub.type != "template_substitution":
                continue
            paths = self._append_text(paths, pos, sub.start_byte)
            inner = next((c for c in sub.named_children if c.type != "comment"), None)
            if inner is not None:
                paths = self._join(paths, self.read(inner, frames, depth + 1))
            pos = sub.end_byte
        return self._append_text(paths, pos, node.end_byte - 1)

    def _append_text(self, paths: list[_PathParts], start: int, end: int) -> list[_PathParts]:
        piece = self.raw[start:end].decode("utf-8", errors="replace")
        return [(*p, _Part(piece, True)) for p in paths] if piece else paths

    def _read_binary(self, node: Any, frames: dict[int, Any], depth: int) -> list[_PathParts] | None:
        operator = node.child_by_field_name("operator")
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if operator is None or left is None or right is None:
            return None
        if operator.type == "+":
            return self._join(self.read(left, frames, depth + 1), self.read(right, frames, depth + 1))
        if operator.type in ("||", "??"):
            fallback = self._unwrap(right)
            if fallback.type in ("string", "template_string") and not _unquote_node(self.raw, fallback):
                return self.read(left, frames, depth + 1)  # `BASE ?? ""` is just `BASE`
        return None

    def _read_name(self, node: Any, frames: dict[int, Any], depth: int) -> list[_PathParts] | None:
        name = self.text(node)
        binding = self.lookup(node, name)
        if binding is None or binding.kind == "import":
            if name in self._url_consts and name not in self._reassigned():
                return [(_Part(self._url_consts[name], True),)]
            return None
        if binding.kind == "const":
            return self.read(binding.node, frames, depth + 1)
        if binding.kind == "param" and binding.node.id in frames:
            args, caller_frames = frames[binding.node.id]
            if args.get(name) is not None:
                return self.read(args[name], caller_frames, depth + 1)
        return None

    def _object_member(self, node: Any) -> Any:
        """The value of `paths.item` when `const paths = {...}` is an object literal in scope."""
        obj, prop = node.child_by_field_name("object"), node.child_by_field_name("property")
        if obj is None or prop is None or obj.type != "identifier":
            return None
        binding = self.lookup(obj, self.text(obj))
        literal = _unwrap_cst_expr(binding.node) if binding is not None and binding.kind == "const" else None
        if literal is None or literal.type != "object":
            return None
        for item in literal.named_children:
            if item.type == "method_definition":
                name_node = item.child_by_field_name("name")
                if name_node is not None and self.text(name_node) == self.text(prop):
                    return item
            pair = _cst_static_pair_key(self.raw, item)
            if pair is not None and pair[0] == self.text(prop):
                return _unwrap_cst_expr(pair[1])
        return None

    def function_for(self, node: Any) -> Any:
        """The function an expression names, when it is declared in this module."""
        cur = _unwrap_cst_expr(node)
        if cur.type == "member_expression":
            cur = self._object_member(cur)
        elif cur.type == "identifier":
            binding = self.lookup(cur, self.text(cur))
            if binding is None or binding.kind not in ("const", "function"):
                return None
            cur = _unwrap_cst_expr(binding.node)
        if cur is not None and cur.type == "call_expression":
            callee, args = cur.child_by_field_name("function"), cur.child_by_field_name("arguments")
            if callee is not None and args is not None and self.text(callee).split(".")[-1] == "useCallback":
                cur = args.named_children[0] if args.named_children else None
        return cur if cur is not None and cur.type in _FUNCTION_TYPES else None

    def _read_helper_call(self, node: Any, frames: dict[int, Any], depth: int) -> list[_PathParts] | None:
        callee, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
        helper = self.function_for(callee) if callee is not None else None
        if helper is None or args is None or helper.id in frames or helper.type.startswith("generator"):
            return None
        returned = self._returned_expressions(helper)
        if not returned:
            return None
        arg_nodes = [a for a in args.named_children if a.type != "comment"]
        inner = {**frames, helper.id: (dict(zip(self.param_names(helper), arg_nodes, strict=False)), frames)}
        return [path for expr in returned for path in self.read(expr, inner, depth + 1)]

    def _param_patterns(self, fn: Any) -> list[Any]:
        single = fn.child_by_field_name("parameter")
        if single is not None:
            return [single]
        params = fn.child_by_field_name("parameters")
        return [
            item.child_by_field_name("pattern") or item.child_by_field_name("left") or item
            for item in (params.named_children if params is not None else [])
            if item.type != "comment"
        ]

    def param_names(self, fn: Any) -> list[str]:
        # A destructured parameter keeps its position under a name no expression can use.
        return [self.text(p) if p.type == "identifier" else "" for p in self._param_patterns(fn)]

    def param_position(self, fn: Any, name: str) -> tuple[int, str | None] | None:
        """Position of parameter `name`, and its property when it is destructured (`({ url })`)."""
        for idx, pattern in enumerate(self._param_patterns(fn)):
            if pattern.type == "identifier":
                if self.text(pattern) == name:
                    return idx, None
                continue
            bound: set[str] = set()
            _collect_cst_pattern_idents(self.raw, pattern, bound)
            if name in bound:
                for item in pattern.named_children:
                    key, value = item.child_by_field_name("key"), item.child_by_field_name("value")
                    if key is not None and value is not None and self.text(value) == name:
                        return idx, self.text(key)
                return idx, name
        return None

    def _returned_expressions(self, fn: Any) -> list[Any]:
        body = fn.child_by_field_name("body")
        if body is None:
            return []
        if body.type != "statement_block":
            return [body]
        out: list[Any] = []
        stack = [body]
        while stack:
            cur = stack.pop()
            if cur.type == "return_statement":
                value = next((c for c in cur.named_children if c.type != "comment"), None)
                if value is not None:
                    out.append(value)
                continue
            stack.extend(c for c in reversed(cur.named_children) if c.type not in _FUNCTION_TYPES)
        return out

    def _runtime(self, node: Any, frames: dict[int, Any]) -> _Part:
        src = " ".join(self.text(node).split())
        return _Part(
            f"${{{src}}}",
            False,
            mount=self._is_mount(node, src),
            supplier=self._supplier_of(node, frames) if self._steps <= _MAX_READ_STEPS else None,
        )

    def _is_mount(self, node: Any, src: str) -> bool:
        if _ENV_MOUNT_RHS_RE.fullmatch(src):
            return True
        if not _MOUNT_EXPR_RE.fullmatch(src) or _LOCATION_RE.search(src):
            return False
        head = src.split(".", 1)[0]
        return head == "this" or self.lookup(node, head) is None

    def _supplier_of(self, node: Any, frames: dict[int, Any]) -> _Supplier | None:
        """The function and parameter that carry a path into this expression."""
        is_name = node.type in ("identifier", "shorthand_property_identifier")
        for ident in [node] if is_name else _walk(node):
            if ident.type not in ("identifier", "shorthand_property_identifier"):
                continue
            name = self.text(ident)
            binding = self.lookup(ident, name)
            if binding is None:
                continue
            if binding.kind == "param" and binding.node.id not in frames:
                parent = ident.parent
                prop = parent.child_by_field_name("property") if parent.type == "member_expression" else None
                prop_name = self.text(prop) if prop is not None else None
                if is_name or _PATH_NAME_RE.search(prop_name or name):
                    return binding.node, name, prop_name
            elif binding.kind == "var" and is_name:
                for value in self._assigned_values(ident, name, binding.node):
                    for path in self.read(value, frames, _MAX_READ_DEPTH - 3):
                        supplier = path_supplier(path)
                        if supplier is not None:
                            return supplier
        return None

    def _assigned_values(self, node: Any, name: str, initial: Any) -> Iterator[Any]:
        if initial is not None:
            yield initial
        scope = node.parent
        while scope is not None and scope.type not in _FUNCTION_TYPES and scope.type != "program":
            scope = scope.parent
        for item in _walk(scope) if scope is not None else ():
            if item.type == "assignment_expression":
                left, right = item.child_by_field_name("left"), item.child_by_field_name("right")
                if left is None or right is None or self.text(left) != name:
                    continue
                # `url = url + x` would only lead back here.
                if not any(c.type == "identifier" and self.text(c) == name for c in _walk(right)):
                    yield right


def _walk(root: Any) -> Iterator[Any]:
    stack: list[tuple[Any, int]] = [(root, 0)]
    steps = 0
    while stack and steps < _MAX_CST_NODES:
        node, depth = stack.pop()
        steps += 1
        yield node
        if depth < _MAX_CST_DEPTH:
            stack.extend((child, depth + 1) for child in reversed(node.children))


def path_supplier(path: _PathParts) -> _Supplier | None:
    """The function and parameter that supply the path itself.

    `BASE + path` counts. One segment (`/items/${id}`) or a host (`${base}/items`) does not.
    """
    written = ""
    for idx, part in enumerate(path):
        if part.literal:
            written += part.text
            if "?" in written or "#" in written:
                return None
            continue
        if written.strip("/") and written.endswith("/"):
            return None
        if part.supplier is not None:
            rest = "".join(p.text for p in path[idx + 1 :] if p.literal)
            return None if "/" in rest.split("?", 1)[0] else part.supplier
    return None


def _render(path: _PathParts) -> str:
    return "".join(part.text for part in path)


def _qualified_name(reader: _PathReader, fn: Any) -> tuple[str, str] | None:
    """`(name, qualified name)` of a function: `get`, `api.get`, or `ApiClient.get`."""
    name_node = fn.child_by_field_name("name")
    own = reader.text(name_node) if name_node is not None else ""
    cur = fn.parent
    while cur is not None and cur.type in (
        "arguments", "call_expression", "parenthesized_expression", "as_expression", "satisfies_expression"
    ):
        cur = cur.parent
    if not own and cur is not None:
        if cur.type == "variable_declarator":
            lhs = cur.child_by_field_name("name")
            own = reader.text(lhs) if lhs is not None else ""
            return (own, own) if own else None
        if cur.type == "pair":
            key = cur.child_by_field_name("key")
            own = reader.text(key).strip("'\"") if key is not None else ""
            cur = cur.parent
        elif cur.type in ("public_field_definition", "field_definition"):
            key = cur.child_by_field_name("name") or cur.child_by_field_name("property")
            own = reader.text(key) if key is not None else ""
            cur = cur.parent
    if not own:
        return None
    if fn.type in ("function_declaration", "generator_function_declaration"):
        return own, own
    while cur is not None and cur.type in ("object", "class_body", "as_expression", "satisfies_expression"):
        cur = cur.parent
    owner = cur.child_by_field_name("name") if cur is not None else None
    return own, f"{reader.text(owner)}.{own}" if owner is not None else own


def _enclosing_client_function(reader: _PathReader, node: Any) -> bool:
    cur = node.parent
    while cur is not None:
        if cur.type in _FUNCTION_TYPES:
            named = _qualified_name(reader, cur)
            if named is not None and _is_http_name(named[0]):
                return True
        cur = cur.parent
    return False


def _callee(reader: _PathReader, node: Any) -> tuple[str, str | None, Any] | None:
    """`(name, receiver text, receiver node)` of a call, looking through `await get<T>(...)`."""
    fn = node.child_by_field_name("constructor" if node.type == "new_expression" else "function")
    while fn is not None and fn.type in _CALLEE_WRAPPERS and fn.named_children:
        fn = fn.named_children[-1]
    if fn is None:
        return None
    if fn.type == "identifier":
        return reader.text(fn), None, None
    if fn.type == "member_expression":
        obj, prop = fn.child_by_field_name("object"), fn.child_by_field_name("property")
        if obj is not None and prop is not None:
            return reader.text(prop), reader.text(obj), obj
    return None


def _request_shape(
    reader: _PathReader, name: str, args: list[Any], method_of: Any
) -> tuple[str, Any] | None:
    """`(http method, path argument)` of an HTTP-shaped call."""
    verb = "DELETE" if name.lower() == "del" else name.upper()
    is_verb = verb in _HTTP_VERBS
    first = _unwrap_cst_expr(args[0])
    if first.type == "object":
        url_node: Any = None
        method = verb if is_verb else "GET"
        for item in first.named_children:
            pair = _cst_static_pair_key(reader.raw, item)
            if item.type == "shorthand_property_identifier":
                pair = (reader.text(item), item)
            if pair is None:
                continue
            if pair[0] == "url":
                url_node = pair[1]
            elif pair[0] == "method" and not is_verb:
                method = method_of(reader.raw, first)
        return (method, url_node) if url_node is not None else None
    if is_verb:
        return verb, args[0]
    if first.type == "string" and len(args) >= 2:
        stated = _unquote_node(reader.raw, first).upper()
        if stated in _FETCH_HTTP_VERBS:
            return stated, args[1]  # request("GET", path)
    return (method_of(reader.raw, args[1]) if len(args) >= 2 else "GET"), args[0]


def _is_transport(reader: _PathReader, node: Any, name: str, receiver: str | None, receiver_node: Any) -> bool:
    if name == "EventSource" or (name in _ALWAYS_HTTP and (receiver is None or receiver in _GLOBAL_OBJECTS)):
        return True
    root = receiver_node if receiver_node is not None else node
    root_name = receiver if receiver is not None else name
    if receiver_node is not None and receiver_node.type != "identifier":
        return False
    binding = reader.lookup(root, root_name)
    if binding is None:
        return root_name == "axios"
    if binding.kind == "import":
        source = binding.node.child_by_field_name("source")
        return source is not None and _unquote_node(reader.raw, source) in _HTTP_PACKAGES
    return binding.kind == "const" and bool(_CLIENT_FACTORY_RE.match(reader.text(binding.node)))


def scan_call_paths(
    source: str,
    recorded: set[tuple[int, int]],
    *,
    is_tsx: bool = True,
    url_consts: dict[str, str] | None = None,
    mount_prefixes: tuple[str, ...] = (),
    html_api_base: str | None = None,
) -> CallPathScan | None:
    """Read the HTTP calls whose byte span is not in `recorded`; None without Tree-sitter."""
    from app.adapters.typescript_nextjs import (
        _extract_cst_fetch_method_safe,
        _normalize_ts_url,
        _resolve_relative_api_url,
    )

    if not has_treesitter():
        return None
    scan = CallPathScan(source=source)
    if not _CALL_HINT_RE.search(source):
        return scan
    raw = source.encode("utf-8")
    root = _get_parser("tsx" if is_tsx else "ts").parse(raw).root_node
    reader = _PathReader(raw, root, url_consts)
    _collect_top_level(reader, scan)

    for node in _walk(root):
        if node.type in _FUNCTION_TYPES:
            named = _qualified_name(reader, node)
            if named is not None:
                scan.functions.add(named[1])
                if _is_http_name(named[0]):
                    scan.client_functions.add(named[1])
            continue
        if node.type not in ("call_expression", "new_expression"):
            continue
        callee = _callee(reader, node)
        args_node = node.child_by_field_name("arguments")
        if callee is None or args_node is None:
            continue
        name, receiver, receiver_node = callee
        if not (name == "EventSource" if node.type == "new_expression" else _is_http_name(name)):
            continue
        args = [a for a in args_node.named_children if a.type != "comment"]
        shape = _request_shape(reader, name, args, _extract_cst_fetch_method_safe) if args else None
        if shape is None:
            continue
        method, path_node = shape
        is_recorded = (node.start_byte, node.end_byte) in recorded
        if is_recorded:
            scan.path_callees.add((receiver, name))
            if not _enclosing_client_function(reader, node):
                continue

        line = _call_line(node)
        found: dict[str, str] = {}
        mounted: dict[str, str] = {}
        unread = False
        carrier: PathCarrier | None = None
        for path in reader.read(path_node):
            supplied_by = _supplying_function(reader, path)
            if supplied_by is not None and _is_http_name(supplied_by.function.rpartition(".")[2]):
                # `get(path) { return fetch(BASE + path) }`: the callers of `get` carry the path.
                scan.path_functions.add(supplied_by.function)
                continue
            url = _resolve_relative_api_url(
                _render(path), mount_prefixes=mount_prefixes, html_api_base=html_api_base
            )
            if not url or _EXTERNAL_URL_RE.match(url):
                continue
            if path_supplier(path) is not None:  # `/api/v1${path}` names no route by itself
                unread = True
                carrier = carrier or supplied_by
                continue
            if is_same_origin_url_path(url):
                found.setdefault(_normalize_ts_url(url, mount_prefixes=mount_prefixes), url)
                continue
            tail = _render(path[1:])
            if path[0].mount and is_same_origin_url_path(tail):
                mounted.setdefault(_normalize_ts_url(tail, mount_prefixes=mount_prefixes), tail)
                continue
            unread = True
        if is_recorded:
            continue
        # A deployment prefix hides nothing by itself, but it is no second path either.
        found = found or mounted
        if found:
            scan.path_callees.add((receiver, name))
            scan.resolved.extend((method, url, line) for url in found.values())
        if unread:
            scan.unread.append(
                UnreadCall(
                    name=name,
                    receiver=receiver,
                    http_method=method,
                    path_expression=_expression_text(reader, path_node),
                    line=line,
                    certain=_is_transport(reader, node, name, receiver, receiver_node),
                    carrier=carrier,
                )
            )
    return scan


def _expression_text(reader: _PathReader, node: Any) -> str:
    text = " ".join(reader.text(node).split())
    return text if len(text) <= _MAX_EXPRESSION_CHARS else f"{text[:_MAX_EXPRESSION_CHARS]}..."


def _supplying_function(reader: _PathReader, path: _PathParts) -> PathCarrier | None:
    """The named function that is handed this path, if one is."""
    supplier = path_supplier(path)
    if supplier is None:
        return None
    fn, param, prop = supplier
    named, position = _qualified_name(reader, fn), reader.param_position(fn, param)
    if named is None or position is None:
        return None
    return PathCarrier(named[1], position[0], position[1] or prop)


@dataclass(frozen=True)
class _CarrierUse:
    """One call to a client function that is handed a path, or a bare reference to it."""

    receiver: str | None
    name: str
    line: int
    path_expression: str = ""
    http_method: str = "GET"
    supplied_by: PathCarrier | None = None
    is_reference: bool = False
    is_external: bool = False


def _carrier_uses(
    source: str, local_names: set[str], member_names: set[str], carrier: PathCarrier, method: str
) -> list[_CarrierUse]:
    """Uses of a function called as one of `local_names`, or as `<receiver>.<member name>`."""
    from app.adapters.typescript_nextjs import _extract_cst_fetch_method_safe

    raw = source.encode("utf-8")
    root = _get_parser("tsx").parse(raw).root_node
    reader = _PathReader(raw, root, None)
    uses: list[_CarrierUse] = []
    for node in _walk(root):
        passed_on = _passed_on(reader, node, local_names, member_names)
        if passed_on is not None:
            uses.append(_CarrierUse(*passed_on, int(node.start_point[0]) + 1, is_reference=True))
            continue
        callee = _callee(reader, node) if node.type == "call_expression" else None
        args_node = node.child_by_field_name("arguments")
        if callee is None or args_node is None:
            continue
        if callee[0] not in (local_names if callee[1] is None else member_names):
            continue
        args = [a for a in args_node.named_children if a.type != "comment"]
        spread = next((a for a in args[: carrier.index + 1] if a.type == "spread_element"), None)
        if spread is None and len(args) <= carrier.index:
            continue
        path_node, suffix = _unwrap_cst_expr(args[carrier.index]) if spread is None else spread, ""
        if carrier.prop is not None and path_node.type == "object":
            path_node = _object_value(reader, path_node, carrier.prop)
            if path_node is None:
                continue  # this call leaves the path out, so it makes no request
        elif carrier.prop is not None and path_node.type in ("identifier", "member_expression"):
            suffix = f".{carrier.prop}"
        paths = reader.read(path_node)
        stated = method
        if method == "DYNAMIC":  # the function takes the method, by itself or inside its options
            verbs = [_unquote_node(raw, a).upper() for a in args if a.type == "string"]
            options = args[carrier.index + 1] if len(args) > carrier.index + 1 else None
            stated = next((v for v in verbs if v in _FETCH_HTTP_VERBS), None) or (
                _extract_cst_fetch_method_safe(raw, options) if options is not None else "GET"
            )
        supplied_by = next((s for p in paths if (s := _supplying_function(reader, p)) is not None), None)
        if supplied_by is not None and supplied_by.prop is None and suffix:
            supplied_by = replace(supplied_by, prop=carrier.prop)
        uses.append(
            _CarrierUse(
                receiver=callee[1],
                name=callee[0],
                line=_call_line(node),
                path_expression=f"{_expression_text(reader, path_node)}{suffix}",
                http_method=stated,
                supplied_by=supplied_by,
                is_external=all(_EXTERNAL_URL_RE.match(_render(p)) for p in paths),
            )
        )
    return uses


def _object_value(reader: _PathReader, obj: Any, key: str) -> Any:
    for item in obj.named_children:
        if item.type == "shorthand_property_identifier" and reader.text(item) == key:
            return item
        pair = _cst_static_pair_key(reader.raw, item)
        if pair is not None and pair[0] == key:
            return pair[1]
    return None


def _passed_on(
    reader: _PathReader, node: Any, local_names: set[str], member_names: set[str]
) -> tuple[str | None, str] | None:
    """`(receiver, name)` where a function is handed on instead of called."""
    if node.type in ("identifier", "shorthand_property_identifier"):
        name = reader.text(node)
        if name in local_names and (node.type != "identifier" or _is_value_reference(node)):
            return None, name
    elif node.type == "member_expression":  # `useSWR(key, api.send)`
        obj, prop = node.child_by_field_name("object"), node.child_by_field_name("property")
        if obj is not None and prop is not None and reader.text(prop) in member_names and _is_value_reference(node):
            return reader.text(obj), reader.text(prop)
    elif node.type == "object_pattern":  # `const { send } = api`
        value = node.parent.child_by_field_name("value") if node.parent.type == "variable_declarator" else None
        for item in node.named_children if value is not None else ():
            key = reader.text(item.child_by_field_name("key") or item.child_by_field_name("left") or item)
            if key in member_names:
                return reader.text(value), key
    return None


def _is_value_reference(node: Any) -> bool:
    """True when an identifier is passed on (`useSWR(key, fetcher)`), not called or declared."""
    parent = node.parent
    while parent is not None and parent.type in _CALLEE_WRAPPERS:
        node, parent = parent, parent.parent
    if parent is None or parent.type in (
        "import_specifier", "import_clause", "export_specifier", "namespace_import", "export_statement"
    ):
        return False
    if parent.type == "call_expression":
        return False  # the callee; an argument's parent is `arguments`
    if parent.type in _FUNCTION_TYPES or parent.type in ("variable_declarator", "required_parameter"):
        name_node = parent.child_by_field_name("name") or parent.child_by_field_name("pattern")
        return name_node is None or name_node.id != node.id
    return True


def _call_line(node: Any) -> int:
    fn = node.child_by_field_name("constructor" if node.type == "new_expression" else "function")
    while fn.type in _CALLEE_WRAPPERS and fn.named_children:
        fn = fn.named_children[-1]
    return int(fn.start_point[0]) + 1


def _collect_top_level(reader: _PathReader, scan: CallPathScan) -> None:
    for name, binding in reader.block_bindings(reader.root).items():
        if binding.kind == "import":
            continue
        scan.top_level.add(name)
        value = _unwrap_cst_expr(binding.node) if binding.kind == "const" else None
        if value is None:
            continue
        if _CLIENT_FACTORY_RE.match(reader.text(value)):
            scan.clients.add(name)
        elif value.type == "new_expression":
            ctor = value.child_by_field_name("constructor")
            if ctor is not None and ctor.type == "identifier":
                scan.instances[name] = reader.text(ctor)
    for stmt in reader.root.named_children:
        if stmt.type == "export_statement" and any(c.type == "default" for c in stmt.children):
            value = stmt.child_by_field_name("value")
            if value is not None and value.type == "identifier":
                scan.aliases["default"] = reader.text(value)


class HttpCallees:
    """Decides across modules whether an unread call really is an HTTP request.

    `get(x)` may be a request, a `Map` lookup, or a typed method such as `items.get(id)` whose own
    request was already read. Only a callee known to take a request path counts.
    """

    def __init__(self, scans: dict[Path, CallPathScan], reach: ReachabilityIndex | None) -> None:
        self._scans = scans
        self._reach = reach
        # Name in the module it comes from -> `(module, exported name)` of the exports that carry it.
        self._exports: dict[str, list[tuple[Path, str]]] = {}
        for path, exported, original in reach.named_exports() if reach is not None else ():
            self._exports.setdefault(original, []).append((path, exported))
        self._path_callees = {
            declared
            for path, scan in scans.items()
            for receiver, name in scan.path_callees
            if (declared := self._declared(path, receiver, name)) is not None
        }

    def is_request(self, path: Path, call: UnreadCall) -> bool:
        if call.certain:
            return True
        declared = self._declared(path, call.receiver, call.name)
        if declared is not None:
            module, name = declared
            scan = self._scans.get(module)
            if declared in self._path_callees:
                return True
            if scan is not None:
                owner = name.partition(".")[0]
                if name in scan.path_functions or (owner in scan.clients and call.receiver is not None):
                    return True
                if name in scan.client_functions or call.receiver is None:
                    return False
        own = self._scans[path]
        if (call.receiver, call.name) in own.path_callees:
            return True
        if call.receiver == "this":
            return any(fn.endswith(f".{call.name}") for fn in own.path_functions)
        return call.receiver is not None and bool(_CLIENT_NAME_RE.search(call.receiver.split(".")[-1]))

    def unread_requests(self) -> list[tuple[Path, UnreadCall]]:
        """Every HTTP request whose path stays unread, at the place that chooses the path."""
        out: list[tuple[Path, UnreadCall]] = []
        carriers: deque[tuple[Path, UnreadCall]] = deque()
        # Carriers already looked at, and whether their callers account for the request.
        followed: dict[tuple[Path, PathCarrier], bool] = {}
        pending = [(path, call) for path, scan in self._scans.items() for call in scan.unread]
        progress = True
        while progress:
            progress = False
            waiting: list[tuple[Path, UnreadCall]] = []
            for path, call in pending:
                if not self.is_request(path, call):
                    waiting.append((path, call))
                    continue
                progress = True
                (out if call.carrier is None else carriers).append((path, call))
            pending = waiting
            while carriers:
                path, call = carriers.popleft()
                self._follow_carrier(path, call, followed, carriers, out)
        return list(dict.fromkeys(out))

    def _follow_carrier(
        self,
        module: Path,
        call: UnreadCall,
        followed: dict[tuple[Path, PathCarrier], bool],
        carriers: deque[tuple[Path, UnreadCall]],
        out: list[tuple[Path, UnreadCall]],
    ) -> None:
        """Replace a request inside `apiFetch(path)` with the calls that hand it a path."""
        if call.carrier is None:
            return
        key = (module, call.carrier)
        if key in followed:
            if not followed[key]:
                out.append((module, call))
            return
        followed[key] = True  # a function that calls itself accounts for its own request
        target = (module, call.carrier.function)
        owner, _, name = call.carrier.function.rpartition(".")
        exported_names = set() if owner else self._exported_names(target)
        member_names = {name} if owner else exported_names
        has_caller = False
        is_passed_on = False
        for path, scan in self._scans.items():
            local_names = set() if owner else self._local_names(path, target, exported_names)
            if not local_names and not any((n if owner else f".{n}") in scan.source for n in member_names):
                continue
            for use in _carrier_uses(
                scan.source, local_names, member_names, call.carrier, call.http_method
            ):
                is_use = self._is_use_of(path, use, target)
                if is_use is False:
                    continue
                if use.is_reference or is_use is None:
                    is_passed_on = True
                    continue
                has_caller = True
                if use.supplied_by is not None and _is_http_name(
                    use.supplied_by.function.rpartition(".")[2]
                ):
                    scan.path_functions.add(use.supplied_by.function)
                elif not use.is_external:
                    site = UnreadCall(
                        name=use.name,
                        receiver=use.receiver,
                        http_method=use.http_method,
                        path_expression=use.path_expression,
                        line=use.line,
                        carrier=use.supplied_by,
                        via_wrapper=True,
                    )
                    (out if site.carrier is None else carriers).append((path, site))
        followed[key] = has_caller and not is_passed_on
        if not followed[key]:
            out.append((module, call))

    def _exported_names(self, target: tuple[Path, str]) -> set[str]:
        """Every name other modules can import a function by, such as `default` or `send as post`."""
        names: set[str] = set()
        pending = [target[1]]
        while pending:
            for path, exported in self._exports.get(pending.pop(), ()):
                if exported not in names and self._resolve_export(path, exported) == target:
                    names.add(exported)
                    pending.append(exported)
        return names

    def _local_names(self, path: Path, target: tuple[Path, str], exported_names: set[str]) -> set[str]:
        """What one module calls a function that it declares or imports."""
        if path == target[0]:
            return {target[1]}
        imports = self._reach.imports_of(path) if self._reach is not None else {}
        return {
            local
            for local, (_, imported) in imports.items()
            if imported in exported_names and self._resolve(path, local) == target
        }

    def _is_use_of(self, path: Path, use: _CarrierUse, target: tuple[Path, str]) -> bool | None:
        """Whether a use names the function `target`; None when its receiver cannot be told."""
        declared = self._declared(path, use.receiver, use.name)
        if declared == target:
            return True
        scan = self._scans.get(declared[0]) if declared is not None else None
        if use.receiver is None or "." not in target[1] or (scan is not None and declared[1] in scan.functions):
            return False
        return True if use.receiver == "this" and path == target[0] else None

    def _declared(self, path: Path, receiver: str | None, name: str) -> tuple[Path, str] | None:
        """Module and qualified name that declare a callee, following imports and re-exports."""
        if receiver is None:
            return self._resolve(path, name)
        if not re.fullmatch(r"[A-Za-z_$][\w$]*", receiver):
            return None
        owner = self._resolve(path, receiver)
        if owner is None:
            return None
        module, owner_name = owner
        if owner_name == "*":
            return self._resolve_export(module, name)
        scan = self._scans.get(module)
        class_name = scan.instances.get(owner_name) if scan is not None else None
        if class_name is not None:
            declared_class = self._resolve(module, class_name)
            if declared_class is not None:
                module, owner_name = declared_class
        return module, f"{owner_name}.{name}"

    def _resolve(self, path: Path, name: str) -> tuple[Path, str] | None:
        scan = self._scans.get(path)
        if scan is not None and name in scan.top_level:
            return path, name
        return self._unaliased(self._reach.resolve_binding(path, name) if self._reach is not None else None)

    def _resolve_export(self, path: Path, name: str) -> tuple[Path, str] | None:
        return self._unaliased(self._reach.resolve_export(path, name) if self._reach is not None else None)

    def _unaliased(self, hit: tuple[Path, str] | None) -> tuple[Path, str] | None:
        """See through `export default name`."""
        if hit is None:
            return None
        module_scan = self._scans.get(hit[0])
        return hit[0], module_scan.aliases.get(hit[1], hit[1]) if module_scan is not None else hit[1]


def locate_unresolved_calls(
    scans: dict[Path, CallPathScan],
    nodes_by_path: dict[Path, AtlasNode],
    reach: ReachabilityIndex | None = None,
    entry_ids_for: Callable[[Path, str], tuple[str, ...]] | None = None,
) -> list[UnresolvedHttpCall]:
    """Attach the caller, its symbol, and its entry pages to every request left unread."""
    out: list[UnresolvedHttpCall] = []
    for path, call in HttpCallees(scans, reach).unread_requests():
        node = nodes_by_path.get(path)
        if node is None:
            continue
        symbol = reach.enclosing_symbol(path, call.line) if reach is not None else MODULE_SYMBOL
        live = reach.is_live(path, symbol) if reach is not None and reach.has_roots else None
        out.append(
            UnresolvedHttpCall(
                caller_node_id=node.id,
                http_method=call.http_method,
                path_expression=call.path_expression,
                via_wrapper=call.via_wrapper,
                source_file=node.source_file,
                line=call.line,
                caller_symbol=None if symbol == MODULE_SYMBOL else symbol,
                reachable=live,
                entry_node_ids=entry_ids_for(path, symbol) if live and entry_ids_for is not None else (),
            )
        )
    return sorted(out, key=lambda c: (c.source_file, c.line, c.http_method, c.path_expression))


def page_redirects(
    pages: dict[Path, str], sources: dict[Path, str], reach: ReachabilityIndex | None
) -> dict[str, str]:
    """Map each page node ID in `pages` that always redirects to its target."""
    out: dict[str, str] = {}
    for path, node_id in pages.items():
        # A page may re-export its component from another module.
        module, component = (reach.resolve_export(path, "default") if reach is not None else None) or (path, "default")
        source = sources.get(module)
        target = page_redirect_target(source, component) if source is not None else None
        if target is not None:
            out[node_id] = target
    return out


def page_redirect_target(source: str, component: str, *, is_tsx: bool = True) -> str | None:
    """Where a page component always sends the visitor, or None when it does not always redirect."""
    if not has_treesitter() or not _REDIRECT_HINT_RE.search(source):
        return None
    raw = source.encode("utf-8")
    root = _get_parser("tsx" if is_tsx else "ts").parse(raw).root_node
    reader = _PathReader(raw, root, None)
    binding = reader.block_bindings(root).get(component)
    fn = _unwrap_cst_expr(binding.node) if binding is not None and binding.node is not None else None
    if fn is None:
        for stmt in root.named_children:
            if stmt.type == "export_statement" and any(c.type == "default" for c in stmt.children):
                value = stmt.child_by_field_name("value") or stmt.child_by_field_name("declaration")
                fn = _unwrap_cst_expr(value) if value is not None else None
    if fn is not None and fn.type == "identifier":
        fn = reader.function_for(fn)
    if fn is None or fn.type not in _FUNCTION_TYPES:
        return None
    return _always_redirects(reader, fn)


def _always_redirects(reader: _PathReader, fn: Any) -> str | None:
    body = fn.child_by_field_name("body")
    if body is None:
        return None
    if body.type != "statement_block":
        return _redirect_expression(reader, body)
    for stmt in body.named_children:
        if stmt.type in ("expression_statement", "return_statement"):
            expr = next((c for c in stmt.named_children if c.type != "comment"), None)
            target = _redirect_expression(reader, expr) if expr is not None else None
            if target is not None or stmt.type == "return_statement":
                return target
        elif stmt.type not in (
            "comment", "empty_statement", "lexical_declaration", "variable_declaration", "function_declaration",
            "type_alias_declaration", "interface_declaration",
        ):
            return None  # a branch, loop, or try: the redirect may not happen
    return None


def _redirect_expression(reader: _PathReader, node: Any) -> str | None:
    cur = _unwrap_cst_expr(node)
    while cur.type in ("await_expression", "unary_expression") and cur.named_children:
        cur = _unwrap_cst_expr(cur.named_children[-1])  # `void navigate("/x")`
    if cur.type == "jsx_self_closing_element":
        tag = cur.child_by_field_name("name")
        if tag is None or reader.text(tag) not in ("Navigate", "Redirect"):
            return None
        for attr in cur.named_children:
            parts = attr.named_children if attr.type == "jsx_attribute" else []
            if len(parts) == 2 and reader.text(parts[0]) == "to":
                value = parts[1]
                if value.type == "jsx_expression" and value.named_children:
                    value = value.named_children[0]
                return _redirect_path(reader, value)
        return None
    if cur.type != "call_expression":
        return None
    callee, args_node = _callee(reader, cur), cur.child_by_field_name("arguments")
    args = [a for a in args_node.named_children if a.type != "comment"] if args_node is not None else []
    if callee is None or not args:
        return None
    name, receiver, receiver_node = callee
    if name in ("useEffect", "useLayoutEffect"):
        effect = _unwrap_cst_expr(args[0])
        return _always_redirects(reader, effect) if effect.type in _FUNCTION_TYPES else None
    if receiver is None:
        binding = reader.lookup(cur, name)
        if binding is None:
            return None
        is_redirect = (binding.kind == "import" and name in ("redirect", "permanentRedirect")) or (
            binding.kind == "const" and reader.text(binding.node).startswith("useNavigate(")
        )
    else:
        binding = reader.lookup(cur, receiver) if receiver_node.type == "identifier" else None
        is_redirect = (
            name in ("replace", "push")
            and binding is not None
            and binding.kind == "const"
            and reader.text(binding.node).startswith("useRouter(")
        )
    return _redirect_path(reader, args[0]) if is_redirect else None


def _redirect_path(reader: _PathReader, node: Any) -> str | None:
    paths = reader.read(node)
    if len(paths) != 1:
        return None
    target = "".join(part.text if part.literal else "{param}" for part in paths[0])
    return target if is_same_origin_url_path(target) or _EXTERNAL_URL_RE.match(target) else None
