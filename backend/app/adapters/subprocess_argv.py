"""Read the argument list of a static `subprocess` call without running the scanned code.

A name is only followed when one unconditional assignment is the sole binding that can
reach the call. Reassigned, mutated, shadowed, branch-dependent and runtime values yield
`None`, because a missing edge is preferable to one that points at the wrong script.
"""

from __future__ import annotations

import ast
import posixpath
import re
import shlex
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Literal

from app.adapters.inline_store_truth import _MAX_EVAL_STR_LEN, _eval_str_expr

_MAX_DEPTH = 24
_MAX_USES = 200  # per name; beyond this a binding is reported as unsure
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
_FRAMES = (ast.Module, *_FUNCS, ast.Lambda, ast.ClassDef)
_LOOPS = (ast.For, ast.AsyncFor, ast.While)
_TRIES = (ast.Try, ast.TryStar)
_ASSIGNS = (ast.Assign, ast.AnnAssign, ast.AugAssign)
_PATTERN_NAMES = (ast.ExceptHandler, ast.MatchAs, ast.MatchStar, ast.MatchMapping)
_IDENTITY_CALLS = frozenset(
    {"builtins.str", "os.fspath", "os.path.abspath", "os.path.realpath", "os.path.normpath"}
)
_PATH_JOINS = frozenset(
    {"os.path.join", *(f"pathlib.{n}" for n in ("Path", "PosixPath", "PurePath", "PurePosixPath"))}
)
# Calls that read a list argument and never change it.
_READ_ONLY_CALLS = frozenset(
    {"all", "any", "enumerate", "len", "list", "print", "repr", "sorted", "str", "tuple"}
)
_READ_ONLY_METHODS = frozenset(
    {"critical", "debug", "error", "exception", "info", "join", "log", "warning"}
)
_LIST_READERS = frozenset({"copy", "count", "index"})

_PYTHON_RE = re.compile(r"(?:python|pypy)[\d.]*")
_SHELL_RE = re.compile(r"(?:ba|z|da|k)?sh")
_ENV_ASSIGN_RE = re.compile(r"[A-Za-z_]\w*=")
_PROJECT_RUNNERS = frozenset({"uv", "poetry", "pipenv", "pdm", "rye", "hatch"})
_SHELL_META_RE = re.compile(r"[;&|<>$`()\n]")

# `code` is `python -c`, `command` is `sh -c`, `none` starts no named script.
Slot = Literal["script", "module", "command", "code", "none", "unknown"]


@dataclass(frozen=True)
class ArgValue:
    """`text`: literal string. `repo`: path anchored on `__file__`. `python`: `sys.executable`.

    `many` stands for a starred or concatenated sequence of unknown length.
    """

    kind: Literal["text", "repo", "python", "many"]
    text: str = ""


@dataclass(frozen=True)
class ArgItem:
    expr: ast.expr
    value: ArgValue | None
    inline: bool  # written directly in the call, not reached through a name


@dataclass(frozen=True)
class _Binding:
    node: ast.AST  # the name node, definition or import that binds
    stmt: ast.stmt | None
    kind: Literal["assign", "def", "import", "other"]
    value: ast.expr | None = None
    origin: str = ""


def script_slot(
    values: list[ArgValue | None], resolves: Callable[[ArgValue], bool]
) -> tuple[Slot, int]:
    """Locate the argument that names what the command starts; everything after it is data."""
    idx = 0
    while idx < len(values):
        program = values[idx]
        if program is None or program.kind == "many":
            break
        name = "python" if program.kind == "python" else PurePosixPath(program.text).name
        if _PYTHON_RE.fullmatch(name) or _SHELL_RE.fullmatch(name):
            return _interpreter_slot(values, idx + 1, python=not _SHELL_RE.fullmatch(name))
        if name in _PROJECT_RUNNERS and values[idx + 1 : idx + 2] == [ArgValue("text", "run")]:
            idx += 2
        elif name in {"env", "nohup"} or (idx and _ENV_ASSIGN_RE.match(program.text)):
            idx += 1
        else:
            return ("script" if resolves(program) else "unknown"), idx
    return "unknown", idx


def _interpreter_slot(
    values: list[ArgValue | None], idx: int, *, python: bool
) -> tuple[Slot, int]:
    takes_value = "WX" if python else "oO"
    while idx < len(values):
        val = values[idx]
        if val is not None and val.kind == "many":
            return "unknown", idx
        if val is None or val.kind != "text" or val.text[:1] not in {"-", "+"} or val.text == "-":
            return "script", idx
        if val.text == "--":
            return "script", idx + 1
        if val.text.startswith("--"):
            if python or "file" in val.text:  # long options that may consume the next argument
                return "unknown", idx
            idx += 1
            continue
        step = 1
        for pos, flag in enumerate(val.text[1:], start=2):
            attached = pos < len(val.text)
            if python and flag in "cm":
                return ("none" if attached else "code" if flag == "c" else "module"), idx + 1
            if flag == "c":
                return "command", idx + 1
            if flag == "s" and not python:
                return "none", idx  # the script arrives on stdin
            if flag in takes_value:
                step = 1 if attached and python else 2
                if python:
                    break
        idx += step
    return "none", idx


def command_words(text: str) -> list[ArgValue | None]:
    """Split one plain shell command; anything with shell syntax stays unread."""
    if _SHELL_META_RE.search(text):
        return []
    try:
        return [ArgValue("text", word) for word in shlex.split(text)]
    except ValueError:
        return []


class ArgvReader:
    """Scope-aware reader for the argument lists of one parsed module."""

    def __init__(
        self, tree: ast.Module, rel: str, is_subprocess_call: Callable[[ast.Call], bool]
    ) -> None:
        self._tree = tree
        self._rel = rel
        self._is_subprocess_call = is_subprocess_call
        self._parents: dict[ast.AST, ast.AST] = {}
        self._slots: dict[ast.AST, tuple[ast.AST, str, int]] = {}  # statement -> its block
        self._outer_names: dict[tuple[ast.AST, str], ast.AST] = {}
        self._bindings: dict[tuple[ast.AST, str], list[_Binding]] = {}
        self._writes: dict[tuple[ast.AST, str], list[ast.Name]] = {}  # uses that may mutate
        self._values: dict[ast.AST, ArgValue | None] = {}
        self._loose: dict[ast.AST, str | None] = {}
        self._helpers: dict[ast.AST, ArgValue | None] = {}
        self._index()

    # -- public -----------------------------------------------------------------

    def items(self, expr: ast.AST | None, call: ast.Call) -> list[ArgItem] | None:
        """Flatten an argument-list expression, or `None` when it is not a readable list."""
        return self._items(expr, call, inline=True, depth=0)

    def exec_items(self, call: ast.Call) -> list[ArgItem]:
        """Flatten the positional arguments of `create_subprocess_exec(program, *args)`."""
        return self._elements(call.args, call, inline=True, depth=0)

    def loose_text(self, expr: ast.expr, site: ast.AST, depth: int = 0) -> str | None:
        """Existing inline evaluation (unknown parts become `__dyn__`), minus stale names."""
        if expr in self._loose:
            return self._loose[expr]
        self._loose[expr] = None
        env: dict[str, str] = {}
        if depth <= _MAX_DEPTH:
            for node in ast.walk(expr):
                if isinstance(node, ast.Name) and node.id not in env:
                    bound = self._reaching(node.id, site)
                    if bound is not None and bound.kind == "assign" and bound.value and bound.stmt:
                        text = self.loose_text(bound.value, bound.stmt, depth + 1)
                        if text is not None:
                            env[node.id] = text
        self._loose[expr] = _eval_str_expr(expr, env)
        return self._loose[expr]

    def may_hold_text(self, name: str, site: ast.AST) -> bool:
        """False when the visible name is a parameter, list or other non-text binding."""
        owner = self._owner(name, site)
        return owner is None or all(
            b.value is not None and not isinstance(_leftmost(b.value), (ast.List, ast.Tuple))
            for b in self._bindings[(owner, name)]
        )

    # -- scopes -----------------------------------------------------------------

    def _index(self) -> None:
        nodes = list(ast.walk(self._tree))
        for parent in nodes:
            for field_name, value in ast.iter_fields(parent):
                for idx, child in enumerate(value if isinstance(value, list) else [value]):
                    if isinstance(child, ast.AST):
                        self._parents[child] = parent
                        if isinstance(child, ast.stmt):
                            self._slots[child] = (parent, field_name, idx)
        for node in nodes:
            if isinstance(node, (ast.Global, ast.Nonlocal)):
                scope = self._scope(node)
                outer = self._tree if isinstance(node, ast.Global) else self._enclosing(scope)
                if scope is not outer:
                    self._outer_names.update({(scope, name): outer for name in node.names})
        for node in nodes:
            self._index_binding(node)
        for node in nodes:
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                owner = self._owner(node.id, node)
                if owner is not None and not self._only_reads(node):
                    self._writes.setdefault((owner, node.id), []).append(node)

    def _index_binding(self, node: ast.AST) -> None:
        scope = self._scope(node)
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            stmt = self._stmt(node)
            if isinstance(self._parents[node], ast.NamedExpr):
                while isinstance(scope, _COMPREHENSIONS):
                    scope = self._scope(scope)
            if isinstance(stmt, ast.AnnAssign) and stmt.target is node and stmt.value is None:
                self._bindings.setdefault((scope, node.id), [])  # declared, not assigned
            elif isinstance(stmt, _ASSIGNS) and self._parents[node] is stmt:
                aliased = len(getattr(stmt, "targets", [node])) > 1
                kind = "other" if aliased or isinstance(stmt, ast.AugAssign) else "assign"
                self._bind(scope, node.id, _Binding(node, stmt, kind, stmt.value))
            else:
                self._bind(scope, node.id, _Binding(node, stmt, "other"))
        elif isinstance(node, ast.arg):
            self._bind(scope, node.arg, _Binding(node, None, "other"))
        elif isinstance(node, (*_FUNCS, ast.ClassDef)):
            is_def = isinstance(node, ast.FunctionDef)
            self._bind(scope, node.name, _Binding(node, node, "def" if is_def else "other"))
        elif isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                origin = alias.name if alias.asname else top
                self._bind(
                    scope, alias.asname or top, _Binding(node, node, "import", origin=origin)
                )
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                origin = f"{'.' * node.level}{node.module or ''}.{alias.name}"
                self._bind(
                    scope, alias.asname or alias.name, _Binding(node, node, "import", origin=origin)
                )
        elif isinstance(node, _PATTERN_NAMES):
            name = getattr(node, "rest" if isinstance(node, ast.MatchMapping) else "name")
            if name:
                self._bind(scope, name, _Binding(node, self._stmt(node), "other"))

    def _bind(self, scope: ast.AST, name: str, binding: _Binding) -> None:
        while (scope, name) in self._outer_names:
            scope = self._outer_names[(scope, name)]
        self._bindings.setdefault((scope, name), []).append(binding)

    def _stmt(self, node: ast.AST) -> ast.stmt | None:
        cur: ast.AST | None = node
        while cur is not None and not isinstance(cur, ast.stmt):
            cur = self._parents.get(cur)
        return cur

    def _climb(self, node: ast.AST, kinds: tuple[type, ...]) -> ast.AST:
        child, cur = node, self._parents.get(node)
        while cur is not None:
            if isinstance(cur, kinds):
                # Decorators, defaults and base classes belong to the enclosing scope.
                if isinstance(cur, (*_FUNCS, ast.ClassDef)):
                    inside = child in self._slots
                else:
                    inside = not isinstance(cur, ast.Lambda) or child is cur.body
                if inside or isinstance(node, ast.arg):
                    return cur
            child, cur = cur, self._parents.get(cur)
        return self._tree

    def _scope(self, node: ast.AST) -> ast.AST:
        return self._climb(node, (*_FRAMES, *_COMPREHENSIONS))

    def _frame(self, node: ast.AST) -> ast.AST:
        return self._climb(node, _FRAMES)

    def _enclosing(self, scope: ast.AST) -> ast.AST:
        outer = self._scope(scope)
        while isinstance(outer, ast.ClassDef):
            outer = self._scope(outer)
        return outer

    def _owner(self, name: str, site: ast.AST) -> ast.AST | None:
        """Scope whose binding of `name` is visible at `site`; `None` for builtins."""
        scope = self._scope(site)
        while (scope, name) not in self._bindings:
            if scope is self._tree:
                return None
            scope = self._outer_names.get((scope, name)) or self._enclosing(scope)
        return scope

    # -- which binding or use can reach a site ------------------------------------

    def _ancestors(self, node: ast.AST, frame: ast.AST) -> Iterator[tuple[ast.AST, ast.AST]]:
        """Yield `(ancestor, child on the way to node)` inside one frame."""
        child, cur = node, self._parents.get(node)
        while cur is not None:
            yield cur, child
            if cur is frame:
                return
            child, cur = cur, self._parents.get(cur)

    def _cannot_precede(self, node: ast.AST, site: ast.AST, frame: ast.AST) -> bool:
        """Whether `node` never runs before `site` within one execution of `frame`."""
        if self._frame(node) is not frame:
            return False
        stmt = self._stmt(node)
        if stmt is self._stmt(site):
            # `argv = run(argv)` binds after its right-hand side has been evaluated.
            is_target = isinstance(getattr(node, "ctx", None), ast.Store)
            if not (is_target and isinstance(stmt, _ASSIGNS) and self._parents[node] is stmt):
                return False
        path = list(self._ancestors(node, frame))
        if isinstance(stmt, ast.Return):  # the frame ends here, unless `finally` still runs
            return not any(isinstance(cur, _TRIES) and cur.finalbody for cur, _ in path)
        above = dict(self._ancestors(site, frame))
        if any(isinstance(cur, _LOOPS) and cur in above for cur, _ in path):
            return False
        for cur, child in path:
            if isinstance(cur, ast.If) and above.get(cur, child) is not child:
                here, there = self._slots.get(child), self._slots.get(above[cur])
                if here and there and here[1] != there[1]:
                    return True  # opposite branches of one `if`
        return stmt is self._stmt(site) or (
            (node.lineno, node.col_offset) >= (site.end_lineno, site.end_col_offset)
        )

    def _reaching(self, name: str, site: ast.AST) -> _Binding | None:
        """The only binding of `name` that can reach `site`, or `None` when unsure."""
        owner = self._owner(name, site)
        if owner is None:
            return None
        frame = self._frame(site)
        candidates = self._bindings[(owner, name)]
        if len(candidates) > _MAX_USES:
            return None
        bound: _Binding | None = None
        for cand in candidates:
            if owner is frame and self._cannot_precede(cand.node, site, frame):
                continue
            if bound is not None:
                return None
            bound = cand
        if bound is None or bound.stmt is None or self._scope(bound.stmt) is not owner:
            return None
        for star in self._bindings.get((owner, "*"), []):
            if star.stmt.lineno > bound.stmt.lineno:
                return None
        block, field_name, idx = self._slots[bound.stmt]
        if owner is not frame:
            # A closure may run at any time, so the binding must be unconditional.
            return bound if block is owner and field_name == "body" else None
        for cur in (site, *(anc for anc, _ in self._ancestors(site, frame))):
            slot = self._slots.get(cur)
            if slot is not None and slot[:2] == (block, field_name):
                return bound if idx < slot[2] else None
        return None

    def _list_unchanged(self, name: str, site: ast.AST) -> bool:
        """Every use of the list that may precede `site` only reads it."""
        owner = self._owner(name, site)
        frame = self._frame(site)
        writes = self._writes.get((owner, name), []) if owner is not None else []
        return not writes or (
            owner is frame
            and len(writes) <= _MAX_USES
            and all(self._cannot_precede(use, site, frame) for use in writes)
        )

    def _only_reads(self, use: ast.Name) -> bool:
        parent = self._parents[use]
        if isinstance(parent, ast.keyword):
            parent = self._parents[parent]
        if isinstance(parent, ast.Subscript):
            return parent.value is use and isinstance(parent.ctx, ast.Load)
        if isinstance(parent, (ast.Starred, ast.FormattedValue, ast.Compare, ast.BinOp, ast.Expr)):
            return True
        if isinstance(parent, (ast.For, ast.AsyncFor, ast.comprehension)):
            return parent.iter is use
        if isinstance(parent, (ast.If, ast.While, ast.Assert)):
            return parent.test is use
        if isinstance(parent, ast.Attribute):
            grand = self._parents[parent]
            return (
                parent.attr in _LIST_READERS and isinstance(grand, ast.Call) and grand.func is parent
            )
        if isinstance(parent, ast.Call) and parent.func is not use:
            fn = parent.func
            if self._is_subprocess_call(parent):
                return True
            if isinstance(fn, ast.Name):
                return fn.id in _READ_ONLY_CALLS and self._owner(fn.id, parent) is None
            return isinstance(fn, ast.Attribute) and fn.attr in _READ_ONLY_METHODS
        return False

    # -- values -----------------------------------------------------------------

    def _items(
        self, expr: ast.AST | None, site: ast.AST, *, inline: bool, depth: int
    ) -> list[ArgItem] | None:
        if depth > _MAX_DEPTH:
            return None
        if isinstance(expr, (ast.List, ast.Tuple)):
            return self._elements(expr.elts, site, inline=inline, depth=depth)
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            left = self._items(expr.left, site, inline=False, depth=depth + 1)
            if left is None:
                return None
            right = self._items(expr.right, site, inline=False, depth=depth + 1)
            return left + (right or [ArgItem(expr.right, ArgValue("many"), False)])
        if isinstance(expr, ast.Name):
            bound = self._reaching(expr.id, site)
            if bound is None or bound.kind != "assign" or bound.value is None:
                return None
            if isinstance(bound.value, ast.Name):
                return None  # an alias: the other name can change the same list
            if isinstance(_leftmost(bound.value), ast.Tuple) or self._list_unchanged(expr.id, site):
                return self._items(bound.value, bound.stmt or site, inline=False, depth=depth + 1)
        return None

    def _elements(
        self, elts: list[ast.expr], site: ast.AST, *, inline: bool, depth: int
    ) -> list[ArgItem]:
        out: list[ArgItem] = []
        for el in elts:
            if isinstance(el, ast.Starred):
                spliced = self._items(el.value, site, inline=False, depth=depth + 1)
                out.extend(spliced or [ArgItem(el, ArgValue("many"), inline)])
            else:
                out.append(ArgItem(el, self._value(el, site), inline))
        return out

    def _origin(self, expr: ast.AST, site: ast.AST) -> str | None:
        """Dotted import origin of a name or attribute (`os.path.join`), if unshadowed."""
        attrs: list[str] = []
        while isinstance(expr, ast.Attribute) and len(attrs) < _MAX_DEPTH:
            attrs.append(expr.attr)
            expr = expr.value
        if not isinstance(expr, ast.Name):
            return None
        owner = self._owner(expr.id, site)
        if owner is None:
            return None if attrs else f"builtins.{expr.id}"
        origins = {b.origin if b.kind == "import" else "" for b in self._bindings[(owner, expr.id)]}
        if len(origins) != 1 or "" in origins:
            return None
        return ".".join([*origins, *reversed(attrs)])

    def _value(self, expr: ast.AST | None, site: ast.AST, depth: int = 0) -> ArgValue | None:
        if expr is None or depth > _MAX_DEPTH:
            return None
        if expr not in self._values:
            self._values[expr] = None  # a cyclic definition has no fixed value
            self._values[expr] = _bounded(self._compute(expr, site, depth))
        return self._values[expr]

    def _compute(self, expr: ast.AST, site: ast.AST, depth: int) -> ArgValue | None:
        if isinstance(expr, ast.Constant):
            return ArgValue("text", expr.value) if isinstance(expr.value, str) else None
        if isinstance(expr, (ast.Name, ast.Attribute)):
            origin = self._origin(expr, site)
            if origin == "sys.executable":
                return ArgValue("python")
            if origin == "builtins.__file__":
                return ArgValue("repo", self._rel)
        if isinstance(expr, ast.Name):
            bound = self._reaching(expr.id, site)
            if bound is None or bound.kind != "assign":
                return None
            return self._value(bound.value, bound.stmt or site, depth + 1)
        if isinstance(expr, ast.Attribute):
            return _parent(self._value(expr.value, site, depth + 1)) if expr.attr == "parent" else None
        if isinstance(expr, ast.Subscript):
            return self._nth_parent(expr, site, depth)
        if isinstance(expr, ast.JoinedStr):
            out: ArgValue | None = ArgValue("text")
            for part in expr.values:
                piece: ast.expr | None = part
                if isinstance(part, ast.FormattedValue):
                    plain = part.conversion == -1 and part.format_spec is None
                    piece = part.value if plain else None
                out = _concat(out, self._value(piece, site, depth + 1))
            return out
        if isinstance(expr, ast.BinOp):
            left = self._value(expr.left, site, depth + 1)
            right = self._value(expr.right, site, depth + 1)
            if isinstance(expr.op, ast.Add):
                return _concat(left, right)
            return _join(left, right) if isinstance(expr.op, ast.Div) else None
        if isinstance(expr, ast.Call):
            return self._call_value(expr, site, depth)
        return None

    def _nth_parent(self, expr: ast.Subscript, site: ast.AST, depth: int) -> ArgValue | None:
        base, idx = expr.value, expr.slice
        if not (
            isinstance(base, ast.Attribute)
            and base.attr == "parents"
            and isinstance(idx, ast.Constant)
            and type(idx.value) is int
            and 0 <= idx.value < 32
        ):
            return None
        val = self._value(base.value, site, depth + 1)
        for _ in range(idx.value + 1):
            val = _parent(val)
        return val

    def _call_value(self, call: ast.Call, site: ast.AST, depth: int) -> ArgValue | None:
        fn = call.func
        if not call.args and not call.keywords and isinstance(fn, ast.Name):
            helper = self._reaching(fn.id, site)
            if helper is not None and helper.kind == "def":
                if helper.node not in self._helpers:
                    self._helpers[helper.node] = self._helper_value(helper.node, depth)
                return self._helpers[helper.node]
        if call.keywords or any(isinstance(a, ast.Starred) for a in call.args):
            return None
        origin = self._origin(fn, site)
        args = [self._value(a, site, depth + 1) for a in call.args]
        if origin in _PATH_JOINS and args:
            return _join(*args)
        if origin in _IDENTITY_CALLS and len(args) == 1:
            return args[0]
        if origin == "os.path.dirname" and len(args) == 1:
            return _parent(args[0])
        if origin is None and isinstance(fn, ast.Attribute):
            base = self._value(fn.value, site, depth + 1)
            if fn.attr in {"resolve", "absolute", "as_posix"} and not args:
                return base
            if fn.attr == "joinpath":
                return _join(base, *args)
            if fn.attr == "with_name" and len(args) == 1:
                return _join(_parent(base), args[0])
        return None

    def _helper_value(self, fn: ast.AST, depth: int) -> ArgValue | None:
        """Value of a plain helper whose single, final `return` is a fixed path."""
        if not isinstance(fn, ast.FunctionDef) or fn.decorator_list:
            return None
        own = [
            n
            for n in ast.walk(fn)
            if isinstance(n, (ast.Return, ast.Yield, ast.YieldFrom)) and self._frame(n) is fn
        ]
        if len(own) != 1 or own[0] is not fn.body[-1] or not isinstance(own[0], ast.Return):
            return None
        return self._value(own[0].value, own[0], depth + 1)


def _leftmost(expr: ast.expr) -> ast.expr:
    while isinstance(expr, ast.BinOp):
        expr = expr.left
    return expr


def _bounded(val: ArgValue | None) -> ArgValue | None:
    return val if val is not None and len(val.text) <= _MAX_EVAL_STR_LEN else None


def _concat(left: ArgValue | None, right: ArgValue | None) -> ArgValue | None:
    if left is None or right is None or "python" in {left.kind, right.kind}:
        return None
    if right.kind == "repo":
        return right if left == ArgValue("text") else None
    return _bounded(ArgValue(left.kind, left.text + right.text))


def _join(*parts: ArgValue | None) -> ArgValue | None:
    out = parts[0]
    for part in parts[1:]:
        if out is None or part is None or "python" in {out.kind, part.kind}:
            return None
        if part.kind == "repo" or part.text.startswith("/"):
            out = part  # an absolute segment replaces everything before it
        else:
            out = _bounded(ArgValue(out.kind, posixpath.join(out.text, part.text)))
    return out


def _parent(val: ArgValue | None) -> ArgValue | None:
    if val is None or val.kind == "python":
        return None
    if val.text.endswith("/") or ".." in val.text.split("/"):
        return None  # pathlib and os.path disagree here, and `resolve()` changes the answer
    if val.kind == "repo":
        norm = posixpath.normpath(val.text)
        if norm == "." or norm.startswith(".."):
            return None  # above the scanned repository
        return ArgValue("repo", posixpath.dirname(norm) or ".")
    return ArgValue("text", str(PurePosixPath(val.text).parent))
