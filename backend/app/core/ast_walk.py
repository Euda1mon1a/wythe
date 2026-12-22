"""List-building equivalents of `ast.iter_child_nodes` and `ast.walk`.

The standard library versions run two nested generators per node. A scan visits millions of
nodes, and several passes over one file ask for the same walk, so these build the list once in
one loop. The nodes and their order are the same.
"""

from __future__ import annotations

import ast


def child_nodes(node: ast.AST) -> list[ast.AST]:
    """`list(ast.iter_child_nodes(node))`."""
    children: list[ast.AST] = []
    for name in node._fields:
        value = getattr(node, name, None)
        if isinstance(value, ast.AST):
            children.append(value)
        elif isinstance(value, list):
            children.extend([item for item in value if isinstance(item, ast.AST)])
    return children


def walk_nodes(node: ast.AST) -> list[ast.AST]:
    """`list(ast.walk(node))`. Prefer `ast.walk` when the caller usually stops early."""
    nodes = [node]
    for current in nodes:  # the loop also visits what it appends: breadth first
        for name in current._fields:
            value = getattr(current, name, None)
            if isinstance(value, ast.AST):
                nodes.append(value)
            elif isinstance(value, list):
                nodes.extend([item for item in value if isinstance(item, ast.AST)])
    return nodes
