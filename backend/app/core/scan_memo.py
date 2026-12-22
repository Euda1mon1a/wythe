"""Results one scan may compute once and share between its phases.

Plugin hooks see the same repository several times in one scan (manipulator, post-scan and
badge hooks), and each used to read and parse every source file again. `scan_memo` keeps the
first answer until the scan ends.

Nothing here outlives a scan. `scan_memo_scope` starts empty, a nested scan gets a store of its
own, and outside a scan `scan_memo` always computes. A long-running server therefore never
serves an answer from before a file changed. Callers must treat a shared result as read-only.
"""

from __future__ import annotations

from collections.abc import Callable, Hashable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

_ACTIVE_STORE: ContextVar[dict[Hashable, Any] | None] = ContextVar(
    "wythe_active_scan_memo",
    default=None,
)


@contextmanager
def scan_memo_scope() -> Iterator[None]:
    """Open an empty store for one scan and drop it when the scan returns or raises."""
    previous = _ACTIVE_STORE.set({})
    try:
        yield
    finally:
        _ACTIVE_STORE.reset(previous)


def scan_memo[T](key: Hashable, compute: Callable[[], T]) -> T:
    """Return this scan's result for `key`, computing it on first use. Errors are not kept."""
    store = _ACTIVE_STORE.get()
    if store is None:
        return compute()
    if key not in store:
        store[key] = compute()
    return store[key]
