"""Phase announcements from a running scan.

A scan of a large repository can take minutes. `wythe scan`, `gate` and `diff` listen here and
print each phase as it starts, so a run that was killed still shows where it was. Nothing listens
by default: the API server, MCP tools and library callers stay silent.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar

_LISTENER: ContextVar[Callable[[str], None] | None] = ContextVar(
    "wythe_scan_phase_listener",
    default=None,
)


@contextmanager
def scan_phase_listener(listener: Callable[[str], None] | None) -> Iterator[None]:
    """Send the phases announced inside this block to `listener`."""
    previous = _LISTENER.set(listener)
    try:
        yield
    finally:
        _LISTENER.reset(previous)


def announce_scan_phase(phase: str) -> None:
    """Report that `phase` starts now."""
    if (listener := _LISTENER.get()) is not None:
        listener(phase)
