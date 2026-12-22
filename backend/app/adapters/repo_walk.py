"""Directory walk that never enters directories an adapter ignores."""

from __future__ import annotations

import os
from collections.abc import Collection, Iterator
from pathlib import Path


def walk_pruned(
    root: Path, skip_dirs: Collection[str], *, skip_hidden: bool = False
) -> Iterator[Path]:
    """Yield non-directory entries under `root` in `rglob` order without entering skipped directories.

    `node_modules`, virtualenvs and `.git` can hold far more entries than the repository itself.
    Directory symlinks are not followed; a symlink to a file is yielded for the caller to judge.
    `skip_hidden` also skips dot-directories, except `.docker`.
    """
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [
            d
            for d in dirnames
            if d not in skip_dirs
            and not (skip_hidden and d.startswith(".") and d != ".docker")
        ]
        base = Path(dirpath)
        for name in filenames:
            yield base / name
