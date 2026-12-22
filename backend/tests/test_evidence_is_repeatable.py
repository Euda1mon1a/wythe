"""Two scans of the same source name the same evidence, whatever order Python hashes strings in."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

_BACKEND = Path(__file__).resolve().parents[1]
_NAMES = ("accept", "book", "cancel", "deliver", "enqueue", "finish", "group", "hold")
_PROBE = """
import json, sys
from pathlib import Path
from app.adapters.base import TruthExtractionResult
from app.adapters.python_fastapi import PythonFastApiAdapter
result = PythonFastApiAdapter().extract(Path(sys.argv[1]), "backend", TruthExtractionResult([], {}, {}))
print(json.dumps([[e.source_id, e.target_id, e.kind, e.evidence_note, e.symbol_links] for e in result.edges]))
"""


def _edges(repo: Path, hash_seed: str) -> list[list[object]]:
    env = {**os.environ, "PYTHONHASHSEED": hash_seed, "PYTHONPATH": str(_BACKEND)}
    run = subprocess.run(
        [sys.executable, "-c", _PROBE, str(repo)], env=env, capture_output=True, text=True, check=True, timeout=60
    )
    return json.loads(run.stdout.splitlines()[-1])


def test_import_evidence_does_not_depend_on_hash_order(tmp_path: Path) -> None:
    services = tmp_path / "backend" / "app" / "services"
    services.mkdir(parents=True)
    for pkg in (services.parent, services):
        (pkg / "__init__.py").write_text("")
    (services / "courier.py").write_text(
        "".join(f"def {name}(parcel):\n    return parcel\n\n\n" for name in _NAMES)
    )
    (services / "dispatch.py").write_text(
        "from app.services.courier import " + ", ".join(_NAMES) + "\n\n\n"
        "def dispatch(parcel):\n" + "".join(f"    {name}(parcel)\n" for name in _NAMES)
    )

    first, *others = [_edges(tmp_path, seed) for seed in ("1", "2", "3", "4")]

    helper = [edge for edge in first if edge[2] == "calls_helper"]
    assert [edge[3] for edge in helper] == ["Imports and invokes `app.services.courier.accept`."]
    assert all(other == first for other in others)
