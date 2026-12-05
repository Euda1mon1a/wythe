"""Passive `wythe watch-solver` CLI subcommand and standalone entrypoint.

Strictly read-only: tails or replays user-provided solver logs and companion
artifacts through `IncrementalSolverLogParser` without executing target code.
"""

from __future__ import annotations

import argparse
import codecs
import json
import os
import select
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, TextIO
from uuid import uuid4

from app.db.session import get_session_factory
from app.main import initialize_database
from app.schemas.atlas import validate_semantic_atlas_id
from app.services.mcp_service import _resolve_target_for_mcp
from app.services.scanner_service import run_target_scan
from wythe_plugin_solver_chronicle.forensics import inspect_repo_solver_ast
from wythe_plugin_solver_chronicle.log_parser import (
    CpModelProtoSummary,
    CpSolverResponseSummary,
    IncrementalSolverLogParser,
    ParsedSolverSession,
    open_safe_regular_fd,
    parse_cp_model_proto_file,
    parse_cp_solver_response_file,
    read_safe_companion_text,
    resolve_safe_companion_path,
)
from wythe_plugin_solver_chronicle.stage_map import StageTracker
from wythe_plugin_solver_chronicle.synthesizer import (
    ChronicleSynthesisResult,
    build_chronicle_permalink,
    build_chronicle_viewport_command,
    default_timeline_id,
    publish_chronicle_to_viewport,
    serialize_chronicle_payload,
    synthesize_mapped_chronicle,
    synthesize_solver_chronicle,
)

_LIVE_PUBLISH_MIN_INTERVAL_SEC = 0.05
_LIVE_TAIL_POLL_SEC = 0.025


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wythe watch-solver",
        description="Passive 6-phase 3-tier solver log watcher and forensic replayer.",
    )
    p.add_argument("target_pos", nargs="?", default=None, help="Optional target slug or path")
    p.add_argument("--target", dest="target_opt", default=None, help="Target slug or repo path")
    p.add_argument("--profile", default="auto", help="Stack profile slug or 'auto'")
    p.add_argument("--log", dest="log_path", default=None, help="CP-SAT solve_log file path")
    p.add_argument("--stage-map", help="Repository-contained JSON mapping application stages to literal log markers")
    p.add_argument("--stdin", action="store_true", help="Read solver log lines from stdin")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--follow", action="store_true", help="Follow live log stream until halt/done")
    mode.add_argument("--once", action="store_true", help="Single-pass offline replay (default)")
    p.add_argument("--cp-model-proto", default=None, help="Read-only CpModelProto JSON/.pbtxt path")
    p.add_argument("--cp-solver-response", default=None, help="Read-only CpSolverResponse path")
    p.add_argument("--telemetry-jsonl", default=None, help="Read-only telemetry JSONL path")
    p.add_argument("--timeline-id", default=None, help="Explicit chronicle timeline identifier")
    p.add_argument("--phase-index", type=int, default=None, help="Explicit zero-based phase index")
    p.add_argument("--session-id", default=None, help="Optional viewport browser session ID")
    p.add_argument("--follow-timeout", type=float, default=None, help="Stop file follow after this many idle seconds (default: wait for a completion marker)")
    p.add_argument(
        "--max-follow-seconds",
        type=float,
        default=None,
        help="Optional overall wall-clock bound in seconds for --follow (default: unlimited while active)",
    )
    p.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output")
    p.add_argument("--publish-viewport", action="store_true", help="Publish to loopback viewport bus")
    p.add_argument(
        "--server-url",
        default=None,
        help="Optional running Wythe HTTP server base URL (or set WYTHE_SERVER_URL)",
    )
    p.add_argument(
        "--allow-remote-viewport",
        action="store_true",
        help="Allow --server-url / WYTHE_SERVER_URL to target a non-loopback/non-private host",
    )
    return p


def _follow_file(
    stream: TextIO, *, finished: Callable[[], bool], idle: float | None, deadline: float | None,
    on_idle: Callable[[], None] | None = None,
) -> Iterator[str]:
    last_activity = time.monotonic()
    partial_size = 0
    while True:
        position = stream.tell()
        line = stream.readline()
        now = time.monotonic()
        if line.endswith("\n"):
            yield line
            last_activity, partial_size = now, 0
            if deadline is not None and now >= deadline:
                break
            continue
        if len(line) > partial_size:
            last_activity, partial_size = now, len(line)
        if (not line and finished()) or (idle is not None and now - last_activity >= idle) or (deadline is not None and now >= deadline):
            if line:
                yield line
            break
        stream.seek(position)
        if on_idle is not None:
            on_idle()
        time.sleep(_LIVE_TAIL_POLL_SEC)


def _follow_stdin(stream: TextIO, *, deadline: float | None, on_idle: Callable[[], None]) -> Iterator[str]:
    # Pipes can stay silent after a burst. Flush its last update while the writer is still open.
    try:
        fd = stream.fileno()
        select.select([fd], [], [], 0)
    except (AttributeError, OSError, ValueError):
        yield from stream
        return
    decoder = codecs.getincrementaldecoder(stream.encoding or "utf-8")(errors="replace")
    partial = ""
    while deadline is None or time.monotonic() < deadline:
        if not select.select([fd], [], [], _LIVE_TAIL_POLL_SEC)[0]:
            on_idle()
            continue
        chunk = os.read(fd, 65536)
        text = partial + decoder.decode(chunk, final=not chunk)
        lines = text.split("\n")
        partial = lines.pop()
        yield from lines
        if not chunk:
            break
    if partial:
        yield partial


def run_watch_solver_cli(argv: list[str]) -> int:
    """Execute `wythe watch-solver` CLI workflow; returns 0 on success, 2 on error."""
    parser = _build_arg_parser()
    try:
        ns = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    raw_target = ns.target_opt or ns.target_pos
    if ns.stdin and ns.log_path:
        print("Error: Specify at most one of `--log` or `--stdin`.", file=sys.stderr)
        return 2

    try:
        initialize_database()
        factory = get_session_factory()
        with factory() as db_session:
            target = _resolve_target_for_mcp(db_session, raw_target, profile=ns.profile)
            repo_root = Path(target.repo_path).resolve()
            target_slug = target.slug
            report = None if ns.stage_map else run_target_scan(db_session, target, strict_gate=True, persist_snapshot=False)

        ast_profile = inspect_repo_solver_ast(repo_root, report) if report is not None else None
        runtime = bool(ns.stdin or ns.log_path or ns.cp_solver_response or ns.telemetry_jsonl)
        if ns.stage_map and not (ns.stdin or ns.log_path):
            raise ValueError("--stage-map needs one run's --log or --stdin stream.")
        raw_tl = (ns.timeline_id or "").strip() or (
            f"chron-{uuid4().hex}" if runtime else default_timeline_id(target_slug, None)
        )
        session_timeline_id = validate_semantic_atlas_id(raw_tl[:64], field_name="timeline_id")

        proto: CpModelProtoSummary | None = None
        if ns.cp_model_proto:
            proto = parse_cp_model_proto_file(ns.cp_model_proto, repo_root=repo_root)

        resp: CpSolverResponseSummary | None = None
        if ns.cp_solver_response:
            resp = parse_cp_solver_response_file(ns.cp_solver_response, repo_root=repo_root)

        tracker = StageTracker.from_file(ns.stage_map, repo_root) if ns.stage_map else None
        inc_parser = IncrementalSolverLogParser()
        if resp is not None:
            inc_parser.apply_response_summary(resp)

        if ns.telemetry_jsonl:
            tel_text = read_safe_companion_text(ns.telemetry_jsonl, repo_root=repo_root)
            for tline in tel_text.splitlines():
                inc_parser.feed_telemetry_jsonl_line(tline)

        def _synthesize_and_deliver(
            snap_in: ParsedSolverSession | None, *, closed: bool = False,
        ) -> tuple[ChronicleSynthesisResult, int | None, str]:
            if tracker is not None:
                syn = synthesize_mapped_chronicle(
                    tracker, target_slug=target_slug, timeline_id=session_timeline_id,
                    phase_index=ns.phase_index, live=ns.follow, closed=closed,
                )
            else:
                assert report is not None
                syn = synthesize_solver_chronicle(
                    repo_root, report, session=snap_in, proto=proto, response=resp,
                    timeline_id=session_timeline_id, phase_index=ns.phase_index,
                    ast_profile=ast_profile, live_input=ns.follow, input_closed=closed,
                )
            if ns.publish_viewport:
                ack, plink = publish_chronicle_to_viewport(
                    syn,
                    session_id=ns.session_id,
                    server_url=ns.server_url,
                    allow_remote=bool(ns.allow_remote_viewport),
                )
                return syn, ack.seq, plink
            cmd = build_chronicle_viewport_command(syn, session_id=ns.session_id)
            plink = build_chronicle_permalink(
                cmd,
                timeline_id=syn.timeline_id,
                phase_index=syn.active_phase_index,
            )
            return syn, None, plink

        deadline = (
            time.monotonic() + max(0, ns.max_follow_seconds)
            if ns.follow and ns.max_follow_seconds is not None else None
        )

        last_publish = 0.0
        last_phase = None
        dirty = False

        def flush_progress(*, force: bool = False) -> None:
            nonlocal dirty, last_publish
            if not dirty or not (ns.follow and ns.publish_viewport):
                return
            now = time.monotonic()
            if force or now - last_publish >= _LIVE_PUBLISH_MIN_INTERVAL_SEC:
                _synthesize_and_deliver(None if tracker else inc_parser.snapshot())
                last_publish, dirty = now, False

        def read_lines(lines: Iterator[str]) -> None:
            nonlocal dirty, last_phase
            if ns.follow and ns.publish_viewport:
                _, _, link = _synthesize_and_deliver(None if tracker else inc_parser.snapshot())
                if not ns.as_json:
                    print(f"Follow this run: {link}", flush=True)
            for line in lines:
                if tracker is None:
                    inc_parser.feed_line(line)
                else:
                    tracker.feed_line(line)
                if ns.follow and ns.publish_viewport:
                    if tracker is not None:
                        phase = tracker.revision
                    else:
                        snap = inc_parser.snapshot()
                        phase = (snap.presolve_started, snap.search_started, bool(snap.incumbents), snap.final_status)
                    dirty = True
                    flush_progress(force=phase != last_phase)
                    last_phase = phase
                if deadline is not None and time.monotonic() >= deadline:
                    break

        if ns.stdin:
            read_lines(_follow_stdin(sys.stdin, deadline=deadline, on_idle=flush_progress) if ns.follow else iter(sys.stdin))
        elif ns.log_path:
            safe_log = resolve_safe_companion_path(ns.log_path, repo_root=repo_root)
            fd = open_safe_regular_fd(safe_log, raw_label=ns.log_path)
            with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fh:
                if ns.follow:
                    read_lines(_follow_file(
                        fh, finished=(lambda: tracker.ended) if tracker else inc_parser.has_response_footer,
                        idle=ns.follow_timeout, deadline=deadline, on_idle=flush_progress,
                    ))
                else:
                    read_lines(iter(fh))

        synthesis, vp_seq, permalink = _synthesize_and_deliver(
            inc_parser.snapshot() if runtime else None, closed=bool(ns.follow),
        )
        payload = serialize_chronicle_payload(
            synthesis,
            permalink=permalink,
            published_to_viewport=bool(ns.publish_viewport),
            viewport_seq=vp_seq,
        )
        if ns.as_json:
            print(json.dumps(payload, indent=2))
        else:
            _print_human_chronicle(payload)
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"wythe watch-solver error: {exc}", file=sys.stderr)
        return 2


def _print_human_chronicle(payload: dict[str, Any]) -> None:
    print(f"{payload['title']} [timeline={payload['timeline_id']}]")
    print(f"  Follow   : {'following' if payload['live_following'] else 'halted'}")
    if payload["halted_reason"]:
        print(f"  Halt     : {payload['halted_reason']}")
    print(f"  Permalink: {payload['permalink']}")
    for frame in payload["chronicle_frames"]:
        marker = "*" if frame["phase_index"] == payload["active_phase_index"] else " "
        print(
            f" {marker} [{frame['status'].upper():<7}] {frame['phase_label']} ({frame['tier']}) — {frame['caption']}"
        )


def main(argv: list[str] | None = None) -> int:
    return run_watch_solver_cli(sys.argv[1:] if argv is None else argv)


if __name__ == "__main__":
    raise SystemExit(main())
