"""Passive `wythe watch-solver` CLI subcommand and standalone entrypoint.

Strictly read-only: tails or replays user-provided solver logs and companion
artifacts through `IncrementalSolverLogParser` without executing target code.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import selectors
import stat
import sys
import time
from pathlib import Path
from typing import Any

from app.db.session import get_session_factory
from app.main import initialize_database
from app.schemas.atlas import validate_semantic_atlas_id
from app.services.investigation_service import get_or_run_cached_scan
from app.services.mcp_service import _resolve_target_for_mcp
from app.services.viewport_service import DEFAULT_VIEWPORT_ORIGIN
from wythe_plugin_solver_chronicle.forensics import inspect_repo_solver_ast
from wythe_plugin_solver_chronicle.kit_stages import (
    SolverKitSpec,
    SolverKitTracker,
    load_solver_kit_spec,
    resolve_stage_atlas_bindings,
)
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
from wythe_plugin_solver_chronicle.otel_correlator import (
    CorrelatedTraceBundle,
    load_correlated_trace_bundle,
)
from wythe_plugin_solver_chronicle.synthesizer import (
    ChronicleSynthesisResult,
    build_chronicle_permalink,
    build_chronicle_viewport_command,
    default_timeline_id,
    publish_chronicle_to_viewport,
    serialize_chronicle_payload,
    synthesize_solver_chronicle,
    synthesize_solver_kit_chronicle,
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
    p.add_argument("--stdin", action="store_true", help="Read solver log lines from stdin")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--follow", action="store_true", help="Follow live log stream until halt/done")
    mode.add_argument("--once", action="store_true", help="Single-pass offline replay (default)")
    p.add_argument("--cp-model-proto", default=None, help="Read-only CpModelProto JSON/.pbtxt path")
    p.add_argument("--cp-solver-response", default=None, help="Read-only CpSolverResponse path")
    p.add_argument("--telemetry-jsonl", default=None, help="Read-only telemetry JSONL path")
    p.add_argument("--timeline-id", default=None, help="Explicit chronicle timeline identifier")
    p.add_argument("--phase-index", type=int, default=None, help="Explicit phase index (0..N)")
    p.add_argument("--session-id", default=None, help="Optional viewport browser session ID")
    p.add_argument("--kit", "--stage-map", dest="kit_path", default=None, help="Solver Kit stage map JSON")
    p.add_argument("--otel-trace", dest="otel_trace_path", default=None, help="Passive OTLP/Jaeger trace JSON/JSONL")
    p.add_argument("--trace-id", default=None, help="Correlate only this OTel trace_id")
    p.add_argument("--run-id", default=None, help="Correlate only spans matching wythe.run_id")
    p.add_argument("--jaeger-url", default=None, help="Optional Jaeger UI base URL (or WYTHE_JAEGER_URL)")
    p.add_argument(
        "--allow-external-artifacts",
        action="store_true",
        help="Allow non-symlink companion files outside the target repo root",
    )
    p.add_argument("--follow-timeout", type=float, default=None, help="Idle tail bound in seconds")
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
            report = get_or_run_cached_scan(db_session, target, strict_gate=True)

        allow_ext = bool(ns.allow_external_artifacts)
        ast_profile = inspect_repo_solver_ast(repo_root, report)
        raw_tl = (ns.timeline_id or "").strip() or default_timeline_id(report.target_slug, None)
        session_timeline_id = validate_semantic_atlas_id(raw_tl[:64], field_name="timeline_id")
        eff_origin = (ns.server_url or os.environ.get("WYTHE_SERVER_URL") or "").strip().rstrip("/") or DEFAULT_VIEWPORT_ORIGIN
        jaeger_base = (ns.jaeger_url or os.environ.get("WYTHE_JAEGER_URL") or "").strip() or None

        kit_spec: SolverKitSpec | None = None
        kit_tracker: SolverKitTracker | None = None
        if ns.kit_path:
            kit_spec = load_solver_kit_spec(ns.kit_path, repo_root=repo_root, allow_external=allow_ext)
            kit_tracker = SolverKitTracker(kit_spec, resolve_stage_atlas_bindings(report, kit_spec))

        trace_bundle: CorrelatedTraceBundle | None = None
        if ns.otel_trace_path:
            trace_bundle = load_correlated_trace_bundle(
                ns.otel_trace_path,
                repo_root=repo_root,
                allow_external=allow_ext,
                trace_id=ns.trace_id,
                run_id=ns.run_id,
                jaeger_base_url=jaeger_base,
            )

        proto: CpModelProtoSummary | None = None
        if ns.cp_model_proto:
            proto = parse_cp_model_proto_file(ns.cp_model_proto, repo_root=repo_root, allow_external=allow_ext)

        resp: CpSolverResponseSummary | None = None
        if ns.cp_solver_response:
            resp = parse_cp_solver_response_file(ns.cp_solver_response, repo_root=repo_root, allow_external=allow_ext)

        inc_parser = IncrementalSolverLogParser()
        if resp is not None:
            inc_parser.apply_response_summary(resp)
            if kit_tracker is not None and resp.solve_log:
                for rl in resp.solve_log.splitlines():
                    kit_tracker.ingest_line(rl)

        tel_lines: list[str] = []
        if ns.telemetry_jsonl:
            tel_text = read_safe_companion_text(
                ns.telemetry_jsonl, repo_root=repo_root, allow_external=allow_ext
            )
            tel_lines = tel_text.splitlines()
            if ns.follow:
                for tline in tel_lines:
                    inc_parser.feed_telemetry_jsonl_line(tline)

        def _feed_raw_line(raw_l: str) -> None:
            inc_parser.feed_line(raw_l)
            if kit_tracker is not None:
                kit_tracker.ingest_line(raw_l)

        def _synthesize_and_deliver(
            snap_in: ParsedSolverSession | None,
            *,
            live_stream: bool = False,
        ) -> tuple[ChronicleSynthesisResult, int | None, str]:
            if kit_spec is not None and kit_tracker is not None:
                syn = synthesize_solver_kit_chronicle(
                    repo_root,
                    report,
                    kit_spec=kit_spec,
                    tracker=kit_tracker,
                    session=snap_in,
                    proto=proto,
                    response=resp,
                    trace_bundle=trace_bundle,
                    timeline_id=session_timeline_id,
                    phase_index=ns.phase_index,
                    ast_profile=ast_profile,
                    is_live_stream=live_stream,
                )
            else:
                syn = synthesize_solver_chronicle(
                    repo_root,
                    report,
                    session=snap_in,
                    proto=proto,
                    response=resp,
                    timeline_id=session_timeline_id,
                    phase_index=ns.phase_index,
                    ast_profile=ast_profile,
                    is_live_stream=live_stream,
                )
            if ns.publish_viewport:
                ack, plink = publish_chronicle_to_viewport(
                    syn,
                    session_id=ns.session_id,
                    base_origin=eff_origin,
                    server_url=ns.server_url,
                    allow_remote=bool(ns.allow_remote_viewport),
                )
                return syn, ack.seq, plink
            cmd = build_chronicle_viewport_command(syn, session_id=ns.session_id)
            plink = build_chronicle_permalink(
                cmd,
                timeline_id=syn.timeline_id,
                phase_index=syn.active_phase_index,
                base_origin=eff_origin,
            )
            return syn, None, plink

        synthesis: ChronicleSynthesisResult | None = None
        vp_seq: int | None = None
        permalink = ""
        last_pub_state: tuple[int, int, str | None] | None = None
        last_pub_mono = 0.0
        eff_idle_timeout: float | None = (
            max(0.0, float(ns.follow_timeout))
            if ns.follow_timeout is not None
            else (None if kit_spec is not None else 0.25)
        )
        max_deadline = (
            time.monotonic() + max(0.0, float(ns.max_follow_seconds))
            if (ns.follow and ns.max_follow_seconds is not None)
            else None
        )

        def _announce_initial_follow_link() -> None:
            nonlocal synthesis, vp_seq, permalink, last_pub_state, last_pub_mono
            init_snap = inc_parser.snapshot() if inc_parser.snapshot().line_count > 0 else None
            synthesis, vp_seq, permalink = _synthesize_and_deliver(
                init_snap, live_stream=bool(ns.follow)
            )
            if init_snap is not None:
                last_pub_state = (init_snap.line_count, len(init_snap.incumbents), init_snap.final_status)
            last_pub_mono = time.monotonic()
            out_stream = sys.stderr if ns.as_json else sys.stdout
            print(f"Following in Wythe: {permalink}", file=out_stream, flush=True)

        if ns.stdin:
            if ns.follow:
                _announce_initial_follow_link()
            pipe_fd: int | None = None
            if ns.follow and not isinstance(sys.stdin, io.StringIO):
                try:
                    cand_fd = sys.stdin.fileno()
                    st_fd = os.fstat(cand_fd)
                    if stat.S_ISFIFO(st_fd.st_mode) or stat.S_ISCHR(st_fd.st_mode) or stat.S_ISSOCK(st_fd.st_mode):
                        pipe_fd = cand_fd
                except (OSError, io.UnsupportedOperation, AttributeError):
                    pipe_fd = None

            if pipe_fd is not None:
                sel = selectors.DefaultSelector()
                sel.register(pipe_fd, selectors.EVENT_READ)
                buf_txt = ""
                idle_dead = (time.monotonic() + eff_idle_timeout) if eff_idle_timeout is not None else None
                try:
                    while True:
                        now_m = time.monotonic()
                        if max_deadline is not None and now_m >= max_deadline:
                            break
                        if idle_dead is not None and now_m >= idle_dead:
                            break
                        wait_s = _LIVE_TAIL_POLL_SEC
                        if max_deadline is not None:
                            wait_s = min(wait_s, max(0.0, max_deadline - now_m))
                        if idle_dead is not None:
                            wait_s = min(wait_s, max(0.0, idle_dead - now_m))
                        events = sel.select(timeout=wait_s)
                        if not events:
                            continue
                        chunk = os.read(pipe_fd, 65536)
                        if not chunk:
                            if buf_txt:
                                _feed_raw_line(buf_txt)
                            break
                        if eff_idle_timeout is not None:
                            idle_dead = time.monotonic() + eff_idle_timeout
                        buf_txt += chunk.decode("utf-8", errors="replace")
                        while "\n" in buf_txt:
                            sline, buf_txt = buf_txt.split("\n", 1)
                            _feed_raw_line(sline)
                            if ns.publish_viewport:
                                cur_snap = inc_parser.snapshot()
                                cur_key = (cur_snap.line_count, len(cur_snap.incumbents), cur_snap.final_status)
                                now_p = time.monotonic()
                                if cur_key != last_pub_state and (
                                    inc_parser.has_complete_response_summary()
                                    or (now_p - last_pub_mono) >= _LIVE_PUBLISH_MIN_INTERVAL_SEC
                                ):
                                    synthesis, vp_seq, permalink = _synthesize_and_deliver(cur_snap, live_stream=True)
                                    last_pub_state = cur_key
                                    last_pub_mono = now_p
                        if inc_parser.is_terminal() and inc_parser.has_complete_response_summary():
                            break
                finally:
                    sel.close()
            else:
                while True:
                    sline = sys.stdin.readline()
                    if not sline:
                        break
                    _feed_raw_line(sline)
                    if ns.follow and ns.publish_viewport:
                        now_m = time.monotonic()
                        cur_snap = inc_parser.snapshot()
                        cur_key = (cur_snap.line_count, len(cur_snap.incumbents), cur_snap.final_status)
                        if cur_key != last_pub_state and (
                            inc_parser.has_complete_response_summary()
                            or (now_m - last_pub_mono) >= _LIVE_PUBLISH_MIN_INTERVAL_SEC
                        ):
                            synthesis, vp_seq, permalink = _synthesize_and_deliver(cur_snap, live_stream=True)
                            last_pub_state = cur_key
                            last_pub_mono = now_m
                    if ns.follow and (
                        (inc_parser.is_terminal() and inc_parser.has_complete_response_summary())
                        or (max_deadline is not None and time.monotonic() >= max_deadline)
                    ):
                        break
        elif ns.log_path:
            safe_log = resolve_safe_companion_path(ns.log_path, repo_root=repo_root, allow_external=allow_ext)
            fd = open_safe_regular_fd(safe_log, raw_label=ns.log_path)
            with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fh:
                if not ns.follow:
                    for fline in fh:
                        _feed_raw_line(fline)
                else:
                    _announce_initial_follow_link()
                    partial_len = 0
                    while True:
                        where_init = fh.tell()
                        fline = fh.readline()
                        if not fline:
                            break
                        if not fline.endswith("\n"):
                            partial_len = len(fline)
                            fh.seek(where_init)
                            break
                        partial_len = 0
                        _feed_raw_line(fline)
                    if ns.publish_viewport:
                        init_snap = inc_parser.snapshot()
                        synthesis, vp_seq, permalink = _synthesize_and_deliver(init_snap, live_stream=True)
                        last_pub_state = (init_snap.line_count, len(init_snap.incumbents), init_snap.final_status)
                        last_pub_mono = time.monotonic()
                    if not (inc_parser.is_terminal() and inc_parser.has_complete_response_summary()):
                        idle_deadline = (time.monotonic() + eff_idle_timeout) if eff_idle_timeout is not None else None
                        dirty = False
                        while True:
                            if inc_parser.is_terminal() and inc_parser.has_complete_response_summary():
                                break
                            now_m = time.monotonic()
                            if (idle_deadline is not None and now_m >= idle_deadline) or (
                                max_deadline is not None and now_m >= max_deadline
                            ):
                                break
                            where = fh.tell()
                            nxt = fh.readline()
                            if nxt and nxt.endswith("\n"):
                                partial_len = 0
                                _feed_raw_line(nxt)
                                dirty = True
                                now_after = time.monotonic()
                                if eff_idle_timeout is not None:
                                    idle_deadline = now_after + eff_idle_timeout
                                if ns.publish_viewport and (
                                    inc_parser.has_complete_response_summary()
                                    or (now_after - last_pub_mono) >= _LIVE_PUBLISH_MIN_INTERVAL_SEC
                                ):
                                    cur_snap = inc_parser.snapshot()
                                    synthesis, vp_seq, permalink = _synthesize_and_deliver(cur_snap, live_stream=True)
                                    last_pub_state = (cur_snap.line_count, len(cur_snap.incumbents), cur_snap.final_status)
                                    last_pub_mono = now_after
                                    dirty = False
                            else:
                                fh.seek(where)
                                if nxt and len(nxt) > partial_len:
                                    partial_len = len(nxt)
                                    if eff_idle_timeout is not None:
                                        idle_deadline = time.monotonic() + eff_idle_timeout
                                if dirty and ns.publish_viewport:
                                    cur_snap = inc_parser.snapshot()
                                    synthesis, vp_seq, permalink = _synthesize_and_deliver(cur_snap, live_stream=True)
                                    last_pub_state = (cur_snap.line_count, len(cur_snap.incumbents), cur_snap.final_status)
                                    last_pub_mono = time.monotonic()
                                    dirty = False
                                if inc_parser.is_terminal():
                                    # Wait briefly (up to 100ms) for trailing summary lines then exit cleanly
                                    term_deadline = time.monotonic() + 0.1
                                    while time.monotonic() < term_deadline and not inc_parser.has_complete_response_summary():
                                        pos_t = fh.tell()
                                        tail_l = fh.readline()
                                        if tail_l and tail_l.endswith("\n"):
                                            _feed_raw_line(tail_l)
                                        else:
                                            fh.seek(pos_t)
                                            time.sleep(0.01)
                                    break
                                time.sleep(_LIVE_TAIL_POLL_SEC)
                        rem = fh.readline()
                        if rem:
                            _feed_raw_line(rem)

        if tel_lines and not ns.follow:
            for tline in tel_lines:
                inc_parser.feed_telemetry_jsonl_line(tline)

        final_snap = inc_parser.snapshot()
        has_runtime = bool(
            ns.stdin or ns.log_path or ns.cp_solver_response or ns.telemetry_jsonl
        )
        final_key = (final_snap.line_count, len(final_snap.incumbents), final_snap.final_status)
        if synthesis is None or not ns.publish_viewport or final_key != last_pub_state:
            synthesis, fin_seq, permalink = _synthesize_and_deliver(
                final_snap if has_runtime else None, live_stream=False
            )
            if fin_seq is not None:
                vp_seq = fin_seq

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
    if payload.get("status_headline"):
        print(f"  Status   : {payload['status_headline']}")
    if payload.get("verification_summary"):
        print(f"  Verify   : {payload['verification_summary']}")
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
