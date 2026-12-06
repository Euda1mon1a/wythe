"""Passive OTLP / Jaeger trace correlator for Solver Kit execution tracking.

Reads bounded OTLP JSON, Jaeger trace JSON, or span JSONL files passively
(with symlink/size guards), isolates spans by `trace_id` / `wythe.run_id`,
redacts credentials and SQL literals, and validates optional Jaeger UI links.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from app.schemas.atlas import sanitize_viewport_plain_text
from wythe_plugin_solver_chronicle.log_parser import read_safe_companion_text

_SENSITIVE_ATTR_TOKENS: Final[tuple[str, ...]] = (
    "authorization",
    "cookie",
    "set-cookie",
    "token",
    "secret",
    "password",
    "passwd",
    "credential",
    "bearer",
    "api_key",
    "apikey",
    "session_key",
    "session_id",
    "private_key",
)
_SQL_STRING_LIT_RE: Final[re.Pattern[str]] = re.compile(r"'(?:''|[^'])*'")
_SQL_NUM_LIT_RE: Final[re.Pattern[str]] = re.compile(r"\b\d+(?:\.\d+)?\b")
_BEARER_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{6,}", re.IGNORECASE
)
_TRACE_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-fA-F-]{8,64}$")
_SAFE_ATTR_KEYS: Final[frozenset[str]] = frozenset(
    {
        "wythe.stage",
        "wythe.run_id",
        "run_id",
        "solver.run_id",
        "db.system",
        "db.name",
        "db.operation",
        "db.sql.table",
        "messaging.system",
        "messaging.destination",
        "celery.task_name",
        "http.method",
        "http.route",
        "http.status_code",
        "code.function",
        "code.filepath",
    }
)


@dataclass(frozen=True)
class CorrelatedTraceSpan:
    trace_id: str
    span_id: str
    parent_span_id: str
    service_name: str
    span_name: str
    start_label: str
    duration_ms: float | None
    status_code: str
    run_id: str | None
    stage_hint: str | None
    redacted_attributes: dict[str, str]


@dataclass(frozen=True)
class CorrelatedTraceBundle:
    trace_id: str | None
    run_id: str | None
    spans: tuple[CorrelatedTraceSpan, ...]
    jaeger_trace_url: str | None = None
    ambiguous_trace_ids: tuple[str, ...] = ()


def _redact_sql_and_secrets(key: str, raw_value: str) -> str:
    low_k = key.lower()
    if any(tok in low_k for tok in _SENSITIVE_ATTR_TOKENS):
        return "[REDACTED]"
    cleaned = _BEARER_RE.sub("[REDACTED_TOKEN]", raw_value[:512])
    if "db.statement" in low_k or "sql" in low_k or "query" in low_k:
        cleaned = _SQL_STRING_LIT_RE.sub("'?'", cleaned)
        cleaned = _SQL_NUM_LIT_RE.sub("?", cleaned)
    return sanitize_viewport_plain_text(cleaned, field_name="trace_attr")[:200]


def _extract_attr_map(raw_attrs: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(raw_attrs, dict):
        items = raw_attrs.items()
    elif isinstance(raw_attrs, list):
        pairs: list[tuple[str, Any]] = []
        for entry in raw_attrs:
            if isinstance(entry, dict) and "key" in entry:
                v_obj = entry.get("value")
                if isinstance(v_obj, dict):
                    val = (
                        v_obj.get("stringValue")
                        or v_obj.get("intValue")
                        or v_obj.get("doubleValue")
                        or v_obj.get("boolValue")
                        or ""
                    )
                else:
                    val = v_obj
                pairs.append((str(entry["key"]), val))
        items = pairs
    else:
        return out
    for raw_k, raw_v in items:
        key = str(raw_k).strip()[:96]
        if not key:
            continue
        low_k = key.lower()
        if any(tok in low_k for tok in _SENSITIVE_ATTR_TOKENS):
            out[key] = "[REDACTED]"
        elif key in _SAFE_ATTR_KEYS or low_k.startswith(("wythe.", "db.", "celery.", "http.")):
            out[key] = _redact_sql_and_secrets(key, str(raw_v))
    return out


def _ns_to_clock_label(ns_raw: Any) -> str:
    try:
        ns = int(ns_raw)
    except (TypeError, ValueError):
        return ""
    if ns <= 0:
        return ""
    sec = ns / 1_000_000_000.0
    if sec >= 1_000_000_000.0:
        from datetime import UTC, datetime

        dt = datetime.fromtimestamp(sec, tz=UTC)
        return dt.strftime("%H:%M:%S")
    return f"{sec:.2f}s"


def _parse_otlp_payload(doc: Any) -> list[CorrelatedTraceSpan]:
    spans: list[CorrelatedTraceSpan] = []
    if not isinstance(doc, dict):
        return spans

    # 1. Standard OTLP JSON (`resourceSpans`)
    for res_span in doc.get("resourceSpans") or []:
        if not isinstance(res_span, dict):
            continue
        res_attrs = _extract_attr_map((res_span.get("resource") or {}).get("attributes"))
        svc = res_attrs.get("service.name") or "service"
        if not svc or svc == "service":
            for entry in (res_span.get("resource") or {}).get("attributes") or []:
                if isinstance(entry, dict) and entry.get("key") == "service.name":
                    svc = str((entry.get("value") or {}).get("stringValue") or svc)[:80]
        for scope_span in res_span.get("scopeSpans") or res_span.get("instrumentationLibrarySpans") or []:
            if not isinstance(scope_span, dict):
                continue
            for sp in scope_span.get("spans") or []:
                if not isinstance(sp, dict):
                    continue
                attrs = _extract_attr_map(sp.get("attributes"))
                start_ns = sp.get("startTimeUnixNano")
                end_ns = sp.get("endTimeUnixNano")
                dur_ms: float | None = None
                try:
                    if start_ns and end_ns:
                        dur_ms = round(max(0, int(end_ns) - int(start_ns)) / 1_000_000.0, 2)
                except (TypeError, ValueError):
                    dur_ms = None
                status_obj = sp.get("status") if isinstance(sp.get("status"), dict) else {}
                st_code = str(status_obj.get("code") or "ok").lower()
                st_norm = "error" if "err" in st_code or st_code == "2" else "ok"
                run_id = attrs.get("wythe.run_id") or attrs.get("run_id") or attrs.get("solver.run_id")
                spans.append(
                    CorrelatedTraceSpan(
                        trace_id=str(sp.get("traceId") or "").strip(),
                        span_id=str(sp.get("spanId") or "").strip(),
                        parent_span_id=str(sp.get("parentSpanId") or "").strip(),
                        service_name=sanitize_viewport_plain_text(svc, field_name="service") or "service",
                        span_name=sanitize_viewport_plain_text(
                            str(sp.get("name") or "span"), field_name="span_name"
                        ),
                        start_label=_ns_to_clock_label(start_ns),
                        duration_ms=dur_ms,
                        status_code=st_norm,
                        run_id=run_id,
                        stage_hint=attrs.get("wythe.stage"),
                        redacted_attributes=attrs,
                    )
                )

    # 2. Jaeger JSON (`data[].spans[]`)
    for tr_entry in doc.get("data") or []:
        if not isinstance(tr_entry, dict):
            continue
        procs = tr_entry.get("processes") if isinstance(tr_entry.get("processes"), dict) else {}
        for sp in tr_entry.get("spans") or []:
            if not isinstance(sp, dict):
                continue
            attrs = _extract_attr_map(sp.get("tags"))
            proc = procs.get(str(sp.get("processID") or "")) or {}
            svc = str(proc.get("serviceName") or "service")
            dur_us = sp.get("duration")
            dur_ms = round(float(dur_us) / 1000.0, 2) if isinstance(dur_us, (int, float)) else None
            err_flag = attrs.get("error", "").lower() == "true"
            run_id = attrs.get("wythe.run_id") or attrs.get("run_id") or attrs.get("solver.run_id")
            spans.append(
                CorrelatedTraceSpan(
                    trace_id=str(sp.get("traceID") or tr_entry.get("traceID") or "").strip(),
                    span_id=str(sp.get("spanID") or "").strip(),
                    parent_span_id="",
                    service_name=sanitize_viewport_plain_text(svc, field_name="service") or "service",
                    span_name=sanitize_viewport_plain_text(
                        str(sp.get("operationName") or "span"), field_name="span_name"
                    ),
                    start_label="",
                    duration_ms=dur_ms,
                    status_code="error" if err_flag else "ok",
                    run_id=run_id,
                    stage_hint=attrs.get("wythe.stage"),
                    redacted_attributes=attrs,
                )
            )
    return spans


def load_correlated_trace_bundle(
    trace_path: str | Path,
    *,
    repo_root: Path | None = None,
    allow_external: bool = False,
    trace_id: str | None = None,
    run_id: str | None = None,
    jaeger_base_url: str | None = None,
) -> CorrelatedTraceBundle:
    """Load OTLP/Jaeger trace file passively and isolate spans by `trace_id`/`run_id`."""
    raw_text = read_safe_companion_text(
        trace_path, repo_root=repo_root, allow_external=allow_external
    )
    all_spans: list[CorrelatedTraceSpan] = []
    stripped = raw_text.strip()
    if stripped.startswith("{"):
        try:
            all_spans.extend(_parse_otlp_payload(json.loads(stripped)))
        except ValueError:
            pass
    if not all_spans:
        for line in raw_text.splitlines():
            sline = line.strip()
            if not sline or not sline.startswith("{"):
                continue
            try:
                obj = json.loads(sline)
            except ValueError:
                continue
            if "resourceSpans" in obj or "data" in obj:
                all_spans.extend(_parse_otlp_payload(obj))
            else:
                attrs = _extract_attr_map(obj.get("attributes"))
                all_spans.append(
                    CorrelatedTraceSpan(
                        trace_id=str(obj.get("trace_id") or obj.get("traceId") or "").strip(),
                        span_id=str(obj.get("span_id") or obj.get("spanId") or "").strip(),
                        parent_span_id=str(obj.get("parent_span_id") or "").strip(),
                        service_name=sanitize_viewport_plain_text(
                            str(obj.get("service_name") or obj.get("service") or "service"),
                            field_name="service",
                        )
                        or "service",
                        span_name=sanitize_viewport_plain_text(
                            str(obj.get("span_name") or obj.get("name") or "span"),
                            field_name="span_name",
                        )
                        or "span",
                        start_label=sanitize_viewport_plain_text(
                            str(obj.get("start_label") or ""), field_name="start_label"
                        ),
                        duration_ms=(
                            float(obj["duration_ms"])
                            if isinstance(obj.get("duration_ms"), (int, float))
                            else None
                        ),
                        status_code="error" if str(obj.get("status") or "").lower() == "error" else "ok",
                        run_id=attrs.get("wythe.run_id") or (str(obj["run_id"]) if obj.get("run_id") else None),
                        stage_hint=attrs.get("wythe.stage") or (str(obj["wythe_stage"]) if obj.get("wythe_stage") else None),
                        redacted_attributes=attrs,
                    )
                )

    filtered = all_spans
    if trace_id:
        filtered = [sp for sp in filtered if sp.trace_id == trace_id.strip()]
    if run_id:
        filtered = [sp for sp in filtered if sp.run_id == run_id.strip()]

    unique_traces = tuple(dict.fromkeys(sp.trace_id for sp in filtered if sp.trace_id))
    resolved_trace = trace_id.strip() if trace_id else (unique_traces[0] if len(unique_traces) == 1 else None)
    ambiguous = unique_traces if (not trace_id and len(unique_traces) > 1) else ()
    if ambiguous and not resolved_trace:
        # Strict isolation: if multiple unrelated trace IDs share a file without --trace-id/--run-id,
        # never blend them together into one timeline.
        filtered = []
    elif resolved_trace and not trace_id:
        filtered = [sp for sp in filtered if sp.trace_id == resolved_trace]

    jaeger_url = build_validated_jaeger_url(jaeger_base_url, resolved_trace)
    return CorrelatedTraceBundle(
        trace_id=resolved_trace,
        run_id=run_id.strip() if run_id else (filtered[0].run_id if filtered else None),
        spans=tuple(filtered),
        jaeger_trace_url=jaeger_url,
        ambiguous_trace_ids=ambiguous,
    )


def build_validated_jaeger_url(base_url: str | None, trace_id: str | None) -> str | None:
    """Return a strictly validated `http(s)://<host>/trace/<trace_id>` URL or `None`."""
    if not base_url or not trace_id:
        return None
    clean_base = base_url.strip()
    clean_tid = trace_id.strip()
    if not _TRACE_ID_RE.match(clean_tid):
        return None
    if any(ch.isspace() or ch in "<>\"'" for ch in clean_base):
        return None
    parsed = urllib.parse.urlsplit(clean_base)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    return f"{clean_base.rstrip('/')}/trace/{clean_tid}"
