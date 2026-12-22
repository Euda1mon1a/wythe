"""Routes executing 3-tier Truth Atlas scans, history queries, and ratchet captures."""

from __future__ import annotations

import logging
import urllib.parse
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi import Path as PathParam
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BeforeValidator
from sqlalchemy.orm import Session

from app.adapters.plugin_registry import (
    PluginViewError,
    collect_enabled_plugin_views,
    run_plugin_view,
)
from app.db.session import get_db
from app.models import TargetProject
from app.schemas.atlas import (
    DiffBlastRadiusReport,
    LlmBriefRead,
    LlmContextConeReport,
    MicroStratumZoom,
    OpenLineageBundleResponse,
    PluginViewListResponse,
    PluginViewRead,
    PluginViewSummary,
    RatchetBaselineRead,
    RatchetCaptureRequest,
    ScanDigestConflictRead,
    ScanSnapshotSummary,
    ScanStatusRead,
    SnapshotComparisonReport,
    SourceSnippetRead,
    StratumDrilldownRead,
    StratumZoom,
    TruthAtlasReport,
)
from app.services.companion_export_service import build_openlineage_static_bundle
from app.services.diff_and_sarif_service import (
    build_sarif_log,
    compare_recorded_snapshots,
    run_target_diff,
)
from app.services.gate_service import list_recent_snapshots
from app.services.governance_service import (
    capture_ratchet_baselines,
    get_target_by_slug,
    list_ratchet_baselines,
)
from app.services.investigation_service import (
    get_or_run_cached_scan,
    get_scan_status,
    tracked_scan,
)
from app.services.llm_context_service import (
    DEFAULT_BRIEF_TOKENS,
    DEFAULT_CONE_NODES,
    build_lineage_cone_slice,
    build_llms_txt_brief,
)
from app.services.scanner_service import run_target_scan
from app.services.source_peek_service import (
    SourcePeekPermissionError,
    read_target_source_snippet,
)
from app.services.stratum_service import build_node_stratum_drilldown

router = APIRouter()
_LOG = logging.getLogger(__name__)
DbSession = Annotated[Session, Depends(get_db)]
BoolFlag = Annotated[bool, Query()]


def _coerce_query_int(val: object) -> object:
    if isinstance(val, str) and val.strip().isdigit():
        return int(val.strip())
    return val


ConeZoomQuery = Annotated[StratumZoom, BeforeValidator(_coerce_query_int), Query()]
MicroZoomQuery = Annotated[MicroStratumZoom, BeforeValidator(_coerce_query_int), Query()]


def _shared_scan(db: Session, target: TargetProject, *, strict: bool) -> TruthAtlasReport:
    """Read through the shared scan; a failure keeps its traceback in the log and its reason here."""
    try:
        return get_or_run_cached_scan(db, target, strict_gate=strict)
    except Exception as exc:
        _LOG.exception("Scan of target '%s' failed", target.slug)
        raise HTTPException(
            status_code=500,
            detail=f"Scan of '{target.slug}' failed ({type(exc).__name__}: {exc}). Retry to scan again.",
        ) from exc


@router.get("/{target_slug}", response_model=TruthAtlasReport)
def inspect_target(
    target_slug: str,
    db: DbSession,
    strict: BoolFlag = False,
    persist: BoolFlag = False,
) -> TruthAtlasReport:
    if persist:
        raise HTTPException(
            status_code=400,
            detail="GET /api/v1/scans/{target_slug} is read-only; use POST /api/v1/scans/{target_slug} to persist snapshots.",
        )
    target = get_target_by_slug(db, target_slug)
    if target is None:
        raise HTTPException(status_code=404, detail=f"Target '{target_slug}' not found")
    return _shared_scan(db, target, strict=strict)


@router.post("/{target_slug}", response_model=TruthAtlasReport)
def execute_recorded_scan(
    target_slug: str,
    db: DbSession,
    strict: BoolFlag = False,
) -> TruthAtlasReport:
    target = get_target_by_slug(db, target_slug)
    if target is None:
        raise HTTPException(status_code=404, detail=f"Target '{target_slug}' not found")
    with tracked_scan(target, strict_gate=strict):
        return run_target_scan(db, target, strict_gate=strict, persist_snapshot=True)


@router.get("/{target_slug}/status", response_model=ScanStatusRead)
def read_scan_status(target_slug: str, db: DbSession) -> ScanStatusRead:
    """Say whether this target is being scanned, since when, and its last completed scan."""
    target = get_target_by_slug(db, target_slug)
    if target is None:
        raise HTTPException(status_code=404, detail=f"Target '{target_slug}' not found")
    return get_scan_status(db, target)


@router.get("/{target_slug}/history", response_model=list[ScanSnapshotSummary])
def get_scan_history(
    target_slug: str,
    db: DbSession,
) -> list[ScanSnapshotSummary]:
    target = get_target_by_slug(db, target_slug)
    if target is None:
        raise HTTPException(status_code=404, detail=f"Target '{target_slug}' not found")
    return list_recent_snapshots(db, target.id)


@router.get("/{target_slug}/compare", response_model=SnapshotComparisonReport)
def compare_snapshots_route(
    target_slug: str,
    db: DbSession,
    base_id: Annotated[int, Query(ge=1)],
    head_id: Annotated[int, Query(ge=1)],
) -> SnapshotComparisonReport:
    target = get_target_by_slug(db, target_slug)
    if target is None:
        raise HTTPException(status_code=404, detail=f"Target '{target_slug}' not found")
    comparison = compare_recorded_snapshots(
        db, target.id, target.slug, base_snapshot_id=base_id, head_snapshot_id=head_id
    )
    if comparison is None:
        raise HTTPException(
            status_code=404,
            detail=f"One or both snapshots ({base_id}, {head_id}) not found for '{target_slug}'",
        )
    return comparison


@router.get("/{target_slug}/baselines", response_model=list[RatchetBaselineRead])
def get_ratchet_baselines(
    target_slug: str,
    db: DbSession,
) -> list[RatchetBaselineRead]:
    target = get_target_by_slug(db, target_slug)
    if target is None:
        raise HTTPException(status_code=404, detail=f"Target '{target_slug}' not found")
    return list_ratchet_baselines(db, target.id)


@router.post("/{target_slug}/baselines", response_model=list[RatchetBaselineRead])
def save_ratchet_baselines(
    target_slug: str,
    payload: RatchetCaptureRequest,
    db: DbSession,
) -> list[RatchetBaselineRead]:
    target = get_target_by_slug(db, target_slug)
    if target is None:
        raise HTTPException(status_code=404, detail=f"Target '{target_slug}' not found")
    with tracked_scan(target, strict_gate=True):
        report = run_target_scan(db, target, strict_gate=True, persist_snapshot=True)
    return capture_ratchet_baselines(db, target.id, report, payload)


@router.get("/{target_slug}/diff", response_model=DiffBlastRadiusReport)
def inspect_target_diff(
    target_slug: str,
    db: DbSession,
    base_ref: Annotated[str, Query(min_length=1, max_length=128)] = "HEAD~1",
) -> DiffBlastRadiusReport:
    target = get_target_by_slug(db, target_slug)
    if target is None:
        raise HTTPException(status_code=404, detail=f"Target '{target_slug}' not found")
    report = _shared_scan(db, target, strict=True)
    try:
        return run_target_diff(db, target, report, base_ref)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/{target_slug}/sarif")
def export_target_sarif(
    target_slug: str,
    db: DbSession,
    base_ref: Annotated[str | None, Query(max_length=128)] = None,
) -> dict[str, Any]:
    target = get_target_by_slug(db, target_slug)
    if target is None:
        raise HTTPException(status_code=404, detail=f"Target '{target_slug}' not found")
    report = _shared_scan(db, target, strict=True)
    if base_ref:
        try:
            diff_report = run_target_diff(db, target, report, base_ref)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return build_sarif_log(report, findings_override=diff_report.new_findings, diff=diff_report)
    return build_sarif_log(report)


@router.get("/{target_slug}/openlineage", response_model=OpenLineageBundleResponse)
def export_target_openlineage(
    target_slug: str,
    db: DbSession,
) -> OpenLineageBundleResponse:
    target = get_target_by_slug(db, target_slug)
    if target is None:
        raise HTTPException(status_code=404, detail=f"Target '{target_slug}' not found")
    report = _shared_scan(db, target, strict=True)
    bundle = build_openlineage_static_bundle(report)
    return OpenLineageBundleResponse.model_validate(bundle)


@router.get("/{target_slug}/llms", response_model=LlmBriefRead)
def export_target_llms_brief(
    target_slug: str,
    db: DbSession,
    max_tokens: Annotated[int, Query(ge=400, le=12000)] = DEFAULT_BRIEF_TOKENS,
) -> LlmBriefRead:
    target = get_target_by_slug(db, target_slug)
    if target is None:
        raise HTTPException(status_code=404, detail=f"Target '{target_slug}' not found")
    report = _shared_scan(db, target, strict=True)
    return build_llms_txt_brief(report, max_tokens=max_tokens)


@router.get("/{target_slug}/llms.txt", response_class=PlainTextResponse)
def export_target_llms_plaintext(
    target_slug: str,
    db: DbSession,
    max_tokens: Annotated[int, Query(ge=400, le=12000)] = DEFAULT_BRIEF_TOKENS,
) -> PlainTextResponse:
    target = get_target_by_slug(db, target_slug)
    if target is None:
        raise HTTPException(status_code=404, detail=f"Target '{target_slug}' not found")
    report = _shared_scan(db, target, strict=True)
    brief = build_llms_txt_brief(report, max_tokens=max_tokens)
    return PlainTextResponse(content=brief.markdown + "\n")


@router.get("/{target_slug}/context", response_model=LlmContextConeReport)
@router.get("/{target_slug}/context/cone", response_model=LlmContextConeReport)
def export_target_lineage_cone_context(
    target_slug: str,
    db: DbSession,
    q: Annotated[str, Query(min_length=1, max_length=256)],
    max_nodes: Annotated[int, Query(ge=5, le=5000)] = DEFAULT_CONE_NODES,
    full: bool = Query(default=False),
    zoom: ConeZoomQuery = 1,
    unfiltered_ir: BoolFlag = False,
) -> LlmContextConeReport:
    target = get_target_by_slug(db, target_slug)
    if target is None:
        raise HTTPException(status_code=404, detail=f"Target '{target_slug}' not found")
    report = _shared_scan(db, target, strict=True)
    return build_lineage_cone_slice(
        report,
        q,
        max_nodes=max_nodes,
        full=full,
        zoom=zoom,
        unfiltered_ir=unfiltered_ir,
    )


@router.get(
    "/{target_slug}/nodes/{node_id:path}/strata",
    response_model=StratumDrilldownRead,
)
def inspect_target_node_strata(
    target_slug: str,
    node_id: str,
    db: DbSession,
    zoom: MicroZoomQuery = 2,
    unfiltered_ir: BoolFlag = False,
) -> StratumDrilldownRead:
    target = get_target_by_slug(db, target_slug)
    if target is None:
        raise HTTPException(status_code=404, detail=f"Target '{target_slug}' not found")
    raw_id = node_id.strip()
    if not raw_id:
        raise HTTPException(status_code=404, detail="Node ID must not be empty")
    report = _shared_scan(db, target, strict=True)
    known_ids = {n.id for n in report.nodes}
    resolved_id = raw_id if raw_id in known_ids else urllib.parse.unquote(raw_id).strip()
    if resolved_id not in known_ids:
        raise HTTPException(
            status_code=404,
            detail=f"Node '{raw_id}' not found in target '{target_slug}'",
        )
    return build_node_stratum_drilldown(
        Path(target.repo_path).resolve(),
        report,
        resolved_id,
        zoom=zoom,
        unfiltered_ir=unfiltered_ir,
    )


@router.get("/{target_slug}/source", response_model=SourceSnippetRead)
def read_target_source_route(
    target_slug: str,
    db: DbSession,
    rel_path: Annotated[str, Query(min_length=1, max_length=512)],
    line: Annotated[int, Query(ge=1, le=500000)] = 1,
    context: Annotated[int, Query(ge=3, le=45)] = 12,
) -> SourceSnippetRead:
    target = get_target_by_slug(db, target_slug)
    if target is None:
        raise HTTPException(status_code=404, detail=f"Target '{target_slug}' not found")
    try:
        return read_target_source_snippet(
            Path(target.repo_path).resolve(),
            target.slug,
            rel_path,
            focus_line=line,
            context_lines=context,
        )
    except SourcePeekPermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/{target_slug}/views", response_model=PluginViewListResponse)
def list_target_plugin_views(target_slug: str, db: DbSession) -> PluginViewListResponse:
    """List structured views that enabled plugins can derive from this target's scan."""
    target = get_target_by_slug(db, target_slug)
    if target is None:
        raise HTTPException(status_code=404, detail=f"Target '{target_slug}' not found")
    load_errors: list[str] = []
    registered = collect_enabled_plugin_views(notes_out=load_errors)
    return PluginViewListResponse(
        target_slug=target.slug,
        views=[
            PluginViewSummary(
                key=r.view.key,
                title=r.view.title,
                description=r.view.description,
                schema_id=r.view.schema_id,
                plugin_name=r.plugin_name,
                plugin_version=r.plugin_version,
            )
            for r in registered
        ],
        load_errors=load_errors,
    )


@router.get(
    "/{target_slug}/views/{view_key}",
    response_model=PluginViewRead,
    responses={
        409: {
            "model": ScanDigestConflictRead,
            "description": "The current scan does not have the `expected_digest`.",
        }
    },
)
def read_target_plugin_view(
    target_slug: str,
    view_key: Annotated[str, PathParam(pattern=r"^[a-z][a-z0-9-]{0,63}$")],
    db: DbSession,
    strict: BoolFlag = True,
    expected_digest: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
) -> PluginViewRead | JSONResponse:
    """Compute one plugin view over the shared scan of this target (read-only).

    `expected_digest` is the `content_digest` of the scan the caller is showing. Pass the same
    `strict` as that scan: ratchets and rulings can give the two modes different digests.
    """
    target = get_target_by_slug(db, target_slug)
    if target is None:
        raise HTTPException(status_code=404, detail=f"Target '{target_slug}' not found")
    registered = next(
        (r for r in collect_enabled_plugin_views() if r.view.key == view_key), None
    )
    if registered is None:
        raise HTTPException(
            status_code=404,
            detail=(
                f"No enabled plugin serves view '{view_key}'. Install the plugin that provides "
                "it (see `wythe plugins`) and restart `wythe serve`."
            ),
        )
    report = _shared_scan(db, target, strict=strict)
    if expected_digest is not None and expected_digest != report.content_digest:
        conflict = ScanDigestConflictRead(
            detail=(
                f"The current scan of '{target.slug}' is {report.content_digest}, not the "
                f"requested {expected_digest}. Load the current scan, then ask for "
                f"'{view_key}' again."
            ),
            target_slug=target.slug,
            expected_digest=expected_digest,
            current_digest=report.content_digest,
            source_commit=report.source_commit,
        )
        return JSONResponse(status_code=409, content=conflict.model_dump(mode="json"))
    try:
        payload = run_plugin_view(Path(target.repo_path).resolve(), report, registered)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PluginViewError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return PluginViewRead(
        target_slug=target.slug,
        key=registered.view.key,
        title=registered.view.title,
        schema_id=registered.view.schema_id,
        plugin_name=registered.plugin_name,
        plugin_version=registered.plugin_version,
        source_commit=report.source_commit,
        content_digest=report.content_digest,
        observed_at=report.observed_at,
        worktree_dirty=report.worktree_dirty,
        payload=payload,
    )
