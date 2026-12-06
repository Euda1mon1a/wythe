import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { ViewportCommandEvent } from '@/api/atlas';
import {
  applyIncomingViewportEvent,
  buildViewportPermalinkHash,
  collectTimelineOverviewNodeIds,
  createInitialAgentCameraState,
  extractChronicleTraceMeta,
  isPureDrawerRefreshCommand,
  normalizeViewportTimeline,
  parseViewportPermalinkHash,
  resumeAgentCameraFollow,
  selectChronicleEventFromState,
  solveSolverInteriorCameraFraming,
} from '../wytheCameraChoreography';
import {
  computeInteriorKeyframeState,
  computeSolverReplayDelayMs,
  createInteriorPillSprite,
} from '../solverInterior3D';
import { evaluateIncomingViewportCommand } from '../wytheInvestigationSession';

function buildQueuedProbeEvent(overrides?: Partial<ViewportCommandEvent>): ViewportCommandEvent {
  return {
    seq: 1,
    issued_at: '2026-11-16T00:00:00Z',
    permalink: '/#target=audit&session=session-a&focus=t%3Aitems&preset=iso_overview&zoom=1',
    delivery_state: 'paused_by_human',
    applied_by_client_ids: [],
    command: {
      command_id: 'resume-probe',
      target_slug: 'audit',
      session_id: 'session-a',
      focus_node_ids: ['t:items'],
      highlight_edge_ids: [],
      expected_evidence_revision: 'revision-old',
      expires_at: '2026-11-16T00:01:00Z',
      zoom_stratum: 1,
      framing_preset: 'iso_overview',
      caption: 'Focus items table',
      tour_keyframes: [],
      chronicle_frames: [],
    },
    ...overrides,
  };
}

test('F7 (#107): expired queued command is rejected on SSE and resume without promotion to activeEvent', () => {
  const event = buildQueuedProbeEvent();
  const baseParams = {
    event,
    source: 'sse' as const,
    activeTargetSlug: 'audit',
    activeSessionId: 'session-a',
    clientId: 'browser-a',
    followState: 'paused' as const,
    currentEvidenceRevisionId: 'revision-old',
    nowMs: Date.parse('2026-11-16T00:00:00Z'),
  };

  const initial = evaluateIncomingViewportCommand(baseParams);
  assert.equal(initial.action, 'queue_while_paused');
  assert.equal(initial.receiptOutcome, 'paused_by_human');

  const queued = applyIncomingViewportEvent(createInitialAgentCameraState('paused'), event);
  assert.equal(queued.shouldMoveCamera, false);
  assert.equal(queued.state.pendingEventWhilePaused?.command.command_id, 'resume-probe');
  assert.equal(queued.state.activeEvent?.command.command_id, 'resume-probe');

  const expiredMs = Date.parse('2026-11-16T00:02:00Z');
  const sseExpired = evaluateIncomingViewportCommand({
    ...baseParams,
    followState: 'following',
    nowMs: expiredMs,
  });
  assert.equal(sseExpired.action, 'reject');
  assert.equal(sseExpired.shouldMoveCamera, false);
  assert.equal(sseExpired.receiptOutcome, 'rejected');
  assert.equal(sseExpired.reason, 'expired');
  assert.equal(sseExpired.markAcked, true);

  const resumeExpired = evaluateIncomingViewportCommand({
    ...baseParams,
    source: 'resume',
    followState: 'following',
    nowMs: expiredMs,
  });
  assert.equal(resumeExpired.action, 'reject');
  assert.equal(resumeExpired.shouldMoveCamera, false);
  assert.equal(resumeExpired.receiptOutcome, 'rejected');
  assert.equal(resumeExpired.reason, 'expired');
  assert.equal(resumeExpired.markAcked, true);

  const reloadExpired = evaluateIncomingViewportCommand({
    ...baseParams,
    source: 'initial_state',
    followState: 'following',
    nowMs: expiredMs,
  });
  assert.equal(reloadExpired.action, 'ignore');
  assert.equal(reloadExpired.receiptOutcome, null);
  assert.equal(reloadExpired.reason, 'expired');

  const resumed = resumeAgentCameraFollow(queued.state, {
    nowMs: expiredMs,
    currentEvidenceRevisionId: 'revision-old',
    activeTargetSlug: 'audit',
    activeSessionId: 'session-a',
    clientId: 'browser-a',
  });
  assert.equal(resumed.followMode, 'following');
  assert.equal(resumed.liveFollowing, true);
  assert.equal(resumed.pendingEventWhilePaused, null);
  assert.equal(resumed.activeEvent, null);
});

test('F7 (#107): stale expected_evidence_revision and mismatched scope are rejected on resume while valid queued command promotes', () => {
  const event = buildQueuedProbeEvent({ seq: 2 });
  const priorApplied = buildQueuedProbeEvent({
    seq: 1,
    delivery_state: 'applied_by_browser',
    command: {
      ...event.command,
      command_id: 'prior-valid-cmd',
      expected_evidence_revision: 'revision-new',
      expires_at: '2026-11-16T00:10:00Z',
    },
  });
  const pausedWithPrior = applyIncomingViewportEvent(
    {
      ...createInitialAgentCameraState('paused'),
      activeEvent: priorApplied,
    },
    event,
  );
  const validTimeMs = Date.parse('2026-11-16T00:00:30Z');

  const resumeStaleDecision = evaluateIncomingViewportCommand({
    event,
    source: 'resume',
    activeTargetSlug: 'audit',
    activeSessionId: 'session-a',
    clientId: 'browser-a',
    followState: 'following',
    currentEvidenceRevisionId: 'revision-new',
    nowMs: validTimeMs,
  });
  assert.equal(resumeStaleDecision.action, 'reject_stale');
  assert.equal(resumeStaleDecision.shouldMoveCamera, false);
  assert.equal(resumeStaleDecision.receiptOutcome, 'stale_revision');
  assert.equal(resumeStaleDecision.markAcked, true);

  const resumedStale = resumeAgentCameraFollow(pausedWithPrior.state, {
    nowMs: validTimeMs,
    currentEvidenceRevisionId: 'revision-new',
    activeTargetSlug: 'audit',
    activeSessionId: 'session-a',
  });
  assert.equal(resumedStale.followMode, 'following');
  assert.equal(resumedStale.pendingEventWhilePaused, null);
  assert.equal(resumedStale.activeEvent?.command.command_id, 'prior-valid-cmd');

  const wrongSessionResumed = resumeAgentCameraFollow(
    applyIncomingViewportEvent(createInitialAgentCameraState('paused'), event).state,
    {
      nowMs: validTimeMs,
      currentEvidenceRevisionId: 'revision-old',
      activeTargetSlug: 'audit',
      activeSessionId: 'session-b',
    },
  );
  assert.equal(wrongSessionResumed.activeEvent, null);
  assert.equal(wrongSessionResumed.pendingEventWhilePaused, null);

  const validResumed = resumeAgentCameraFollow(
    applyIncomingViewportEvent(createInitialAgentCameraState('paused'), event).state,
    {
      nowMs: validTimeMs,
      currentEvidenceRevisionId: 'revision-old',
      activeTargetSlug: 'audit',
      activeSessionId: 'session-a',
    },
  );
  assert.equal(validResumed.followMode, 'following');
  assert.equal(validResumed.liveFollowing, true);
  assert.equal(validResumed.pendingEventWhilePaused, null);
  assert.equal(validResumed.activeEvent?.command.command_id, 'resume-probe');
});

test('#158: Solver Kit chronicle meta sanitizes Jaeger links, finds history timelines, and collects overview nodes', () => {
  const histEv = buildQueuedProbeEvent({
    seq: 2,
    command: {
      ...buildQueuedProbeEvent().command,
      chronicle_timeline: {
        timeline_id: 'dispatch-tl-1',
        target_slug: 'audit',
        title: 'dispatch-kit · Follow a solve',
        live_following: true,
        active_phase_index: 1,
        kit_name: 'dispatch-kit',
        action_label: 'Follow a solve',
        input_mode: 'mixed_trace_log',
        status_headline: 'Optimal schedule proved',
        verification_summary: 'Verified optimal',
        trace_id: '0123456789abcdef0123456789abcdef',
        jaeger_trace_url: 'https://jaeger.local/trace/0123456789abcdef0123456789abcdef',
        frames: [
          {
            phase_index: 0,
            phase_key: 'load',
            phase_label: 'Load',
            tier: 'truth',
            focus_node_ids: ['t:items'],
            highlight_edge_ids: [],
            status: 'ok',
            caption: 'Loaded rows',
            substeps: [],
            evidence_status: 'observed_log',
            observed_at_label: '12:00:01',
          },
          {
            phase_index: 1,
            phase_key: 'solve',
            phase_label: 'Solve',
            tier: 'manipulate',
            focus_node_ids: ['s:solve', 't:items'],
            highlight_edge_ids: [],
            status: 'ok',
            caption: 'Solved',
            substeps: [],
            evidence_status: 'observed_trace',
            verification_status: 'verified',
            last_improvement_sec: 0.43,
          },
        ],
      },
    },
  });

  const latestOther = buildQueuedProbeEvent({
    seq: 3,
    command: {
      ...buildQueuedProbeEvent().command,
      chronicle_timeline: {
        timeline_id: 'other-tl-2',
        target_slug: 'audit',
        title: 'other',
        live_following: true,
        active_phase_index: 0,
        jaeger_trace_url: 'javascript:alert(1)',
        frames: [],
      },
    },
  });

  const found = selectChronicleEventFromState(
    { target_slug: 'audit', subscriber_count: 1, latest: latestOther, history: [histEv, latestOther] },
    'dispatch-tl-1',
  );
  assert.equal(found?.seq, 2);

  const meta = extractChronicleTraceMeta(found?.command);
  assert.equal(meta?.kitName, 'dispatch-kit');
  assert.equal(meta?.jaegerTraceUrl, 'https://jaeger.local/trace/0123456789abcdef0123456789abcdef');
  assert.equal(extractChronicleTraceMeta(latestOther.command)?.jaegerTraceUrl, null);

  const items = normalizeViewportTimeline(found?.command);
  assert.equal(items[0]?.evidenceStatus, 'observed_log');
  assert.equal(items[1]?.lastImprovementSec, 0.43);
  assert.deepEqual(collectTimelineOverviewNodeIds(items), ['t:items', 's:solve']);
});

test('#87: Solver Interior keeps best schedule stationary on pure bound cuts, flips maximize vs minimize slab, and round-trips parity', () => {
  const maxState0 = {
    telemetry_tier: 'stock_log' as const,
    optimization_direction: 'maximize' as const,
    status: 'OPTIMAL',
    model_name: 'max_m',
    optimal_proved: true,
    automated_security_audit: false as const,
    workers: [{ worker: 'graph_cst_lns', role: 'lns', incumbents_found: 1, bound_tightenings: 0, share_ratio: 0.5 }],
    bricks: [{ brick_id: 'b1', label: 'c1', energy: 5, normalized_heat: 0.4, delta_energy: 0, macro_spin: 0.8, soft_slack_violation: 0 }],
    frustration_transfers: [],
    keyframes: [
      { step_index: 0, event_kind: 'incumbent' as const, wall_time_sec: 0.43, recorded_clock_label: '0.43s', worker: 'graph_cst_lns', incumbent_objective: 261465, best_bound: 261477, gap_abs: 12, gap_ratio: 0.0001, schedule_moved: true, basin_u: 0.2, basin_v: -0.3, energy_level: 0.8, caption: 'best' },
      { step_index: 1, event_kind: 'bound_tightening' as const, wall_time_sec: 0.55, recorded_clock_label: '0.55s', worker: 'rins_lns', incumbent_objective: 261465, best_bound: 261468, gap_abs: 3, gap_ratio: 0.00001, schedule_moved: false, basin_u: 0.2, basin_v: -0.3, energy_level: 0.8, caption: 'cut' },
      { step_index: 2, event_kind: 'optimal_proof' as const, wall_time_sec: 0.61, recorded_clock_label: '0.61s', worker: 'reduced_costs', incumbent_objective: 261465, best_bound: 261465, gap_abs: 0, gap_ratio: 0, schedule_moved: false, basin_u: 0.2, basin_v: -0.3, energy_level: 0.8, caption: 'proved' },
    ],
  };

  const s0 = computeInteriorKeyframeState(maxState0, 0);
  const s1 = computeInteriorKeyframeState(maxState0, 1);
  const s2 = computeInteriorKeyframeState(maxState0, 2);
  assert.deepEqual(s1.bestPosition3D, s0.bestPosition3D);
  assert.deepEqual(s2.bestPosition3D, s0.bestPosition3D);
  assert.equal(s0.boundSide, 'ceiling');
  assert.ok(s0.boundElevationY > s0.bestPosition3D[1]);
  assert.ok(s1.boundElevationY > s2.boundElevationY);
  assert.equal(s2.boundElevationY, s2.bestPosition3D[1]);
  assert.equal(s0.bricks.length, 0);
  assert.equal(s0.hasTier2Details, false);
  assert.ok(s0.boundLabel.startsWith('Max Ceiling:'));
  assert.ok(s1.bestLabel.includes('STATIONARY'));
  assert.equal(s2.boundLabel, 'OPTIMAL PROVED · Gap: 0');

  const minState = computeInteriorKeyframeState({ ...maxState0, optimization_direction: 'minimize' }, 0);
  assert.equal(minState.boundSide, 'floor');
  assert.ok(minState.boundElevationY < minState.bestPosition3D[1]);
  assert.ok(minState.boundLabel.startsWith('Min Floor:'));

  const hash = buildViewportPermalinkHash({
    target_slug: 'audit',
    solver_interior: true,
    solver_step: 2,
  });
  assert.ok(hash.includes('interior=1'));
  assert.ok(hash.includes('sstep=2'));
  const parsed = parseViewportPermalinkHash(hash, 'audit');
  assert.equal(parsed?.solver_interior, true);
  assert.equal(parsed?.solver_step, 2);
  assert.equal(parseViewportPermalinkHash('#interior=1&sstep=3')?.solver_interior, true);
  assert.equal(
    isPureDrawerRefreshCommand({ refresh_session_id: 's1', solver_interior: true }),
    false,
  );
});

test('#87 v2: Z=2 interior camera frames anchorCenter without clipping, Tier-2 renders choice ripples/bricks/labels, and slow-mo scales deltas', () => {
  assert.equal(createInteriorPillSprite({ text: 'Node test', accentHex: '#34d399', polarity: 'light' }), null);

  const tier2Telemetry = {
    telemetry_tier: 'python_callback' as const,
    optimization_direction: 'maximize' as const,
    status: 'OPTIMAL',
    model_name: 'tier2_m',
    optimal_proved: true,
    automated_security_audit: false as const,
    workers: [
      { worker: 'quick_restart', role: 'lns', incumbents_found: 1, bound_tightenings: 0, share_ratio: 0.4 },
      { worker: 'max_lp', role: 'lp', incumbents_found: 0, bound_tightenings: 6, share_ratio: 0.6 },
    ],
    bricks: [],
    frustration_transfers: [],
    keyframes: [
      {
        step_index: 0,
        event_kind: 'incumbent' as const,
        wall_time_sec: 0.48,
        recorded_clock_label: '0.48s',
        worker: 'quick_restart',
        incumbent_objective: 261796,
        best_bound: 261797,
        gap_abs: 1,
        gap_ratio: 0.000004,
        schedule_moved: true,
        basin_u: 0.15,
        basin_v: -0.2,
        energy_level: 0.72,
        caption: 'Found 261796',
        source_line: 488,
        source_label: 'line 488: #21 0.48s best:261796 via quick_restart',
        changed_choices: ['slot_08_call: unassigned -> role_2'],
        forced_ripples: ['slot_09_am: forced rest (role_2)'],
        bricks: [
          { brick_id: 'fairness', label: 'Fairness Penalty', node_id: 'm:solver:engine', energy: 12, normalized_heat: 0.4, delta_energy: -8, macro_spin: 0.7, soft_slack_violation: 0 },
          { brick_id: 'continuity', label: 'Continuity Penalty', node_id: 'm:solver:engine', energy: 19, normalized_heat: 0.75, delta_energy: 3, macro_spin: 0.3, soft_slack_violation: 1 },
        ],
        frustration_transfers: [
          { from_brick_id: 'fairness', to_brick_id: 'continuity', delta_from: -8, delta_to: 3, coupling_weight: 1 },
        ],
      },
      {
        step_index: 1,
        event_kind: 'bound_tightening' as const,
        wall_time_sec: 0.52,
        recorded_clock_label: '0.52s',
        worker: 'max_lp',
        incumbent_objective: 261796,
        best_bound: 261796,
        gap_abs: 0,
        gap_ratio: 0,
        schedule_moved: false,
        basin_u: 0.15,
        basin_v: -0.2,
        energy_level: 0.72,
        caption: 'Optimal proved',
        source_line: 495,
        source_label: 'line 495: OPTIMAL',
      },
    ],
  };

  const anchor: [number, number, number] = [18, 12, 14];
  const framing = solveSolverInteriorCameraFraming({
    anchorCenter: anchor,
    telemetry: tier2Telemetry,
    stepIndex: 0,
    fovDeg: 46,
    aspect: 1.6,
  });
  assert.equal(Math.round(framing.cameraTarget[0]), anchor[0]);
  assert.equal(Math.round(framing.cameraTarget[2]), anchor[2]);
  assert.ok(framing.cameraTarget[1] >= anchor[1], 'Camera target rises with Z=2 interior volume');
  assert.ok(framing.maxAbsNdc <= 0.78, `Expected zero clipping (NDC <= 0.78), got ${framing.maxAbsNdc}`);

  const st0 = computeInteriorKeyframeState(tier2Telemetry, 0, anchor);
  assert.equal(st0.hasTier2Details, true);
  assert.equal(st0.bricks.length, 2);
  assert.equal(st0.transfers.length, 1);
  assert.equal(st0.choiceRippleNodes.length, 2);
  assert.equal(st0.choiceRippleArrows.length, 1);
  assert.ok(st0.labels.some((l) => l.text === 'quick_restart · 1 best'));
  assert.ok(st0.labels.some((l) => l.text === 'max_lp · 6 bounds'));
  assert.ok(st0.labels.some((l) => l.text.includes('Best: 261,796 · quick_restart @ 0.48s')));
  assert.ok(st0.labels.some((l) => l.text.includes('Choice Δ: slot_08_call')));
  assert.ok(st0.labels.some((l) => l.text.includes('Forced Ripple: slot_09_am')));
  assert.ok(st0.labels.some((l) => l.text.includes('Tradeoff: -8 → +3')));

  const st1 = computeInteriorKeyframeState(tier2Telemetry, 1, anchor);
  assert.deepEqual(st1.bestPosition3D, st0.bestPosition3D);
  assert.ok(st1.bestLabel.includes('STATIONARY'));
  assert.equal(st1.boundLabel, 'OPTIMAL PROVED · Gap: 0');
  assert.equal(st1.bricks.length, 2, 'Bound step carries held solution rule bricks');

  assert.equal(computeSolverReplayDelayMs(tier2Telemetry.keyframes, 0, 1), 180);
  assert.equal(computeSolverReplayDelayMs(tier2Telemetry.keyframes, 0, 0.25), 720);
  assert.equal(computeSolverReplayDelayMs(tier2Telemetry.keyframes, 0, 0.1), 1800);

  const hudFraming = solveSolverInteriorCameraFraming({
    anchorCenter: anchor,
    telemetry: tier2Telemetry,
    stepIndex: 0,
    fovDeg: 46,
    aspect: 1158 / 558,
    viewportRightInsetRatio: 0.32,
    viewportBottomInsetRatio: 0.09,
    viewportTopInsetRatio: 0.08,
  });
  assert.ok(hudFraming.projectedNdcBounds.minX >= -0.94, `Left margin ok: ${hudFraming.projectedNdcBounds.minX}`);
  assert.ok(hudFraming.projectedNdcBounds.maxX <= 0.34, `Clear of right HUD: ${hudFraming.projectedNdcBounds.maxX}`);
  assert.ok(hudFraming.projectedNdcBounds.maxY <= 0.86, `Clear of top HUD: ${hudFraming.projectedNdcBounds.maxY}`);
  assert.ok(hudFraming.projectedNdcBounds.minY >= -0.82, `Clear of bottom bar: ${hudFraming.projectedNdcBounds.minY}`);
});
