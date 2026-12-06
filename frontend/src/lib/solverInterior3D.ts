import * as THREE from 'three';
import type {
  SolverBrickEnergySample,
  SolverFrustrationTransfer,
  SolverInteriorTelemetry,
  SolverTrajectoryKeyframe,
  SolverWorkerSample,
} from '@/api/atlas';

export type SolverReplaySpeed = 1 | 0.25 | 0.1;

export interface InteriorWorkerVisual {
  worker: string;
  role: string;
  label: string;
  position: [number, number, number];
  shareRatio: number;
  active: boolean;
}

export interface InteriorBrickVisual {
  sample: SolverBrickEnergySample;
  label: string;
  position: [number, number, number];
  height: number;
  colorHex: string;
}

export interface InteriorTransferVisual {
  transfer: SolverFrustrationTransfer;
  label: string;
  from: [number, number, number];
  to: [number, number, number];
}

export interface InteriorChoiceRippleNode {
  kind: 'choice' | 'ripple';
  text: string;
  label: string;
  position: [number, number, number];
}

export interface InteriorChoiceRippleArrow {
  from: [number, number, number];
  to: [number, number, number];
}

export interface InteriorWaypointVisual {
  stepIndex: number;
  keyframe: SolverTrajectoryKeyframe;
  position: [number, number, number];
  isImprovement: boolean;
  reached: boolean;
  active: boolean;
  label: string;
}

export interface InteriorPillLabelSpec {
  role: 'worker' | 'best' | 'bound' | 'choice' | 'ripple' | 'brick' | 'transfer' | 'waypoint';
  text: string;
  position: [number, number, number];
  accentHex: string;
  emphasis?: boolean;
}

export interface ComputedInteriorState {
  stepIndex: number;
  totalSteps: number;
  keyframe: SolverTrajectoryKeyframe;
  trail: SolverTrajectoryKeyframe[];
  waypoints: InteriorWaypointVisual[];
  bestPosition3D: [number, number, number];
  bestOwnerWorker: string;
  bestClockLabel: string;
  bestLabel: string;
  boundSide: 'ceiling' | 'floor';
  boundElevationY: number;
  minBoundElevationY: number;
  maxBoundElevationY: number;
  isGapClosed: boolean;
  boundLabel: string;
  workers: InteriorWorkerVisual[];
  bricks: InteriorBrickVisual[];
  transfers: InteriorTransferVisual[];
  choiceRippleNodes: InteriorChoiceRippleNode[];
  choiceRippleArrows: InteriorChoiceRippleArrow[];
  changedChoices: string[];
  forcedRipples: string[];
  hasTier2Details: boolean;
  labels: InteriorPillLabelSpec[];
}

const DEFAULT_KF: SolverTrajectoryKeyframe = {
  step_index: 0,
  event_kind: 'search_start',
  wall_time_sec: 0,
  recorded_clock_label: '0.00s',
  worker: 'portfolio',
  incumbent_objective: null,
  best_bound: null,
  gap_abs: null,
  gap_ratio: null,
  schedule_moved: false,
  basin_u: 0,
  basin_v: 0,
  energy_level: 0.85,
  caption: 'Portfolio search initialized.',
};

const METRIC_FMT = new Intl.NumberFormat('en-US', { maximumFractionDigits: 2 });

export function formatSolverMetric(val: number | null | undefined): string {
  if (typeof val !== 'number' || !Number.isFinite(val)) return 'n/a';
  return METRIC_FMT.format(val);
}

export function formatWorkerContributionLabel(w: SolverWorkerSample): string {
  const parts: string[] = [];
  if ((w.incumbents_found ?? 0) > 0) parts.push(`${w.incumbents_found} best`);
  if ((w.bound_tightenings ?? 0) > 0) {
    parts.push(`${w.bound_tightenings} ${w.bound_tightenings === 1 ? 'bound' : 'bounds'}`);
  }
  if (parts.length === 0) parts.push(w.role || 'standby');
  return `${w.worker} · ${parts.join(' · ')}`;
}

export function computeSolverReplayDelayMs(
  keyframes: ReadonlyArray<Pick<SolverTrajectoryKeyframe, 'wall_time_sec'>>,
  currentStep: number,
  speed: SolverReplaySpeed = 0.25,
): number {
  const safeSpeed = speed === 0.1 || speed === 0.25 || speed === 1 ? speed : 0.25;
  if (keyframes.length <= 1) return Math.round(900 / safeSpeed);
  const cur = Math.max(0, Math.min(keyframes.length - 1, Math.trunc(currentStep)));
  const next = (cur + 1) % keyframes.length;
  const rawDeltaMs =
    next > cur
      ? Math.max(0, ((keyframes[next]?.wall_time_sec ?? 0) - (keyframes[cur]?.wall_time_sec ?? 0)) * 1000)
      : 600;
  const clampedBaseMs = Math.max(180, Math.min(2200, rawDeltaMs));
  return Math.round(clampedBaseMs / safeSpeed);
}

function heatColorHex(heat: number): string {
  const h = Math.max(0, Math.min(1, heat));
  if (h >= 0.72) return '#f43f5e';
  if (h >= 0.42) return '#f59e0b';
  return '#34d399';
}

function keyframePos3D(
  k: SolverTrajectoryKeyframe,
  ax: number,
  ay: number,
  az: number,
): [number, number, number] {
  return [
    Number((ax + k.basin_u * 8.5).toFixed(4)),
    Number((ay + k.energy_level * 6.5 + 1.2).toFixed(4)),
    Number((az + k.basin_v * 8.5).toFixed(4)),
  ];
}

export function computeInteriorKeyframeState(
  telemetry: SolverInteriorTelemetry,
  requestedStep: number,
  anchorCenter: readonly [number, number, number] = [0, 8, 12],
): ComputedInteriorState {
  const kfs = telemetry.keyframes ?? [];
  const totalSteps = Math.max(1, kfs.length);
  const stepIndex = kfs.length > 0 ? Math.max(0, Math.min(kfs.length - 1, Math.trunc(requestedStep))) : 0;
  const keyframe = kfs[stepIndex] ?? DEFAULT_KF;
  const [ax, ay, az] = anchorCenter;

  let maxGap = 0;
  for (const kf of kfs) {
    if (typeof kf.gap_abs === 'number' && kf.gap_abs > maxGap) maxGap = kf.gap_abs;
  }
  const boundSide: 'ceiling' | 'floor' =
    telemetry.optimization_direction === 'minimize' ? 'floor' : 'ceiling';

  let runningBestPos: [number, number, number] = keyframePos3D(kfs[0] ?? DEFAULT_KF, ax, ay, az);
  let bestOwnerWorker = keyframe.worker;
  let bestClockLabel = keyframe.recorded_clock_label;
  const waypoints: InteriorWaypointVisual[] = [];
  let minBoundY = Infinity;
  let maxBoundY = -Infinity;
  let activeBoundY = runningBestPos[1];
  let activeBestPos: [number, number, number] = runningBestPos;

  for (let i = 0; i < kfs.length; i += 1) {
    const k = kfs[i];
    if (i === 0 || k.schedule_moved) {
      runningBestPos = keyframePos3D(k, ax, ay, az);
    }
    const g = typeof k.gap_abs === 'number' ? Math.max(0, k.gap_abs) : 0;
    const nGap = maxGap > 0 ? Math.max(0, Math.min(1, g / maxGap)) : (k.event_kind === 'optimal_proof' ? 0 : 0.45);
    const closed = k.event_kind === 'optimal_proof' || (typeof k.gap_abs === 'number' && k.gap_abs <= 1e-9);
    const off = closed ? 0 : nGap * 6.8;
    const by = Number((boundSide === 'ceiling' ? runningBestPos[1] + off : runningBestPos[1] - off).toFixed(4));
    minBoundY = Math.min(minBoundY, by, runningBestPos[1]);
    maxBoundY = Math.max(maxBoundY, by, runningBestPos[1]);
    if (i <= stepIndex && (k.schedule_moved || (k.event_kind === 'incumbent' && k.incumbent_objective != null))) {
      bestOwnerWorker = k.worker;
      bestClockLabel = k.recorded_clock_label;
    }
    if (i === stepIndex) {
      activeBestPos = [...runningBestPos];
      activeBoundY = by;
    }
    waypoints.push({
      stepIndex: i,
      keyframe: k,
      position: [...runningBestPos],
      isImprovement: k.schedule_moved || k.event_kind === 'incumbent',
      reached: i <= stepIndex,
      active: i === stepIndex,
      label: `#${i + 1} ${k.worker} @ ${k.recorded_clock_label}`,
    });
  }
  if (!Number.isFinite(minBoundY)) {
    minBoundY = activeBestPos[1] - (boundSide === 'floor' ? 3.1 : 0);
    maxBoundY = activeBestPos[1] + (boundSide === 'ceiling' ? 3.1 : 0);
    activeBoundY = boundSide === 'ceiling' ? activeBestPos[1] + 3.06 : activeBestPos[1] - 3.06;
  }

  const trail = kfs.slice(0, stepIndex + 1);
  const isGapClosed =
    keyframe.event_kind === 'optimal_proof' ||
    (typeof keyframe.gap_abs === 'number' && keyframe.gap_abs <= 1e-9);
  const stationaryTag = !keyframe.schedule_moved && keyframe.event_kind !== 'search_start' ? ' · STATIONARY' : '';
  const bestLabel =
    keyframe.incumbent_objective != null
      ? `Best: ${formatSolverMetric(keyframe.incumbent_objective)} · ${bestOwnerWorker} @ ${bestClockLabel}${stationaryTag}`
      : `Best: pending · ${keyframe.worker} @ ${keyframe.recorded_clock_label}`;
  const gapStr = typeof keyframe.gap_abs === 'number' ? formatSolverMetric(keyframe.gap_abs) : '—';
  const boundStr = formatSolverMetric(keyframe.best_bound);
  const boundLabel = isGapClosed
    ? 'OPTIMAL PROVED · Gap: 0'
    : boundSide === 'ceiling'
      ? `Max Ceiling: ${boundStr} · Gap: ${gapStr}`
      : `Min Floor: ${boundStr} · Gap: ${gapStr}`;

  const workerList: SolverWorkerSample[] = telemetry.workers ?? [];
  const workers: InteriorWorkerVisual[] = workerList.map((w, idx) => {
    const theta = (idx / Math.max(1, workerList.length)) * Math.PI * 2;
    return {
      worker: w.worker,
      role: w.role ?? 'portfolio',
      label: formatWorkerContributionLabel(w),
      position: [ax + Math.cos(theta) * 12.6, ay + 2.4, az + Math.sin(theta) * 12.6],
      shareRatio: w.share_ratio ?? 0,
      active: w.worker === keyframe.worker,
    };
  });

  const isStockLog = telemetry.telemetry_tier === 'stock_log';
  const anyKfBricks = kfs.some((k) => (k.bricks?.length ?? 0) > 0);
  let rawBricks: SolverBrickEnergySample[] = [];
  if (!isStockLog) {
    if ((keyframe.bricks?.length ?? 0) > 0) {
      rawBricks = keyframe.bricks ?? [];
    } else if (anyKfBricks) {
      for (let j = stepIndex; j >= 0; j -= 1) {
        if ((kfs[j]?.bricks?.length ?? 0) > 0) {
          rawBricks = kfs[j].bricks ?? [];
          break;
        }
      }
    } else {
      rawBricks = telemetry.bricks ?? [];
    }
  }

  const brickList = rawBricks.slice(0, 12);
  const brickMap = new Map<string, [number, number, number]>();
  const bricks: InteriorBrickVisual[] = brickList.map((b, idx) => {
    const denom = Math.max(1, brickList.length - 1);
    const angle = brickList.length === 1 ? 3.25 : 2.2 + (idx / denom) * 2.15;
    const ringR = 6.4 + (idx % 2) * 2.0;
    const height = 0.8 + (b.normalized_heat ?? 0.25) * 4.5;
    const pos: [number, number, number] = [
      ax + Math.cos(angle) * ringR,
      ay + height * 0.5,
      az + Math.sin(angle) * ringR,
    ];
    brickMap.set(b.brick_id, [pos[0], ay + height + 0.4, pos[2]]);
    const dStr =
      typeof b.delta_energy === 'number' && Math.abs(b.delta_energy) > 1e-9
        ? ` (Δ${b.delta_energy > 0 ? '+' : ''}${formatSolverMetric(b.delta_energy)})`
        : ` (E=${formatSolverMetric(b.energy)})`;
    return {
      sample: b,
      label: `${b.label}${dStr}`,
      position: pos,
      height,
      colorHex: heatColorHex(b.normalized_heat ?? 0.2),
    };
  });

  const anyKfTransfers = kfs.some((k) => (k.frustration_transfers?.length ?? 0) > 0);
  let rawTransfers: SolverFrustrationTransfer[] = [];
  if (!isStockLog) {
    if ((keyframe.frustration_transfers?.length ?? 0) > 0) {
      rawTransfers = keyframe.frustration_transfers ?? [];
    } else if (anyKfTransfers) {
      for (let j = stepIndex; j >= 0; j -= 1) {
        if ((kfs[j]?.frustration_transfers?.length ?? 0) > 0) {
          rawTransfers = kfs[j].frustration_transfers ?? [];
          break;
        }
      }
    } else {
      rawTransfers = telemetry.frustration_transfers ?? [];
    }
  }

  const transfers: InteriorTransferVisual[] = [];
  for (const xf of rawTransfers) {
    const fromPos = brickMap.get(xf.from_brick_id);
    const toPos = brickMap.get(xf.to_brick_id);
    if (fromPos && toPos) {
      const fStr = `${xf.delta_from > 0 ? '+' : ''}${formatSolverMetric(xf.delta_from)}`;
      const tStr = `${xf.delta_to > 0 ? '+' : ''}${formatSolverMetric(xf.delta_to)}`;
      transfers.push({
        transfer: xf,
        label: `Tradeoff: ${fStr} → ${tStr}`,
        from: fromPos,
        to: toPos,
      });
    }
  }

  const changedChoices = isStockLog ? [] : (keyframe.changed_choices ?? []).slice(0, 24);
  const forcedRipples = isStockLog ? [] : (keyframe.forced_ripples ?? []).slice(0, 24);
  const choiceRippleNodes: InteriorChoiceRippleNode[] = [];
  const choicePositions: Array<[number, number, number]> = [];
  const ripplePositions: Array<[number, number, number]> = [];
  const maxChoices = changedChoices.slice(0, 3);
  const maxRipples = forcedRipples.slice(0, 3);

  maxChoices.forEach((text, i) => {
    const frac = maxChoices.length <= 1 ? 0.5 : i / (maxChoices.length - 1);
    const angle = -0.62 + frac * 1.24;
    const pos: [number, number, number] = [ax + Math.cos(angle) * 5.6, ay + 2.1 + i * 1.4, az + Math.sin(angle) * 5.6];
    choicePositions.push(pos);
    choiceRippleNodes.push({ kind: 'choice', text, label: `Choice Δ: ${text}`, position: pos });
  });
  maxRipples.forEach((text, j) => {
    const frac = maxRipples.length <= 1 ? 0.5 : j / (maxRipples.length - 1);
    const angle = -0.62 + frac * 1.24;
    const pos: [number, number, number] = [ax + Math.cos(angle) * 10.4, ay + 3.0 + j * 1.6, az + Math.sin(angle) * 10.4];
    ripplePositions.push(pos);
    choiceRippleNodes.push({ kind: 'ripple', text, label: `Forced Ripple: ${text}`, position: pos });
  });

  const choiceRippleArrows: InteriorChoiceRippleArrow[] = [];
  if (choicePositions.length > 0 && ripplePositions.length > 0) {
    ripplePositions.forEach((rPos, j) => {
      const src = choicePositions[Math.min(j, choicePositions.length - 1)];
      choiceRippleArrows.push({ from: src, to: rPos });
    });
  } else if (choicePositions.length > 0) {
    choicePositions.forEach((cPos) => choiceRippleArrows.push({ from: activeBestPos, to: cPos }));
  } else if (ripplePositions.length > 0) {
    ripplePositions.forEach((rPos) => choiceRippleArrows.push({ from: activeBestPos, to: rPos }));
  }

  const contributingWorkers = workers.filter((_, i) => {
    const raw = workerList[i];
    return workers[i].active || (raw?.incumbents_found ?? 0) > 0 || (raw?.bound_tightenings ?? 0) > 0;
  });
  const labeledWorkers = (contributingWorkers.length > 0 ? contributingWorkers : workers).slice(0, 6);
  const labeledBricks = bricks.slice(0, 5);

  const boundAccentHex = isGapClosed ? '#34d399' : boundSide === 'ceiling' ? '#f59e0b' : '#06b6d4';
  const labels: InteriorPillLabelSpec[] = [
    {
      role: 'best',
      text: bestLabel,
      position: [activeBestPos[0] - 1.5, activeBestPos[1] + 2.4, activeBestPos[2]],
      accentHex: isGapClosed ? '#34d399' : '#10b981',
      emphasis: true,
    },
    {
      role: 'bound',
      text: boundLabel,
      position: [ax + 7.2, activeBoundY + (boundSide === 'floor' && !isGapClosed ? -2.2 : 2.2), az + 7.2],
      accentHex: boundAccentHex,
      emphasis: true,
    },
    ...labeledWorkers.map((w, idx) => ({
      role: 'worker' as const,
      text: w.label,
      position: [w.position[0], w.position[1] + 1.8 + (idx % 2) * 2.2, w.position[2]] as [number, number, number],
      accentHex: w.active ? '#facc15' : '#64748b',
      emphasis: w.active,
    })),
    ...labeledBricks.map((b, idx) => ({
      role: 'brick' as const,
      text: b.label,
      position: [b.position[0], ay + b.height + 1.6 + (idx % 2) * 2.0, b.position[2]] as [number, number, number],
      accentHex: b.colorHex,
    })),
    ...transfers.slice(0, 2).map((xf, idx) => ({
      role: 'transfer' as const,
      text: xf.label,
      position: [
        (xf.from[0] + xf.to[0]) * 0.5,
        Math.max(xf.from[1], xf.to[1]) + 3.4 + idx * 2.1,
        (xf.from[2] + xf.to[2]) * 0.5,
      ] as [number, number, number],
      accentHex: '#f43f5e',
    })),
    ...choiceRippleNodes.map((cr, idx) => ({
      role: cr.kind,
      text: cr.label,
      position: [cr.position[0], cr.position[1] + 1.45 + (idx % 2) * 1.4, cr.position[2]] as [number, number, number],
      accentHex: cr.kind === 'choice' ? '#38bdf8' : '#f59e0b',
    })),
  ];

  const hasTier2Details =
    !isStockLog &&
    (bricks.length > 0 || transfers.length > 0 || changedChoices.length > 0 || forcedRipples.length > 0);

  return {
    stepIndex,
    totalSteps,
    keyframe,
    trail,
    waypoints,
    bestPosition3D: activeBestPos,
    bestOwnerWorker,
    bestClockLabel,
    bestLabel,
    boundSide,
    boundElevationY: activeBoundY,
    minBoundElevationY: minBoundY,
    maxBoundElevationY: maxBoundY,
    isGapClosed,
    boundLabel,
    workers,
    bricks,
    transfers,
    choiceRippleNodes,
    choiceRippleArrows,
    changedChoices,
    forcedRipples,
    hasTier2Details,
    labels,
  };
}

function darkenForLight(hex: string): string {
  const low = hex.toLowerCase();
  if (low === '#facc15') return '#b45309';
  if (low === '#34d399' || low === '#10b981') return '#047857';
  if (low === '#38bdf8' || low === '#06b6d4') return '#0369a1';
  if (low === '#f59e0b') return '#b45309';
  if (low === '#f43f5e') return '#be123c';
  if (low === '#64748b') return '#475569';
  return hex;
}

export function createInteriorPillSprite(opts: {
  text: string;
  accentHex: string;
  polarity?: 'dark' | 'light';
  emphasis?: boolean;
  compact?: boolean;
}): THREE.Sprite | null {
  if (typeof document === 'undefined') return null;
  const canvas = document.createElement('canvas');
  const measureCtx = canvas.getContext('2d');
  if (!measureCtx) return null;
  const isLight = opts.polarity === 'light';
  const clipped = opts.text.length > 42 ? `${opts.text.slice(0, 39)}...` : opts.text;
  const dpr = 2;
  const fontPx = opts.compact ? 16 : opts.emphasis ? 20 : 18;
  const fontSpec = `${opts.emphasis ? '700' : '600'} ${fontPx}px ui-monospace, SFMono-Regular, Menlo, monospace`;
  measureCtx.font = fontSpec;
  const textWidth = measureCtx.measureText(clipped).width;
  const minW = opts.compact ? 64 : 118;
  const logicalW = Math.max(minW, Math.min(540, Math.ceil(textWidth + 30)));
  const logicalH = opts.compact ? 32 : opts.emphasis ? 44 : 38;
  canvas.width = logicalW * dpr;
  canvas.height = logicalH * dpr;
  const ctx = canvas.getContext('2d');
  if (!ctx) return null;
  ctx.scale(dpr, dpr);
  ctx.clearRect(0, 0, logicalW, logicalH);
  const stroke = isLight ? darkenForLight(opts.accentHex) : opts.accentHex;
  ctx.fillStyle = isLight ? 'rgba(255, 255, 255, 0.96)' : opts.emphasis ? 'rgba(15, 23, 42, 0.96)' : 'rgba(15, 23, 42, 0.92)';
  ctx.strokeStyle = stroke;
  ctx.lineWidth = opts.emphasis ? 2.6 : 2.0;
  ctx.beginPath();
  ctx.roundRect(2, 2, logicalW - 4, logicalH - 4, 9);
  ctx.fill();
  ctx.stroke();
  ctx.font = fontSpec;
  ctx.fillStyle = isLight ? '#0f172a' : '#f8fafc';
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  ctx.fillText(clipped, logicalW / 2, logicalH / 2 + 0.5);
  const texture = new THREE.CanvasTexture(canvas);
  texture.minFilter = THREE.LinearFilter;
  texture.magFilter = THREE.LinearFilter;
  texture.generateMipmaps = false;
  texture.needsUpdate = true;
  const mat = new THREE.SpriteMaterial({ map: texture, transparent: true, depthWrite: false });
  const sprite = new THREE.Sprite(mat);
  sprite.renderOrder = opts.emphasis ? 12 : 10;
  const worldPerPx = opts.compact ? 0.044 : 0.056;
  sprite.scale.set(logicalW * worldPerPx, logicalH * worldPerPx, 1);
  return sprite;
}

function addCurvedTube(
  group: THREE.Group,
  pts: ReadonlyArray<[number, number, number]>,
  radius: number,
  colorHex: number,
  opacity: number,
  coneTip?: boolean,
) {
  if (pts.length < 2) return;
  const vecs = pts.map((p) => new THREE.Vector3(...p));
  const curve = new THREE.CatmullRomCurve3(vecs);
  const geo = new THREE.TubeGeometry(curve, Math.max(10, pts.length * 6), radius, 6, false);
  group.add(new THREE.Mesh(geo, new THREE.MeshBasicMaterial({ color: colorHex, transparent: opacity < 1, opacity })));
  if (coneTip && vecs.length >= 2) {
    const end = vecs[vecs.length - 1];
    const prev = vecs[vecs.length - 2];
    const dir = end.clone().sub(prev).normalize();
    const cone = new THREE.Mesh(
      new THREE.ConeGeometry(radius * 3.1, radius * 7.0, 8),
      new THREE.MeshBasicMaterial({ color: colorHex }),
    );
    cone.position.copy(end);
    cone.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), dir);
    group.add(cone);
  }
}

export function renderSolverInteriorInGroup(
  contentGroup: THREE.Group,
  telemetry: SolverInteriorTelemetry,
  stepIndex: number,
  anchorCenter: readonly [number, number, number],
  prefersReducedMotion = false,
  polarity: 'dark' | 'light' = 'dark',
  pickables?: THREE.Object3D[],
): ComputedInteriorState {
  const computed = computeInteriorKeyframeState(telemetry, stepIndex, anchorCenter);
  const [ax, ay, az] = anchorCenter;
  const isLight = polarity === 'light';

  for (const ringIdx of [1, 2, 3, 4]) {
    const r = ringIdx * 2.7;
    const pts: THREE.Vector3[] = [];
    const ringY = ay + ringIdx * ringIdx * 0.42;
    for (let s = 0; s <= 36; s += 1) {
      const a = (s / 36) * Math.PI * 2;
      pts.push(new THREE.Vector3(ax + Math.cos(a) * r, ringY, az + Math.sin(a) * r));
    }
    contentGroup.add(
      new THREE.Line(
        new THREE.BufferGeometry().setFromPoints(pts),
        new THREE.LineBasicMaterial({ color: isLight ? 0x0284c7 : 0x38bdf8, transparent: true, opacity: isLight ? 0.45 : 0.34 }),
      ),
    );
  }

  const trailPts = computed.waypoints.slice(0, computed.stepIndex + 1).map((w) => w.position);
  if (trailPts.length >= 2) {
    addCurvedTube(contentGroup, trailPts, 0.075, isLight ? 0x0d9488 : 0x2dd4bf, 0.9);
  }

  // Distinct clickable waypoint markers along the trajectory
  const seenWpPos = new Map<string, InteriorWaypointVisual>();
  for (const wp of computed.waypoints) {
    const key = wp.position.map((v) => v.toFixed(2)).join(',');
    const prev = seenWpPos.get(key);
    if (!prev || wp.active || (wp.isImprovement && !prev.active)) {
      seenWpPos.set(key, wp);
    }
  }
  let wpLabeledCount = 0;
  for (const wp of seenWpPos.values()) {
    const isCurrentBest = wp.position.every((v, i) => Math.abs(v - computed.bestPosition3D[i]) < 0.02);
    if (isCurrentBest) continue;
    const wpMesh = new THREE.Mesh(
      new THREE.SphereGeometry(wp.active ? 0.36 : 0.26, 12, 12),
      new THREE.MeshBasicMaterial({
        color: wp.active ? 0xfacc15 : wp.reached ? (isLight ? 0x0d9488 : 0x2dd4bf) : 0x64748b,
      }),
    );
    wpMesh.position.set(...wp.position);
    wpMesh.userData = { solverStepIndex: wp.stepIndex };
    contentGroup.add(wpMesh);
    pickables?.push(wpMesh);
    const distToBest = Math.hypot(
      wp.position[0] - computed.bestPosition3D[0],
      wp.position[1] - computed.bestPosition3D[1],
      wp.position[2] - computed.bestPosition3D[2],
    );
    if ((wp.isImprovement || wp.active) && distToBest > 2.2 && wpLabeledCount < 6) {
      wpLabeledCount += 1;
      const wpSprite = createInteriorPillSprite({
        text: `#${wp.stepIndex + 1}`,
        accentHex: wp.reached ? '#2dd4bf' : '#64748b',
        polarity,
        compact: true,
      });
      if (wpSprite) {
        wpSprite.position.set(wp.position[0], wp.position[1] - 1.15, wp.position[2]);
        contentGroup.add(wpSprite);
      }
    }
  }

  // Best schedule beacon (strictly stationary when schedule_moved === false)
  const beaconColor = computed.isGapClosed ? (isLight ? 0x059669 : 0x34d399) : (isLight ? 0x047857 : 0x10b981);
  const beaconMesh = new THREE.Mesh(
    new THREE.SphereGeometry(0.64, 18, 18),
    new THREE.MeshBasicMaterial({ color: beaconColor }),
  );
  beaconMesh.position.set(...computed.bestPosition3D);
  beaconMesh.userData = { solverStepIndex: computed.stepIndex };
  contentGroup.add(beaconMesh);
  pickables?.push(beaconMesh);

  // Opposite-side bound proof slab + crisp edge border
  const slabColor = computed.isGapClosed
    ? (isLight ? 0x059669 : 0x34d399)
    : computed.boundSide === 'ceiling'
      ? (isLight ? 0xd97706 : 0xf59e0b)
      : (isLight ? 0x0284c7 : 0x06b6d4);
  const slabGeo = new THREE.PlaneGeometry(17.5, 17.5);
  const slabMesh = new THREE.Mesh(
    slabGeo,
    new THREE.MeshBasicMaterial({ color: slabColor, transparent: true, opacity: computed.isGapClosed ? 0.22 : 0.14, side: THREE.DoubleSide }),
  );
  slabMesh.rotation.x = Math.PI / 2;
  slabMesh.position.set(ax, computed.boundElevationY, az);
  contentGroup.add(slabMesh);
  const slabEdges = new THREE.LineSegments(
    new THREE.EdgesGeometry(slabGeo),
    new THREE.LineBasicMaterial({ color: slabColor, transparent: true, opacity: 0.85 }),
  );
  slabEdges.rotation.x = Math.PI / 2;
  slabEdges.position.set(ax, computed.boundElevationY, az);
  contentGroup.add(slabEdges);

  if (!computed.isGapClosed) {
    addCurvedTube(
      contentGroup,
      [computed.bestPosition3D, [computed.bestPosition3D[0], computed.boundElevationY, computed.bestPosition3D[2]]],
      0.06,
      slabColor,
      0.92,
    );
  }

  for (const brick of computed.bricks) {
    const colMesh = new THREE.Mesh(
      new THREE.BoxGeometry(0.75, brick.height, 0.75),
      new THREE.MeshBasicMaterial({
        color: new THREE.Color(brick.colorHex),
        transparent: true,
        opacity: prefersReducedMotion ? 0.88 : 0.78,
      }),
    );
    colMesh.position.set(...brick.position);
    if (brick.sample.node_id) {
      colMesh.userData = { atlasNodeId: brick.sample.node_id };
      pickables?.push(colMesh);
    }
    contentGroup.add(colMesh);
  }

  for (const xf of computed.transfers) {
    const mid: [number, number, number] = [
      (xf.from[0] + xf.to[0]) * 0.5,
      Math.max(xf.from[1], xf.to[1]) + 2.1,
      (xf.from[2] + xf.to[2]) * 0.5,
    ];
    addCurvedTube(contentGroup, [xf.from, mid, xf.to], 0.085, isLight ? 0xe11d48 : 0xf43f5e, 0.94, true);
  }

  for (const cr of computed.choiceRippleNodes) {
    const mesh = new THREE.Mesh(
      cr.kind === 'choice' ? new THREE.OctahedronGeometry(0.42, 0) : new THREE.BoxGeometry(0.68, 0.68, 0.68),
      new THREE.MeshBasicMaterial({ color: cr.kind === 'choice' ? (isLight ? 0x0284c7 : 0x38bdf8) : (isLight ? 0xd97706 : 0xf59e0b) }),
    );
    mesh.position.set(...cr.position);
    contentGroup.add(mesh);
  }
  for (const arr of computed.choiceRippleArrows) {
    const mid: [number, number, number] = [
      (arr.from[0] + arr.to[0]) * 0.5,
      Math.max(arr.from[1], arr.to[1]) + 0.95,
      (arr.from[2] + arr.to[2]) * 0.5,
    ];
    addCurvedTube(contentGroup, [arr.from, mid, arr.to], 0.07, isLight ? 0x0284c7 : 0x38bdf8, 0.9, true);
  }

  for (const w of computed.workers) {
    const wMesh = new THREE.Mesh(
      new THREE.SphereGeometry(w.active ? 0.52 : 0.3, 12, 12),
      new THREE.MeshBasicMaterial({ color: w.active ? (isLight ? 0xd97706 : 0xfacc15) : 0x64748b }),
    );
    wMesh.position.set(...w.position);
    contentGroup.add(wMesh);
    if (w.active) {
      const mid: [number, number, number] = [
        (w.position[0] + computed.bestPosition3D[0]) * 0.5,
        Math.max(w.position[1], computed.bestPosition3D[1]) + 2.4,
        (w.position[2] + computed.bestPosition3D[2]) * 0.5,
      ];
      addCurvedTube(contentGroup, [w.position, mid, computed.bestPosition3D], 0.09, isLight ? 0xd97706 : 0xfacc15, 0.92, true);
    }
  }

  for (const lbl of computed.labels) {
    const sprite = createInteriorPillSprite({
      text: lbl.text,
      accentHex: lbl.accentHex,
      polarity,
      emphasis: lbl.emphasis,
    });
    if (sprite) {
      sprite.position.set(...lbl.position);
      contentGroup.add(sprite);
    }
  }

  return computed;
}
