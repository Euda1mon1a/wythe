import * as THREE from 'three';
import type {
  SolverBrickEnergySample,
  SolverFrustrationTransfer,
  SolverInteriorTelemetry,
  SolverTrajectoryKeyframe,
  SolverWorkerSample,
} from '@/api/atlas';

export interface InteriorWorkerVisual {
  worker: string;
  role: string;
  position: [number, number, number];
  shareRatio: number;
  active: boolean;
}

export interface InteriorBrickVisual {
  sample: SolverBrickEnergySample;
  position: [number, number, number];
  height: number;
  colorHex: string;
}

export interface InteriorTransferVisual {
  transfer: SolverFrustrationTransfer;
  from: [number, number, number];
  to: [number, number, number];
}

export interface ComputedInteriorState {
  stepIndex: number;
  totalSteps: number;
  keyframe: SolverTrajectoryKeyframe;
  trail: SolverTrajectoryKeyframe[];
  bestPosition3D: [number, number, number];
  boundSide: 'ceiling' | 'floor';
  boundElevationY: number;
  isGapClosed: boolean;
  workers: InteriorWorkerVisual[];
  bricks: InteriorBrickVisual[];
  transfers: InteriorTransferVisual[];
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

function heatColorHex(heat: number): string {
  const h = Math.max(0, Math.min(1, heat));
  if (h >= 0.72) return '#f43f5e';
  if (h >= 0.42) return '#f59e0b';
  return '#34d399';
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
  const trail = kfs.slice(0, stepIndex + 1);

  const [ax, ay, az] = anchorCenter;
  // Best schedule stays strictly stationary whenever `basin_u/v/energy_level` do not change (e.g. #Bound events).
  const bestX = ax + keyframe.basin_u * 8.5;
  const bestY = ay + keyframe.energy_level * 6.5 + 1.2;
  const bestZ = az + keyframe.basin_v * 8.5;
  const bestPosition3D: [number, number, number] = [
    Number(bestX.toFixed(4)),
    Number(bestY.toFixed(4)),
    Number(bestZ.toFixed(4)),
  ];

  let maxGap = 0;
  for (const kf of kfs) {
    if (typeof kf.gap_abs === 'number' && kf.gap_abs > maxGap) {
      maxGap = kf.gap_abs;
    }
  }
  const curGap = typeof keyframe.gap_abs === 'number' ? Math.max(0, keyframe.gap_abs) : 0;
  const normGap = maxGap > 0 ? Math.max(0, Math.min(1, curGap / maxGap)) : (keyframe.event_kind === 'optimal_proof' ? 0 : 0.45);
  const boundSide: 'ceiling' | 'floor' =
    telemetry.optimization_direction === 'minimize' ? 'floor' : 'ceiling';
  const offset = normGap * 6.8;
  const boundElevationY = Number(
    (boundSide === 'ceiling' ? bestY + offset : bestY - offset).toFixed(4),
  );
  const isGapClosed =
    keyframe.event_kind === 'optimal_proof' ||
    (typeof keyframe.gap_abs === 'number' && keyframe.gap_abs <= 1e-9);

  const workerList: SolverWorkerSample[] = telemetry.workers ?? [];
  const workers: InteriorWorkerVisual[] = workerList.map((w, idx) => {
    const theta = (idx / Math.max(1, workerList.length)) * Math.PI * 2;
    return {
      worker: w.worker,
      role: w.role ?? 'portfolio',
      position: [ax + Math.cos(theta) * 12.2, ay + 2.4, az + Math.sin(theta) * 12.2],
      shareRatio: w.share_ratio ?? 0,
      active: w.worker === keyframe.worker,
    };
  });

  const brickList = (telemetry.bricks ?? []).slice(0, 24);
  const brickMap = new Map<string, [number, number, number]>();
  const bricks: InteriorBrickVisual[] = brickList.map((b, idx) => {
    const angle = (idx / Math.max(1, brickList.length)) * Math.PI * 2;
    const ringR = 4.2 + (idx % 3) * 2.1;
    const height = 0.8 + (b.normalized_heat ?? 0.25) * 4.8;
    const pos: [number, number, number] = [
      ax + Math.cos(angle) * ringR,
      ay + height * 0.5,
      az + Math.sin(angle) * ringR,
    ];
    brickMap.set(b.brick_id, [pos[0], ay + height + 0.4, pos[2]]);
    return {
      sample: b,
      position: pos,
      height,
      colorHex: heatColorHex(b.normalized_heat ?? 0.2),
    };
  });

  const transfers: InteriorTransferVisual[] = [];
  for (const xf of telemetry.frustration_transfers ?? []) {
    const fromPos = brickMap.get(xf.from_brick_id);
    const toPos = brickMap.get(xf.to_brick_id);
    if (fromPos && toPos) {
      transfers.push({ transfer: xf, from: fromPos, to: toPos });
    }
  }

  return {
    stepIndex,
    totalSteps,
    keyframe,
    trail,
    bestPosition3D,
    boundSide,
    boundElevationY,
    isGapClosed,
    workers,
    bricks,
    transfers,
  };
}

export function renderSolverInteriorInGroup(
  contentGroup: THREE.Group,
  telemetry: SolverInteriorTelemetry,
  stepIndex: number,
  anchorCenter: readonly [number, number, number],
  prefersReducedMotion = false,
): ComputedInteriorState {
  const computed = computeInteriorKeyframeState(telemetry, stepIndex, anchorCenter);
  const [ax, ay, az] = anchorCenter;

  // 1. Parabolic Hopfield energy basin wireframe rings
  for (const ringIdx of [1, 2, 3, 4]) {
    const r = ringIdx * 2.7;
    const pts: THREE.Vector3[] = [];
    const segs = 36;
    const ringY = ay + (ringIdx * ringIdx) * 0.42;
    for (let s = 0; s <= segs; s += 1) {
      const a = (s / segs) * Math.PI * 2;
      pts.push(new THREE.Vector3(ax + Math.cos(a) * r, ringY, az + Math.sin(a) * r));
    }
    const geo = new THREE.BufferGeometry().setFromPoints(pts);
    const mat = new THREE.LineBasicMaterial({
      color: 0x38bdf8,
      transparent: true,
      opacity: 0.34,
    });
    contentGroup.add(new THREE.Line(geo, mat));
  }

  // 2. Trajectory trail across incumbent moves
  if (computed.trail.length >= 2) {
    const trailPts = computed.trail.map(
      (k) => new THREE.Vector3(ax + k.basin_u * 8.5, ay + k.energy_level * 6.5 + 1.2, az + k.basin_v * 8.5),
    );
    const trailGeo = new THREE.BufferGeometry().setFromPoints(trailPts);
    contentGroup.add(
      new THREE.Line(
        trailGeo,
        new THREE.LineBasicMaterial({ color: 0x2dd4bf, transparent: true, opacity: 0.85 }),
      ),
    );
  }

  // 3. Best schedule beacon (strictly stationary on pure bound tightenings)
  const beaconMesh = new THREE.Mesh(
    new THREE.SphereGeometry(0.62, 16, 16),
    new THREE.MeshBasicMaterial({
      color: computed.isGapClosed ? 0x34d399 : 0x10b981,
    }),
  );
  beaconMesh.position.set(...computed.bestPosition3D);
  contentGroup.add(beaconMesh);

  // 4. Opposite-side bound proof slab (descends from ceiling on maximize, rises from floor on minimize)
  const slabColor = computed.isGapClosed
    ? 0x34d399
    : computed.boundSide === 'ceiling'
      ? 0xf59e0b
      : 0x06b6d4;
  const slabMesh = new THREE.Mesh(
    new THREE.PlaneGeometry(17.5, 17.5),
    new THREE.MeshBasicMaterial({
      color: slabColor,
      transparent: true,
      opacity: computed.isGapClosed ? 0.24 : 0.16,
      side: THREE.DoubleSide,
    }),
  );
  slabMesh.rotation.x = Math.PI / 2;
  slabMesh.position.set(ax, computed.boundElevationY, az);
  contentGroup.add(slabMesh);

  // Gap connector line between best schedule and active bound slab
  if (!computed.isGapClosed) {
    const gapGeo = new THREE.BufferGeometry().setFromPoints([
      new THREE.Vector3(...computed.bestPosition3D),
      new THREE.Vector3(computed.bestPosition3D[0], computed.boundElevationY, computed.bestPosition3D[2]),
    ]);
    contentGroup.add(
      new THREE.Line(gapGeo, new THREE.LineBasicMaterial({ color: slabColor, transparent: true, opacity: 0.9 })),
    );
  }

  // 5. Constraint bricks (energy heat height)
  for (const brick of computed.bricks) {
    const colGeo = new THREE.BoxGeometry(0.7, brick.height, 0.7);
    const colMat = new THREE.MeshBasicMaterial({
      color: new THREE.Color(brick.colorHex),
      transparent: true,
      opacity: prefersReducedMotion ? 0.85 : 0.75,
    });
    const colMesh = new THREE.Mesh(colGeo, colMat);
    colMesh.position.set(...brick.position);
    contentGroup.add(colMesh);
  }

  // 6. Frustration transfer beams (dE_A < 0 -> dE_B > 0)
  for (const xf of computed.transfers) {
    const xfGeo = new THREE.BufferGeometry().setFromPoints([
      new THREE.Vector3(...xf.from),
      new THREE.Vector3(
        (xf.from[0] + xf.to[0]) * 0.5,
        Math.max(xf.from[1], xf.to[1]) + 1.8,
        (xf.from[2] + xf.to[2]) * 0.5,
      ),
      new THREE.Vector3(...xf.to),
    ]);
    contentGroup.add(
      new THREE.Line(xfGeo, new THREE.LineBasicMaterial({ color: 0xf43f5e, transparent: true, opacity: 0.92 })),
    );
  }

  // 7. Portfolio worker rim stations
  for (const w of computed.workers) {
    const wMesh = new THREE.Mesh(
      new THREE.SphereGeometry(w.active ? 0.48 : 0.28, 12, 12),
      new THREE.MeshBasicMaterial({ color: w.active ? 0xfacc15 : 0x64748b }),
    );
    wMesh.position.set(...w.position);
    contentGroup.add(wMesh);
    if (w.active) {
      const arcGeo = new THREE.BufferGeometry().setFromPoints([
        new THREE.Vector3(...w.position),
        new THREE.Vector3(...computed.bestPosition3D),
      ]);
      contentGroup.add(
        new THREE.Line(arcGeo, new THREE.LineBasicMaterial({ color: 0xfacc15, transparent: true, opacity: 0.78 })),
      );
    }
  }

  return computed;
}
