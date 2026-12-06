'use client';

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Bot, Copy, Crosshair, Maximize2, Minimize2, Pause, Play, Sparkles, X } from 'lucide-react';
import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import type {
  AtlasEdge,
  AtlasNode,
  BoundaryFinding,
  DiffBlastRadiusReport,
  EndToEndChain,
  FramingPreset,
  SnapshotComparisonReport,
  ZWytheSliceChoice,
} from '@/api/atlas';
import { copyTextToClipboard } from '@/lib/clipboard';
import {
  computeInteriorKeyframeState,
  computeSolverReplayDelayMs,
  formatSolverMetric,
  renderSolverInteriorInGroup,
  type SolverReplaySpeed,
} from '@/lib/solverInterior3D';
import {
  computeCameraTransition,
  solveSemanticCameraFraming,
  solveSolverInteriorCameraFraming,
  type ChronicleTraceMeta,
  type HumanInputInterruptKind,
  type NormalizedTimelineItem,
  type SemanticFramingBeamEndpoint,
} from '@/lib/wytheCameraChoreography';
import { selectSceneGraph, type NeighborhoodHops } from '@/lib/wytheSceneGraph';
import { createBatchedNodes, createBatchedEdges, fitGraphCamera, type SceneRenderNode, type SceneRenderEdge, type SceneRenderStats } from '@/lib/wytheSceneBatches';
import {
  collectContainerEntrypointIds,
  computeLifecycleZProjection,
  computeScenePositions,
  computeTemporalZProjection,
  deriveDomainCluster,
  evaluateEdgeVisual,
  evaluateNodeVisual,
  getEdgeVerificationLegendItems,
  getLensLegendItems,
  SCENE_LAYOUT_DISTANCE_NOTES,
  SCENE_LENS_LABELS,
  type DiffOverlaySet,
  type EdgeFilterMode,
  type SceneLayoutMode,
  type SceneLens,
} from '@/lib/wytheSceneLenses';
import {
  computeGroupSummaries,
} from '@/lib/wytheWorkingSet';
import {
  WYTHE_PRESETS,
  type PolygonRenderMode,
  type WythePaletteColors,
} from '@/lib/wytheTheme';
import {
  buildLiveViewportDigest,
  captureAnnotatedXrayPng,
  captureCompactViewportWebp,
  computeVisualFocusFiducial,
  type LiveViewportDigest,
} from '@/lib/wytheVisionBridge';

interface StratifiedScene3DProps {
  nodes: AtlasNode[];
  edges: AtlasEdge[];
  findings?: BoundaryFinding[];
  observationSource?: string;
  gitDiffReport?: DiffBlastRadiusReport | null;
  snapCompareReport?: SnapshotComparisonReport | null;
  zWytheSlice?: ZWytheSliceChoice;
  activeSlug?: string;
  sourceCommit?: string;
  selectedNodeId: string | null;
  tierFilter: 'all' | 'truth' | 'manipulate' | 'display';
  subkindFilter?: 'all' | AtlasNode['subkind'];
  edgeFilter?: EdgeFilterMode;
  lens?: SceneLens;
  layoutMode?: SceneLayoutMode;
  compactVisible?: boolean;
  flatten2D?: boolean;
  workingSetIds?: Set<string>;
  workingSetActive?: boolean;
  groupBy?: 'none' | 'subkind' | 'cluster';
  zoomStratum?: 1 | 2 | 3;
  collapsedGroups?: Set<string>;
  pinnedPositions?: Record<string, [number, number, number]>;
  diffOverlay?: DiffOverlaySet | null;
  activeTraceChain?: EndToEndChain | null;
  agentCameraRequest?: {
    seq: number;
    preset: FramingPreset;
    focusNodeIds: string[];
    highlightEdgeIds: string[];
    caption: string;
    allowWhenPaused?: boolean;
  } | null;
  agentFocusNodeIds?: ReadonlySet<string>;
  agentHighlightEdgeIds?: ReadonlySet<string>;
  agentFollowMode?: 'following' | 'paused';
  agentLiveFollowing?: boolean;
  agentHaltedReason?: string | null;
  agentCaption?: string;
  agentTimelineItems?: NormalizedTimelineItem[];
  agentTimelineStepIndex?: number;
  agentTimelinePlaying?: boolean;
  agentPermalinkHash?: string;
  chronicleMeta?: ChronicleTraceMeta | null;
  solverInterior?: boolean;
  solverStep?: number;
  hasPendingAgentCommand?: boolean;
  onHumanInputYield?: (reason: HumanInputInterruptKind) => void;
  onToggleAgentFollow?: () => void;
  onRejectPendingAgentCommand?: () => void;
  onStepAgentTimeline?: (step: -1 | 1 | { index: number }) => void;
  onToggleAgentPlay?: () => void;
  onExitAgentTimeline?: () => void;
  onOverviewAgentTimeline?: () => void;
  onToggleSolverInterior?: () => void;
  onStepSolverStep?: (step: -1 | 1 | { index: number }) => void;
  onChangeZWytheSlice?: (slice: ZWytheSliceChoice) => void;
  onlyFlagged: boolean;
  isolateCone?: boolean;
  connectedOnly?: boolean;
  neighborhoodHops?: NeighborhoodHops;
  searchQuery?: string;
  polygonMode?: PolygonRenderMode;
  palette?: WythePaletteColors;
  polarity?: 'dark' | 'light';
  isFullscreen?: boolean;
  stepRequest?: { seq: number; delta: -1 | 1 } | null;
  resetCameraRequest?: number;
  whatsThisRequest?: number;
  onExitTrace?: () => void;
  onToggleFullscreen?: () => void;
  onTogglePolygonMode?: () => void;
  onHoverFocusChange?: (info: {
    hoveredNodeId: string | null;
    district: string | null;
    visualHeadline: string | null;
    cameraPosition: string | null;
    cameraTarget: string | null;
    visibleNodeCount: number;
  }) => void;
  onTriggerWhatsThis?: (payload: {
    snapshotDataUrl: string | null;
    hoveredNodeId: string | null;
    district: string | null;
    visualHeadline: string | null;
  }) => void;
  onLiveViewportDigest?: (digest: LiveViewportDigest) => void;
  onRegisterLiveCapture?: (fn: (() => string | null) | null) => void;
  onOpenAskAi?: () => void;
  onSelectNode: (nodeId: string | null) => void;
  onToggleWorkingSetNode?: (nodeId: string) => void;
  onToggleCollapseGroup?: (groupKey: string) => void;
  onExpandBoundary?: (neighborIds: string[]) => void;
  onTogglePinNode?: (nodeId: string, pos?: [number, number, number]) => void;
  onResetOverview?: () => void;
  onVisibleNodeIdsChange?: (ids: string[]) => void;
}

interface HoverTip {
  nodeId: string;
  x: number;
  y: number;
  label: string;
  tier: string;
  subkind: string;
  status: string;
  cluster: string;
  metrics: string;
}

function disposeGroupContents(group: THREE.Group) {
  const seenGeos = new Set<THREE.BufferGeometry>();
  const seenMats = new Set<THREE.Material>();
  group.traverse((obj) => {
    if (obj instanceof THREE.InstancedMesh) obj.dispose();
    const meshOrLine = obj as THREE.Mesh | THREE.Line;
    if (meshOrLine.geometry && !(obj instanceof THREE.Sprite)) {
      seenGeos.add(meshOrLine.geometry);
    }
    const mat = meshOrLine.material;
    const disposeMat = (m: THREE.Material) => {
      const spriteMat = m as THREE.SpriteMaterial;
      if (spriteMat.map) spriteMat.map.dispose();
      seenMats.add(m);
    };
    if (Array.isArray(mat)) {
      mat.forEach(disposeMat);
    } else if (mat) {
      disposeMat(mat);
    }
  });
  group.clear();
  seenGeos.forEach((g) => g.dispose());
  seenMats.forEach((m) => m.dispose());
}

function createGroupBillboardSprite(label: string, accentHex: string): THREE.Sprite | null {
  if (typeof document === 'undefined') return null;
  const canvas = document.createElement('canvas');
  canvas.width = 384;
  canvas.height = 72;
  const ctx = canvas.getContext('2d');
  if (!ctx) return null;
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = 'rgba(15, 23, 42, 0.88)';
  ctx.strokeStyle = accentHex;
  ctx.lineWidth = 3;
  ctx.beginPath();
  ctx.roundRect(6, 8, canvas.width - 12, canvas.height - 16, 10);
  ctx.fill();
  ctx.stroke();
  ctx.font = 'bold 24px ui-monospace, SFMono-Regular, Menlo, monospace';
  ctx.fillStyle = '#e2e8f0';
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  const clipped = label.length > 26 ? `${label.slice(0, 23)}...` : label;
  ctx.fillText(clipped, canvas.width / 2, canvas.height / 2 + 1);
  const texture = new THREE.CanvasTexture(canvas);
  texture.needsUpdate = true;
  const mat = new THREE.SpriteMaterial({ map: texture, transparent: true, depthWrite: false });
  const sprite = new THREE.Sprite(mat);
  sprite.scale.set(11.5, 2.2, 1);
  return sprite;
}

function createStructuralBeamGroup(
  start: [number, number, number],
  end: [number, number, number],
  radius: number,
  colorHex: number,
  opacity: number,
  collarHex?: number,
): THREE.Group | null {
  const a = new THREE.Vector3(...start);
  const b = new THREE.Vector3(...end);
  const delta = b.clone().sub(a);
  const len = delta.length();
  if (len < 0.05) return null;
  const grp = new THREE.Group();
  const mid = a.clone().addScaledVector(delta, 0.5);
  const cylGeo = new THREE.CylinderGeometry(radius, radius, len, 8, 1);
  const cylMat = new THREE.MeshBasicMaterial({
    color: colorHex,
    transparent: opacity < 1,
    opacity,
  });
  const cyl = new THREE.Mesh(cylGeo, cylMat);
  cyl.position.copy(mid);
  cyl.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), delta.clone().normalize());
  grp.add(cyl);
  if (collarHex !== undefined) {
    const ringGeo = new THREE.TorusGeometry(radius * 2.6, radius * 0.75, 8, 16);
    const ringMat = new THREE.MeshBasicMaterial({ color: collarHex });
    const ring = new THREE.Mesh(ringGeo, ringMat);
    ring.position.copy(mid);
    ring.quaternion.setFromUnitVectors(new THREE.Vector3(0, 0, 1), delta.clone().normalize());
    grp.add(ring);
  }
  return grp;
}

export function StratifiedScene3D({
  nodes,
  edges,
  findings = [],
  observationSource,
  gitDiffReport = null,
  snapCompareReport = null,
  zWytheSlice = 'all',
  activeSlug = 'wythe',
  sourceCommit = '',
  selectedNodeId,
  tierFilter,
  subkindFilter = 'all',
  edgeFilter = 'all',
  lens = 'status',
  layoutMode = 'cluster',
  compactVisible = false,
  flatten2D = false,
  workingSetIds,
  workingSetActive = false,
  groupBy = 'none',
  zoomStratum = 1,
  collapsedGroups,
  pinnedPositions,
  diffOverlay = null,
  activeTraceChain = null,
  agentCameraRequest = null,
  agentFocusNodeIds,
  agentHighlightEdgeIds,
  agentFollowMode = 'following',
  agentLiveFollowing = true,
  agentHaltedReason = null,
  agentCaption = '',
  agentTimelineItems = [],
  agentTimelineStepIndex = 0,
  agentTimelinePlaying = false,
  agentPermalinkHash = '',
  chronicleMeta = null,
  solverInterior = false,
  solverStep = 0,
  hasPendingAgentCommand = false,
  onHumanInputYield,
  onToggleAgentFollow,
  onRejectPendingAgentCommand,
  onStepAgentTimeline,
  onToggleAgentPlay,
  onExitAgentTimeline,
  onOverviewAgentTimeline,
  onToggleSolverInterior,
  onStepSolverStep,
  onChangeZWytheSlice,
  onlyFlagged,
  isolateCone = false,
  connectedOnly = false,
  neighborhoodHops = 0,
  searchQuery = '',
  polygonMode = 'atomic',
  palette,
  polarity = 'dark',
  isFullscreen = false,
  stepRequest = null,
  resetCameraRequest = 0,
  whatsThisRequest = 0,
  onExitTrace,
  onToggleFullscreen,
  onTogglePolygonMode,
  onHoverFocusChange,
  onTriggerWhatsThis,
  onLiveViewportDigest,
  onRegisterLiveCapture,
  onOpenAskAi,
  onSelectNode,
  onToggleWorkingSetNode,
  onToggleCollapseGroup,
  onExpandBoundary,
  onTogglePinNode,
  onResetOverview,
  onVisibleNodeIdsChange,
}: StratifiedScene3DProps) {
  const activePalette = palette ?? WYTHE_PRESETS.stratified[polarity];
  const isLight = polarity === 'light';
  const containerRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const [hoverTip, setHoverTip] = useState<HoverTip | null>(null);
  const [webglUnavailable, setWebglUnavailable] = useState(false);
  const [fitSerial, setFitSerial] = useState(0);
  const [camSettleSeq, setCamSettleSeq] = useState(0);
  const camSettleTimerRef = useRef<number | null>(null);

  // Persistent WebGL refs so node selection / lens switches NEVER recreate camera or OrbitControls
  const sceneRef = useRef<THREE.Scene | null>(null);
  const cameraRef = useRef<THREE.PerspectiveCamera | null>(null);
  const controlsRef = useRef<OrbitControls | null>(null);
  const ambientRef = useRef<THREE.AmbientLight | null>(null);
  const contentGroupRef = useRef<THREE.Group | null>(null);
  const nodeBatchRef = useRef<ReturnType<typeof createBatchedNodes> | null>(null);
  const lodDirtyRef = useRef(true);
  const [renderStats, setRenderStats] = useState<SceneRenderStats>({ total: 0, inFrustum: 0, detailed: 0, overview: 0 });
  const atomicMaterialsRef = useRef<THREE.ShaderMaterial[]>([]);
  const traceWaypointsRef = useRef<THREE.Vector3[]>([]);
  const selectedNodeIdRef = useRef<string | null>(selectedNodeId);
  const onSelectNodeRef = useRef(onSelectNode);
  const onToggleWorkingSetNodeRef = useRef(onToggleWorkingSetNode);
  const onHumanInputYieldRef = useRef(onHumanInputYield);
  const agentFollowModeRef = useRef(agentFollowMode);
  const [copiedPermalink, setCopiedPermalink] = useState(false);
  const [showHudSubsteps, setShowHudSubsteps] = useState(false);
  const [interiorPlaying, setInteriorPlaying] = useState(false);
  const [interiorSpeed, setInteriorSpeed] = useState<SolverReplaySpeed>(0.25);
  const interiorPickablesRef = useRef<THREE.Object3D[]>([]);
  const onStepSolverStepRef = useRef(onStepSolverStep);
  const solverInteriorRef = useRef(solverInterior);

  const activeSolverTelemetry = useMemo(() => {
    if (agentTimelineItems.length === 0) return null;
    const cur =
      agentTimelineItems[Math.min(agentTimelineStepIndex, agentTimelineItems.length - 1)];
    return (
      cur?.solverTelemetry ??
      agentTimelineItems.find((it) => Boolean(it.solverTelemetry))?.solverTelemetry ??
      null
    );
  }, [agentTimelineItems, agentTimelineStepIndex]);

  useEffect(() => {
    if (!solverInterior || !interiorPlaying || !activeSolverTelemetry) return;
    const kfs = activeSolverTelemetry.keyframes ?? [];
    if (kfs.length <= 1) return;
    if (
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches
    ) {
      return;
    }
    const delayMs = computeSolverReplayDelayMs(kfs, solverStep, interiorSpeed);
    const id = window.setTimeout(() => {
      onStepSolverStep?.(1);
    }, delayMs);
    return () => window.clearTimeout(id);
  }, [solverInterior, interiorPlaying, activeSolverTelemetry, solverStep, interiorSpeed, onStepSolverStep]);
  const cameraSweepRef = useRef<{
    startMs: number;
    fromPos: [number, number, number];
    fromTarget: [number, number, number];
    toPos: [number, number, number];
    toTarget: [number, number, number];
    requiresFollow: boolean;
  } | null>(null);

  selectedNodeIdRef.current = selectedNodeId;
  onSelectNodeRef.current = onSelectNode;
  onToggleWorkingSetNodeRef.current = onToggleWorkingSetNode;
  onHumanInputYieldRef.current = onHumanInputYield;
  agentFollowModeRef.current = agentFollowMode;
  onStepSolverStepRef.current = onStepSolverStep;
  solverInteriorRef.current = solverInterior;


  const syncCameraTelemetry = useCallback(() => {
    lodDirtyRef.current = true;
    const canvas = canvasRef.current;
    const cam = cameraRef.current;
    const ctrl = controlsRef.current;
    if (!canvas || !cam || !ctrl) return;
    canvas.dataset.camPos = cam.position
      .toArray()
      .map((v) => v.toFixed(3))
      .join(',');
    canvas.dataset.camTarget = ctrl.target
      .toArray()
      .map((v) => v.toFixed(3))
      .join(',');
    if (camSettleTimerRef.current !== null) {
      window.clearTimeout(camSettleTimerRef.current);
    }
    camSettleTimerRef.current = window.setTimeout(() => {
      setCamSettleSeq((s) => s + 1);
      if (nodeBatchRef.current) setRenderStats({ ...nodeBatchRef.current.stats });
    }, 160);
  }, []);

  const { degreeByNode, guardedTableIds, mutatorNodeIds } = useMemo(() => {
    const deg = new Map<string, number>();
    const guarded = new Set<string>();
    const mutators = new Set<string>();
    for (const e of edges) {
      deg.set(e.source_id, (deg.get(e.source_id) ?? 0) + 1);
      deg.set(e.target_id, (deg.get(e.target_id) ?? 0) + 1);
      if (e.kind === 'guards_truth') {
        guarded.add(e.target_id);
      }
      if (e.kind === 'writes_truth' || e.kind === 'mutates_endpoint') {
        mutators.add(e.source_id);
      }
    }
    return {
      degreeByNode: deg,
      guardedTableIds: guarded,
      mutatorNodeIds: mutators,
    };
  }, [edges]);

  const containerEntrypointIds = useMemo(
    () => collectContainerEntrypointIds(nodes, edges),
    [nodes, edges],
  );

  const coneNodeIds = useMemo(() => {
    const cone = new Set<string>();
    if (!selectedNodeId) return cone;
    const fwd = new Map<string, string[]>();
    const rev = new Map<string, string[]>();
    for (const e of edges) {
      const fList = fwd.get(e.source_id) ?? [];
      fList.push(e.target_id);
      fwd.set(e.source_id, fList);
      const rList = rev.get(e.target_id) ?? [];
      rList.push(e.source_id);
      rev.set(e.target_id, rList);
    }
    const bfs = (adj: Map<string, string[]>) => {
      const q = [selectedNodeId];
      const visited = new Set<string>([selectedNodeId]);
      for (let index = 0; index < q.length; index += 1) {
        const cur = q[index];
        cone.add(cur);
        for (const nxt of adj.get(cur) ?? []) {
          if (!visited.has(nxt)) {
            visited.add(nxt);
            q.push(nxt);
          }
        }
      }
    };
    bfs(fwd);
    bfs(rev);
    return cone;
  }, [edges, selectedNodeId]);

  const traceHopIds = useMemo(() => {
    if (!activeTraceChain) return [];
    const raw = [
      activeTraceChain.display_node_id,
      ...(activeTraceChain.via_node_ids ?? []),
      activeTraceChain.route_node_id,
      ...(activeTraceChain.manipulator_node_ids ?? []),
      ...(activeTraceChain.truth_table_ids ?? []),
    ].filter(Boolean);
    const deduped: string[] = [];
    for (const id of raw) {
      if (deduped[deduped.length - 1] !== id) {
        deduped.push(id);
      }
    }
    return deduped;
  }, [activeTraceChain]);

  const traceHopSet = useMemo(() => new Set(traceHopIds), [traceHopIds]);

  const effectiveGroupBy: 'none' | 'subkind' | 'cluster' =
    groupBy !== 'none'
      ? groupBy
      : layoutMode === 'subkind'
        ? 'subkind'
        : layoutMode === 'cluster'
          ? 'cluster'
          : 'none';

  const preCollapseGraph = useMemo(() => selectSceneGraph(nodes, edges, {
    tier: tierFilter, subkind: subkindFilter, edgeFilter, onlyFlagged, connectedOnly,
    searchQuery, selectedId: selectedNodeId, traceIds: traceHopSet, coneIds: coneNodeIds,
    isolateCone, neighborhoodHops, workingSetIds, workingSetActive,
  }), [nodes, edges, tierFilter, subkindFilter, edgeFilter, onlyFlagged, connectedOnly,
    searchQuery, selectedNodeId, traceHopSet, coneNodeIds, isolateCone, neighborhoodHops,
    workingSetIds, workingSetActive]);

  const graph = useMemo(() => {
    if (effectiveGroupBy === 'none' || !collapsedGroups || collapsedGroups.size === 0) {
      return preCollapseGraph;
    }
    return selectSceneGraph(nodes, edges, {
      tier: tierFilter, subkind: subkindFilter, edgeFilter, onlyFlagged, connectedOnly,
      searchQuery, selectedId: selectedNodeId, traceIds: traceHopSet, coneIds: coneNodeIds,
      isolateCone, neighborhoodHops, workingSetIds, workingSetActive,
      groupBy: effectiveGroupBy, collapsedGroups,
    });
  }, [preCollapseGraph, nodes, edges, tierFilter, subkindFilter, edgeFilter, onlyFlagged, connectedOnly,
    searchQuery, selectedNodeId, traceHopSet, coneNodeIds, isolateCone, neighborhoodHops,
    workingSetIds, workingSetActive, effectiveGroupBy, collapsedGroups]);

  const { nodes: visibleNodes, edges: visibleEdges, counts: visibleByTier } = graph;
  const visibleNodeIdList = useMemo(() => visibleNodes.map((n) => n.id), [visibleNodes]);
  useEffect(() => {
    onVisibleNodeIdsChange?.(visibleNodeIdList);
  }, [visibleNodeIdList, onVisibleNodeIdsChange]);

  const groupSummaries = useMemo(() => {
    if (effectiveGroupBy === 'none') return [];
    return computeGroupSummaries(
      preCollapseGraph.nodes,
      effectiveGroupBy,
      collapsedGroups ?? new Set<string>(),
    );
  }, [preCollapseGraph.nodes, effectiveGroupBy, collapsedGroups]);

  // Filtering and camera motion never repack the map: only explicit compaction/layout/source change does.
  const visibleNodeIds = useMemo(() => new Set(visibleNodeIdList), [visibleNodeIdList]);
  const positionInputNodes = useMemo(
    () => (compactVisible ? visibleNodes : nodes),
    [compactVisible, visibleNodes, nodes],
  );
  const lifecycleProj = useMemo(
    () =>
      layoutMode === 'lifecycle_z'
        ? computeLifecycleZProjection(positionInputNodes, edges, findings, {
            observationSource,
            flatten2D,
          })
        : null,
    [layoutMode, positionInputNodes, edges, findings, observationSource, flatten2D],
  );
  const temporalProj = useMemo(
    () =>
      layoutMode === 'temporal_z'
        ? computeTemporalZProjection({
            headNodes: positionInputNodes,
            headEdges: edges,
            gitDiffReport,
            snapCompareReport,
            flatten2D,
          })
        : null,
    [layoutMode, positionInputNodes, edges, gitDiffReport, snapCompareReport, flatten2D],
  );
  const positions = useMemo(
    () =>
      computeScenePositions(positionInputNodes, layoutMode, {
        edges,
        findings,
        observationSource,
        gitDiffReport,
        snapCompareReport,
        flatten2D,
        pinnedPositions,
      }),
    [
      positionInputNodes,
      layoutMode,
      edges,
      findings,
      observationSource,
      gitDiffReport,
      snapCompareReport,
      flatten2D,
      pinnedPositions,
    ],
  );
  const framingPositionMap = useMemo(() => {
    const merged = new Map<string, [number, number, number]>(positions);
    if (lifecycleProj) {
      for (const b of lifecycleProj.bricks) merged.set(b.instanceId, b.position);
    }
    if (temporalProj) {
      for (const b of temporalProj.bricks) {
        merged.set(b.instanceId, b.position);
        if (!merged.has(b.node.id)) merged.set(b.node.id, b.position);
      }
    }
    return merged;
  }, [positions, lifecycleProj, temporalProj]);
  const extraBeamEndpoints = useMemo<SemanticFramingBeamEndpoint[]>(() => {
    const out: SemanticFramingBeamEndpoint[] = [];
    for (const t of lifecycleProj?.wallTies ?? []) {
      out.push({ id: t.id, start: t.start, end: t.end });
    }
    for (const v of temporalProj?.vectors ?? []) {
      out.push({ id: v.id, start: v.start, end: v.end });
    }
    return out;
  }, [lifecycleProj, temporalProj]);
  const fitSignature = useMemo(
    () =>
      `${nodes.length}|${layoutMode}|${compactVisible ? 1 : 0}|${flatten2D ? 1 : 0}|${
        temporalProj?.hasDiff ? temporalProj.label : ''
      }|${compactVisible ? visibleNodeIdList.join(',') : ''}`,
    [nodes.length, layoutMode, compactVisible, flatten2D, temporalProj, visibleNodeIdList],
  );
  const interiorAnchorCenter = useMemo<[number, number, number]>(() => {
    const firstFocusedId = [...(agentFocusNodeIds ?? [])].find((id) => positions.has(id));
    const basePos = firstFocusedId ? positions.get(firstFocusedId) : undefined;
    const z2 = lifecycleProj?.wytheZ.get(2) ?? (basePos ? basePos[2] : 14);
    return [
      basePos ? basePos[0] : 0,
      flatten2D ? 2.5 : basePos ? Math.max(4, basePos[1] + 5.0) : 10,
      z2,
    ];
  }, [agentFocusNodeIds, positions, lifecycleProj, flatten2D]);

  const nodesById = useMemo(() => {
    const m = new Map<string, AtlasNode>();
    for (const n of nodes) m.set(n.id, n);
    return m;
  }, [nodes]);

  const selectedNodeObj = selectedNodeId ? nodesById.get(selectedNodeId) ?? null : null;

  const stepSelection = useCallback(
    (delta: -1 | 1) => {
      if (visibleNodes.length === 0) return;
      const curIdx = selectedNodeId ? visibleNodes.findIndex((n) => n.id === selectedNodeId) : -1;
      const nextIdx =
        curIdx < 0
          ? delta > 0
            ? 0
            : visibleNodes.length - 1
          : (curIdx + delta + visibleNodes.length) % visibleNodes.length;
      onSelectNode(visibleNodes[nextIdx].id);
    },
    [visibleNodes, selectedNodeId, onSelectNode],
  );

  useEffect(() => {
    if (!stepRequest) return;
    cameraSweepRef.current = null;
    stepSelection(stepRequest.delta);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [stepRequest?.seq]);

  useEffect(() => {
    if (resetCameraRequest > 0) {
      cameraSweepRef.current = null;
      onHumanInputYieldRef.current?.('keydown_nav');
      setFitSerial((s) => s + 1);
    }
  }, [resetCameraRequest]);

  const centerCameraOnSelected = useCallback(() => {
    cameraSweepRef.current = null;
    onHumanInputYieldRef.current?.('pointerdown');
    if (!selectedNodeId || !positions.has(selectedNodeId)) return;
    const cam = cameraRef.current;
    const ctrl = controlsRef.current;
    if (!cam || !ctrl) return;
    const [sx, sy, sz] = positions.get(selectedNodeId)!;
    const offset = cam.position.clone().sub(ctrl.target);
    ctrl.target.set(sx, sy, sz);
    cam.position.copy(ctrl.target).add(offset);
    ctrl.update();
    syncCameraTelemetry();
  }, [selectedNodeId, positions, syncCameraTelemetry]);

  // 1. Mount-once WebGL context, camera, OrbitControls, raycaster & animation loop
  useEffect(() => {
    const container = containerRef.current;
    const canvas = canvasRef.current;
    if (!container || !canvas) return;

    const ctxAttrs: WebGLContextAttributes = {
      antialias: true,
      preserveDrawingBuffer: true,
    };
    const glProbe =
      canvas.getContext('webgl2', ctxAttrs) || canvas.getContext('webgl', ctxAttrs);
    if (!glProbe) {
      setWebglUnavailable(true);
      return;
    }

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({
        canvas,
        context: glProbe as WebGLRenderingContext,
        antialias: true,
        preserveDrawingBuffer: true,
      });
    } catch {
      setWebglUnavailable(true);
      return;
    }

    const scene = new THREE.Scene();
    sceneRef.current = scene;

    const camera = new THREE.PerspectiveCamera(46, 1, 0.1, 520);
    camera.position.set(44, 24, 72);
    cameraRef.current = camera;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const controls = new OrbitControls(camera, canvas);
    controls.enableDamping = !prefersReducedMotion;
    controls.dampingFactor = 0.08;
    controls.zoomToCursor = true;
    controls.target.set(0, -1, 0);
    controlsRef.current = controls;
    controls.addEventListener('change', syncCameraTelemetry);

    const ambient = new THREE.AmbientLight(0xffffff, 0.8);
    ambientRef.current = ambient;
    scene.add(ambient);

    const dirLight = new THREE.DirectionalLight(0x93c5fd, 1.15);
    dirLight.position.set(28, 55, 36);
    scene.add(dirLight);

    const contentGroup = new THREE.Group();
    contentGroupRef.current = contentGroup;
    scene.add(contentGroup);

    // Animated request-packet orb for "Follow a Request" 3D trace
    const packetGroup = new THREE.Group();
    packetGroup.visible = false;
    const packetCore = new THREE.Mesh(
      new THREE.SphereGeometry(0.68, 18, 18),
      new THREE.MeshBasicMaterial({ color: 0xfacc15 }),
    );
    const packetHalo = new THREE.Mesh(
      new THREE.SphereGeometry(1.25, 16, 16),
      new THREE.MeshBasicMaterial({
        color: 0x38bdf8,
        transparent: true,
        opacity: 0.34,
        depthWrite: false,
      }),
    );
    packetGroup.add(packetCore, packetHalo);
    scene.add(packetGroup);

    const resize = () => {
      const w = container.clientWidth || 800;
      const h = container.clientHeight || 520;
      renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
      renderer.setSize(w, h, false);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      syncCameraTelemetry();
    };
    resize();
    syncCameraTelemetry();

    const ro = new ResizeObserver(() => resize());
    ro.observe(container);

    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2();

    const hitTest = (ev: PointerEvent): AtlasNode | null => {
      const rect = canvas.getBoundingClientRect();
      if (!rect.width || !rect.height) return null;
      pointer.x = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((ev.clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      return nodeBatchRef.current?.pick(raycaster, ev.clientX - rect.left, ev.clientY - rect.top) ?? null;
    };

    const hitTestInterior = (ev: PointerEvent): THREE.Object3D | null => {
      if (!solverInteriorRef.current || interiorPickablesRef.current.length === 0) return null;
      const rect = canvas.getBoundingClientRect();
      if (!rect.width || !rect.height) return null;
      pointer.x = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((ev.clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      const hits = raycaster.intersectObjects(interiorPickablesRef.current, false);
      return hits[0]?.object ?? null;
    };

    const onMove = (ev: PointerEvent) => {
      const hit = hitTest(ev);
      if (!hit) {
        setHoverTip(null);
        canvas.style.cursor = hitTestInterior(ev) ? 'pointer' : 'grab';
        return;
      }
      const rect = container.getBoundingClientRect();
      canvas.style.cursor = 'pointer';
      const rw =
        hit.tier === 'truth'
          ? ` · R:${hit.read_by_count ?? 0} W:${hit.written_by_count ?? 0}`
          : '';
      setHoverTip({
        nodeId: hit.id,
        x: ev.clientX - rect.left + 12,
        y: ev.clientY - rect.top + 12,
        label: hit.label,
        tier: hit.tier,
        subkind: hit.subkind,
        status: hit.status,
        cluster: deriveDomainCluster(hit),
        metrics: rw,
      });
    };

    let downX = 0;
    let downY = 0;
    let pointerDownActive = false;
    const onPointerDown = (ev: PointerEvent) => {
      downX = ev.clientX;
      downY = ev.clientY;
      pointerDownActive = true;
      cameraSweepRef.current = null;
      onHumanInputYieldRef.current?.('pointerdown');
    };
    const onPointerUp = () => {
      pointerDownActive = false;
    };
    const onWheel = () => {
      cameraSweepRef.current = null;
      onHumanInputYieldRef.current?.('wheel');
    };
    const onTouchStart = () => {
      cameraSweepRef.current = null;
      onHumanInputYieldRef.current?.('touchstart');
    };

    const onClick = (ev: MouseEvent) => {
      if (Math.hypot(ev.clientX - downX, ev.clientY - downY) > 5) {
        onHumanInputYieldRef.current?.('pointerdrag');
        return;
      }
      const interiorHit = hitTestInterior(ev as unknown as PointerEvent);
      if (interiorHit) {
        if (typeof interiorHit.userData?.solverStepIndex === 'number') {
          onStepSolverStepRef.current?.({ index: interiorHit.userData.solverStepIndex });
          return;
        }
        if (typeof interiorHit.userData?.atlasNodeId === 'string') {
          onSelectNodeRef.current(interiorHit.userData.atlasNodeId);
          return;
        }
      }
      const hit = hitTest(ev as unknown as PointerEvent);
      const curSelected = selectedNodeIdRef.current;
      if (hit) {
        if ((ev.shiftKey || ev.metaKey || ev.ctrlKey) && onToggleWorkingSetNodeRef.current) {
          onToggleWorkingSetNodeRef.current(hit.id);
          onSelectNodeRef.current(hit.id);
          return;
        }
        onSelectNodeRef.current(hit.id === curSelected ? null : hit.id);
      } else if (curSelected !== null) {
        onSelectNodeRef.current(null);
      }
    };

    const onMoveWithYield = (ev: PointerEvent) => {
      if (pointerDownActive && Math.hypot(ev.clientX - downX, ev.clientY - downY) > 5) {
        cameraSweepRef.current = null;
        onHumanInputYieldRef.current?.('pointerdrag');
      }
      onMove(ev);
    };

    const onCanvasKeyDown = (ev: KeyboardEvent) => {
      if (
        ['ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight', '+', '-', '='].includes(
          ev.key,
        )
      ) {
        cameraSweepRef.current = null;
        onHumanInputYieldRef.current?.('keydown_nav');
      }
    };

    canvas.addEventListener('pointerdown', onPointerDown);
    canvas.addEventListener('pointerup', onPointerUp);
    canvas.addEventListener('pointermove', onMoveWithYield);
    canvas.addEventListener('wheel', onWheel, { passive: true });
    canvas.addEventListener('touchstart', onTouchStart, { passive: true });
    canvas.addEventListener('click', onClick);
    container.addEventListener('keydown', onCanvasKeyDown);

    let raf = 0;
    const tStart = performance.now();
    const animate = () => {
      raf = requestAnimationFrame(animate);
      const nowMs = performance.now();
      const elapsed = (nowMs - tStart) * 0.001;
      if (!prefersReducedMotion && atomicMaterialsRef.current.length > 0) {
        for (const m of atomicMaterialsRef.current) {
          m.uniforms.uTime.value = elapsed;
        }
      }
      const sweep = cameraSweepRef.current;
      if (sweep && sweep.requiresFollow && agentFollowModeRef.current !== 'following') {
        cameraSweepRef.current = null;
      } else if (sweep) {
        const liveReducedMotion =
          prefersReducedMotion ||
          (typeof window !== 'undefined' &&
            window.matchMedia('(prefers-reduced-motion: reduce)').matches);
        const step = computeCameraTransition({
          fromPos: sweep.fromPos,
          fromTarget: sweep.fromTarget,
          toPos: sweep.toPos,
          toTarget: sweep.toTarget,
          prefersReducedMotion: liveReducedMotion,
          progress01: (nowMs - sweep.startMs) / 480,
        });
        camera.position.set(...step.position);
        controls.target.set(...step.target);
        if (step.done) {
          cameraSweepRef.current = null;
          syncCameraTelemetry();
        } else {
          lodDirtyRef.current = true;
        }
      }
      const wps = traceWaypointsRef.current;
      if (wps.length >= 2) {
        packetGroup.visible = true;
        const segCount = wps.length - 1;
        const progress = prefersReducedMotion ? 0.5 : (elapsed * 0.65) % segCount;
        const segIdx = Math.min(segCount - 1, Math.floor(progress));
        const alpha = progress - segIdx;
        packetGroup.position.lerpVectors(wps[segIdx], wps[segIdx + 1], alpha);
        const pulse = prefersReducedMotion ? 1.0 : 1.0 + 0.22 * Math.sin(elapsed * 5.0);
        packetHalo.scale.setScalar(pulse);
      } else {
        packetGroup.visible = false;
      }
      controls.update();
      if (lodDirtyRef.current && nodeBatchRef.current) {
        const stats = nodeBatchRef.current.update(camera, container.clientWidth || 800, container.clientHeight || 520, renderer.getPixelRatio());
        canvas.dataset.detailedNodes = String(stats.detailed);
        canvas.dataset.overviewNodes = String(stats.overview);
        canvas.dataset.representedNodes = String(stats.total);
        lodDirtyRef.current = false;
      }
      renderer.render(scene, camera);
      canvas.dataset.drawCalls = String(renderer.info.render.calls);
    };
    animate();

    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
      if (camSettleTimerRef.current !== null) window.clearTimeout(camSettleTimerRef.current);
      nodeBatchRef.current = null;
      lastFitRef.current = null;
      controls.removeEventListener('change', syncCameraTelemetry);
      canvas.removeEventListener('pointerdown', onPointerDown);
      canvas.removeEventListener('pointerup', onPointerUp);
      canvas.removeEventListener('pointermove', onMoveWithYield);
      canvas.removeEventListener('wheel', onWheel);
      canvas.removeEventListener('touchstart', onTouchStart);
      canvas.removeEventListener('click', onClick);
      container.removeEventListener('keydown', onCanvasKeyDown);
      disposeGroupContents(contentGroup);
      packetCore.geometry.dispose();
      (packetCore.material as THREE.Material).dispose();
      packetHalo.geometry.dispose();
      (packetHalo.material as THREE.Material).dispose();
      controls.dispose();
      renderer.dispose();
    };
  }, [syncCameraTelemetry]);

  // Fit on a new map/layout/compaction/2D transition or an explicit request, never on selection/pin/lens changes.
  const lastFitRef = useRef<{ signature: string; serial: number } | null>(null);
  useEffect(() => {
    if (lastFitRef.current?.signature === fitSignature && lastFitRef.current?.serial === fitSerial) return;
    const isManualReset =
      lastFitRef.current !== null && lastFitRef.current.serial !== fitSerial;
    if (
      !isManualReset &&
      ((solverInterior && Boolean(activeSolverTelemetry)) ||
        (agentCameraRequest &&
          (agentFollowMode === 'following' || Boolean(agentCameraRequest.allowWhenPaused)) &&
          (agentCameraRequest.focusNodeIds.length > 0 ||
            agentCameraRequest.highlightEdgeIds.length > 0 ||
            agentCameraRequest.preset !== 'iso_overview')))
    ) {
      lastFitRef.current = { signature: fitSignature, serial: fitSerial };
      return;
    }
    const cam = cameraRef.current;
    const ctrl = controlsRef.current;
    if (!cam || !ctrl) return;
    const sourceNodes = visibleNodes.length > 0 ? visibleNodes : nodes;
    const points = sourceNodes.flatMap((node) => {
      const position = positions.get(node.id);
      return position ? [position] : [];
    });
    for (const p of framingPositionMap.values()) {
      points.push(p);
    }
    cameraSweepRef.current = null;
    ctrl.target.copy(fitGraphCamera(cam, points));
    ctrl.maxDistance = cam.far / 2;
    ctrl.update();
    lastFitRef.current = { signature: fitSignature, serial: fitSerial };
    syncCameraTelemetry();
  }, [
    fitSerial,
    fitSignature,
    positions,
    framingPositionMap,
    visibleNodes,
    nodes,
    agentCameraRequest,
    agentFollowMode,
    solverInterior,
    activeSolverTelemetry,
    syncCameraTelemetry,
  ]);

  // 2b/2c. Semantic Agent Camera Choreography (#86) & Z=2 Solver Interior Framing (#87)
  const appliedAgentKeyRef = useRef<string | null>(null);
  const appliedInteriorKeyRef = useRef<string | null>(null);
  const wasSolverInteriorRef = useRef(false);
  useEffect(() => {
    const cam = cameraRef.current;
    const ctrl = controlsRef.current;
    if (!cam || !ctrl) return;

    const applyCameraMove = (
      toPos: [number, number, number],
      toTarget: [number, number, number],
      boundingRadius: number,
      distance: number,
      requiresFollow: boolean,
    ) => {
      cam.far = Math.max(520, distance + boundingRadius * 8);
      cam.updateProjectionMatrix();
      ctrl.maxDistance = cam.far / 2;
      const reducedMotion =
        typeof window !== 'undefined' &&
        window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      if (reducedMotion) {
        cameraSweepRef.current = null;
        const cut = computeCameraTransition({
          fromPos: [cam.position.x, cam.position.y, cam.position.z],
          fromTarget: [ctrl.target.x, ctrl.target.y, ctrl.target.z],
          toPos,
          toTarget,
          prefersReducedMotion: true,
          progress01: 1,
        });
        cam.position.set(...cut.position);
        ctrl.target.set(...cut.target);
        ctrl.update();
        syncCameraTelemetry();
      } else {
        cameraSweepRef.current = {
          startMs: performance.now(),
          fromPos: [cam.position.x, cam.position.y, cam.position.z],
          fromTarget: [ctrl.target.x, ctrl.target.y, ctrl.target.z],
          toPos,
          toTarget,
          requiresFollow,
        };
      }
    };

    if (solverInterior && activeSolverTelemetry) {
      const interiorKey = `${interiorAnchorCenter.map((v) => v.toFixed(2)).join(',')}|${
        agentCameraRequest?.seq ?? 0
      }|${activeSolverTelemetry.model_name}|${activeSolverTelemetry.telemetry_tier}|${cam.aspect.toFixed(2)}`;
      if (appliedInteriorKeyRef.current !== interiorKey) {
        const framing = solveSolverInteriorCameraFraming({
          anchorCenter: interiorAnchorCenter,
          telemetry: activeSolverTelemetry,
          stepIndex: solverStep,
          fovDeg: cam.fov,
          aspect: cam.aspect,
          viewportRightInsetRatio: 0.32,
          viewportBottomInsetRatio: 0.09,
          viewportTopInsetRatio: 0.08,
        });
        applyCameraMove(
          framing.cameraPosition,
          framing.cameraTarget,
          framing.boundingRadius,
          framing.distance,
          false,
        );
        appliedInteriorKeyRef.current = interiorKey;
        appliedAgentKeyRef.current = null;
      }
      wasSolverInteriorRef.current = true;
      return;
    }

    const justExitedInterior = wasSolverInteriorRef.current;
    wasSolverInteriorRef.current = false;
    appliedInteriorKeyRef.current = null;

    if (!agentCameraRequest) {
      if (justExitedInterior) {
        setFitSerial((s) => s + 1);
      } else {
        cameraSweepRef.current = null;
      }
      return;
    }
    const allowed =
      agentFollowMode === 'following' ||
      Boolean(agentCameraRequest.allowWhenPaused) ||
      justExitedInterior;
    if (!allowed) {
      cameraSweepRef.current = null;
      return;
    }
    if (framingPositionMap.size === 0) return;

    const focusPosKey = agentCameraRequest.focusNodeIds
      .slice(0, 6)
      .map((id) => {
        const p = framingPositionMap.get(id);
        return p ? `${id}@${p[0].toFixed(1)},${p[1].toFixed(1)},${p[2].toFixed(1)}` : id;
      })
      .join(';');
    const agentKey = `${agentCameraRequest.seq}|${agentCameraRequest.preset}|${compactVisible ? 1 : 0}|${
      flatten2D ? 1 : 0
    }|${framingPositionMap.size}|${focusPosKey}`;
    if (!justExitedInterior && appliedAgentKeyRef.current === agentKey) {
      return;
    }

    const framing = solveSemanticCameraFraming({
      preset: agentCameraRequest.preset,
      focusNodeIds: agentCameraRequest.focusNodeIds,
      highlightEdgeIds: agentCameraRequest.highlightEdgeIds,
      positions: framingPositionMap,
      allEdges: visibleEdges,
      extraBeamEndpoints,
      fovDeg: cam.fov,
      aspect: cam.aspect,
      flatten2D,
    });
    applyCameraMove(
      framing.cameraPosition,
      framing.cameraTarget,
      framing.boundingRadius,
      framing.distance,
      !agentCameraRequest.allowWhenPaused && !justExitedInterior,
    );
    appliedAgentKeyRef.current = agentKey;
  }, [
    agentCameraRequest,
    agentFollowMode,
    framingPositionMap,
    visibleEdges,
    extraBeamEndpoints,
    flatten2D,
    compactVisible,
    solverInterior,
    activeSolverTelemetry,
    interiorAnchorCenter,
    solverStep,
    syncCameraTelemetry,
  ]);

  // 3. Scene-Content Sync: updates meshes/lines/planes WITHOUT moving camera or OrbitControls!
  useEffect(() => {
    const scene = sceneRef.current;
    const contentGroup = contentGroupRef.current;
    if (!scene || !contentGroup) return;

    const bgColor = new THREE.Color(activePalette.sceneBg);
    scene.background = bgColor;
    scene.fog = null;
    if (ambientRef.current) {
      ambientRef.current.intensity = polarity === 'light' ? 0.92 : 0.78;
    }

    disposeGroupContents(contentGroup);
    const bounds = new THREE.Box3();
    for (const position of positions.values()) bounds.expandByPoint(new THREE.Vector3(...position));
    const planeWidth = bounds.isEmpty() ? 118 : Math.max(30, bounds.max.x - bounds.min.x + 12);
    const planeDepth = bounds.isEmpty() ? 86 : Math.max(30, bounds.max.z - bounds.min.z + 12);
    const planeCenter = bounds.isEmpty() ? new THREE.Vector3() : bounds.getCenter(new THREE.Vector3());

    // Reference planes (collapse to single y=0 working plane in flatten2D mode)
    const planeDefs: ReadonlyArray<readonly [number, string]> = flatten2D
      ? ([[0, activePalette.manipulate]] as const)
      : ([
          [18, activePalette.display],
          [0, activePalette.manipulate],
          [-18, activePalette.truth],
        ] as const);
    for (const [y, tintHex] of planeDefs) {
      const tint = new THREE.Color(tintHex);
      const planeGeo = new THREE.PlaneGeometry(planeWidth, planeDepth);
      const planeMat = new THREE.MeshBasicMaterial({
        color: tint,
        transparent: true,
        opacity: polarity === 'light' ? 0.055 : 0.032,
        side: THREE.DoubleSide,
        depthWrite: false,
      });
      const plane = new THREE.Mesh(planeGeo, planeMat);
      plane.rotation.x = -Math.PI / 2;
      plane.position.set(planeCenter.x, y - 0.65, planeCenter.z);
      contentGroup.add(plane);

      if (polygonMode === 'simple') {
        const grid = new THREE.GridHelper(
          Math.max(planeWidth, planeDepth),
          24,
          tint.getHex(),
          polarity === 'light' ? 0xcbd5e1 : 0x1e293b,
        );
        grid.position.set(planeCenter.x, y - 0.62, planeCenter.z);
        (grid.material as THREE.Material).transparent = true;
        (grid.material as THREE.Material).opacity = 0.18;
        contentGroup.add(grid);
      }
    }

    const renderNodes: SceneRenderNode[] = [];
    const hasAgentFocus = Boolean(agentFocusNodeIds && agentFocusNodeIds.size > 0);
    const pushNodeRecord = (
      n: AtlasNode,
      pos: [number, number, number],
      overrides?: {
        barHex?: string;
        inquiryHex?: string;
        hollow?: boolean;
        flagged?: boolean;
        scaleMult?: number;
        sliceDimmed?: boolean;
      },
    ) => {
      const isSelected = n.id === selectedNodeId;
      const inAgentFocus = agentFocusNodeIds?.has(n.id) ?? false;
      const inTrace = traceHopSet.has(n.id);
      const inCone = (selectedNodeId !== null && coneNodeIds.has(n.id)) || inTrace || inAgentFocus;
      const vis = evaluateNodeVisual({
        node: n,
        lens,
        palette: activePalette,
        degree: degreeByNode.get(n.id) ?? 0,
        guardedTableIds,
        mutatorNodeIds,
        diffOverlay,
        containerEntrypointIds,
      });
      const dimmed =
        Boolean(overrides?.sliceDimmed) ||
        vis.forceDim ||
        (hasAgentFocus && !inAgentFocus && !isSelected && !inTrace) ||
        (traceHopIds.length > 0 && !inTrace && !isSelected && !inAgentFocus) ||
        (selectedNodeId !== null && !inCone && traceHopIds.length === 0 && !hasAgentFocus);
      const mult =
        (isSelected ? 1.58 : inAgentFocus ? 1.42 : inTrace ? 1.38 : inCone ? 1.18 : 1.0) *
        (overrides?.scaleMult ?? 1.0);
      renderNodes.push({
        node: n,
        position: pos,
        scale: vis.scale * mult,
        style: {
          barColor: overrides?.barHex ?? vis.barHex,
          inquiryColor: overrides?.inquiryHex ?? vis.inquiryHex,
          hollow: overrides?.hollow ?? vis.hollow,
          flagged: overrides?.flagged ?? vis.flagged,
          dimmed,
          selected: isSelected || inTrace || inAgentFocus,
          inCone,
          phase: 0,
        },
      });
    };

    if (layoutMode === 'lifecycle_z' && lifecycleProj) {
      const wytheMeta: Record<0 | 1 | 2, { label: string; hex: string; sliceKey: ZWytheSliceChoice }> = {
        0: { label: 'Z=0 SOURCE BLUEPRINT', hex: activePalette.display, sliceKey: 'z0_blueprint' },
        1: { label: 'Z=1 BUILT CRATE', hex: '#22d3ee', sliceKey: 'z1_built' },
        2: { label: 'Z=2 LIVE RUNTIME', hex: '#34d399', sliceKey: 'z2_runtime' },
      };
      const curtainHeight = flatten2D ? 16 : 46;
      for (const w of lifecycleProj.activeWythes) {
        const wz = lifecycleProj.wytheZ.get(w) ?? 0;
        const wm = wytheMeta[w];
        const vPlane = new THREE.Mesh(
          new THREE.PlaneGeometry(planeWidth, curtainHeight),
          new THREE.MeshBasicMaterial({
            color: new THREE.Color(wm.hex),
            transparent: true,
            opacity: polarity === 'light' ? 0.045 : 0.028,
            side: THREE.DoubleSide,
            depthWrite: false,
          }),
        );
        vPlane.position.set(planeCenter.x, flatten2D ? 0 : 0, wz);
        contentGroup.add(vPlane);
        const banner = createGroupBillboardSprite(wm.label, wm.hex);
        if (banner) {
          banner.position.set(planeCenter.x, flatten2D ? 7.5 : 24.5, wz);
          contentGroup.add(banner);
        }
      }
      for (const brick of lifecycleProj.bricks) {
        if (!visibleNodeIds.has(brick.node.id)) continue;
        const targetSlice = wytheMeta[brick.wythe].sliceKey;
        const sliceDimmed =
          zWytheSlice !== 'all' &&
          zWytheSlice !== 'z_base' &&
          zWytheSlice !== 'z_head' &&
          zWytheSlice !== targetSlice;
        pushNodeRecord(brick.node, brick.position, {
          barHex:
            brick.driftStatus === 'drift'
              ? '#f43f5e'
              : brick.isReplica
                ? brick.wythe === 2
                  ? '#34d399'
                  : '#22d3ee'
                : undefined,
          hollow: brick.isReplica && brick.driftStatus === 'drift' ? true : undefined,
          flagged: brick.driftStatus === 'drift' ? true : undefined,
          scaleMult: brick.driftStatus === 'drift' ? 1.22 : 1.0,
          sliceDimmed,
        });
      }
      for (const tie of lifecycleProj.wallTies) {
        if (!visibleNodeIds.has(tie.sourceNodeId) && !visibleNodeIds.has(tie.targetNodeId)) {
          continue;
        }
        const tieHighlighted =
          agentHighlightEdgeIds?.has(tie.id) ||
          selectedNodeId === tie.sourceNodeId ||
          selectedNodeId === tie.targetNodeId;
        const beam = createStructuralBeamGroup(
          tie.start,
          tie.end,
          tie.status === 'drift' ? 0.24 : 0.13,
          tie.status === 'drift' ? 0xf43f5e : 0x14b8a6,
          tieHighlighted ? 0.96 : tie.status === 'drift' ? 0.86 : 0.52,
          tie.status === 'drift' ? 0xfacc15 : undefined,
        );
        if (beam) contentGroup.add(beam);
      }
    } else if (layoutMode === 'temporal_z' && temporalProj && temporalProj.hasDiff) {
      const curtainHeight = flatten2D ? 16 : 46;
      for (const [sz, sLabel, sHex] of [
        [temporalProj.zBase, 'Z_BASE BEFORE-IMAGE', '#f59e0b'],
        [temporalProj.zHead, 'Z_HEAD CURRENT', '#38bdf8'],
      ] as const) {
        const vPlane = new THREE.Mesh(
          new THREE.PlaneGeometry(planeWidth, curtainHeight),
          new THREE.MeshBasicMaterial({
            color: new THREE.Color(sHex),
            transparent: true,
            opacity: polarity === 'light' ? 0.045 : 0.028,
            side: THREE.DoubleSide,
            depthWrite: false,
          }),
        );
        vPlane.position.set(planeCenter.x, 0, sz);
        contentGroup.add(vPlane);
        const banner = createGroupBillboardSprite(sLabel, sHex);
        if (banner) {
          banner.position.set(planeCenter.x, flatten2D ? 7.5 : 24.5, sz);
          contentGroup.add(banner);
        }
      }
      for (const brick of temporalProj.bricks) {
        if (brick.changeState !== 'removed' && !visibleNodeIds.has(brick.node.id)) continue;
        const sliceDimmed =
          (zWytheSlice === 'z_base' && brick.slice !== 'z_base') ||
          (zWytheSlice === 'z_head' && brick.slice !== 'z_head');
        pushNodeRecord(brick.node, brick.position, {
          barHex:
            brick.changeState === 'removed'
              ? '#fb923c'
              : brick.changeState === 'new_finding'
                ? '#f43f5e'
                : brick.changeState === 'added'
                  ? '#34d399'
                  : brick.changeState === 'touched'
                    ? '#facc15'
                    : brick.changeState === 'impacted'
                      ? '#38bdf8'
                      : undefined,
          hollow: brick.changeState === 'removed' ? true : undefined,
          flagged:
            brick.changeState === 'new_finding' || brick.changeState === 'removed'
              ? true
              : undefined,
          scaleMult:
            brick.changeState === 'new_finding'
              ? 1.28
              : brick.changeState === 'added' || brick.changeState === 'removed'
                ? 1.18
                : brick.slice === 'z_base'
                  ? 0.88
                  : 1.0,
          sliceDimmed,
        });
      }
      const continuityLines: SceneRenderEdge[] = [];
      for (const vec of temporalProj.vectors) {
        if (vec.kind === 'unchanged_continuity') {
          if (visibleNodeIds.has(vec.sourceNodeId)) {
            continuityLines.push({
              start: vec.start,
              end: vec.end,
              color: 0x475569,
              opacity: 0.16,
              pattern: 'dashed',
            });
          }
          continue;
        }
        if (vec.kind === 'removed_severed') {
          continuityLines.push({
            start: vec.start,
            end: vec.end,
            color: 0xf97316,
            opacity: 0.92,
            pattern: 'broken_gap',
          });
          continue;
        }
        const beam = createStructuralBeamGroup(
          vec.start,
          vec.end,
          vec.kind === 'new_finding_delta' ? 0.24 : 0.16,
          vec.kind === 'new_finding_delta' ? 0xf43f5e : 0x34d399,
          0.88,
          vec.kind === 'new_finding_delta' ? 0xfacc15 : undefined,
        );
        if (beam) contentGroup.add(beam);
      }
      if (continuityLines.length > 0) {
        contentGroup.add(createBatchedEdges(continuityLines));
      }
    } else {
      visibleNodes.forEach((n) => {
        const pos = positions.get(n.id);
        if (pos) pushNodeRecord(n, pos);
      });
    }

    const nodeBatch = createBatchedNodes(renderNodes, polygonMode);
    contentGroup.add(nodeBatch.group);
    nodeBatchRef.current = nodeBatch;
    atomicMaterialsRef.current = nodeBatch.atomicMaterials;

    // Edges with 8-EdgeKind + VerificationState styling (intra-wythe Z=0 / Z_head)
    const renderEdges: SceneRenderEdge[] = [];
    for (const e of visibleEdges) {
      const p1 = positions.get(e.source_id);
      const p2 = positions.get(e.target_id);
      if (!p1 || !p2) continue;
      if (layoutMode === 'lifecycle_z' && Math.abs(p1[2] - p2[2]) > 1) continue;
      const edgeVis = evaluateEdgeVisual(e, edgeFilter);
      if (!edgeVis.visible) continue;

      const isAgentEdge = agentHighlightEdgeIds?.has(e.id) ?? false;
      const inConeEdge =
        isAgentEdge ||
        (selectedNodeId !== null && coneNodeIds.has(e.source_id) && coneNodeIds.has(e.target_id)) ||
        (traceHopSet.has(e.source_id) && traceHopSet.has(e.target_id));

      const isCrossTier = Math.abs(p1[1] - p2[1]) > 4;
      const opacity = isAgentEdge
        ? 0.98
        : inConeEdge
          ? 0.94
          : selectedNodeId || traceHopIds.length > 0 || hasAgentFocus
            ? 0.08
            : edgeFilter !== 'all'
              ? 0.68
              : isCrossTier
                ? 0.36
                : 0.18;
      renderEdges.push({
        start: p1,
        end: p2,
        color: edgeVis.hex,
        opacity,
        pattern: edgeVis.pattern,
      });
    }
    contentGroup.add(createBatchedEdges(renderEdges));

    if (effectiveGroupBy !== 'none' && groupSummaries.length > 0 && groupSummaries.length <= 25) {
      const accum = new Map<string, { sx: number; maxY: number; sz: number; count: number }>();
      for (const n of preCollapseGraph.nodes) {
        const p = positions.get(n.id);
        if (!p) continue;
        const key = effectiveGroupBy === 'cluster' ? deriveDomainCluster(n) : n.subkind;
        const cur = accum.get(key) ?? { sx: 0, maxY: -Infinity, sz: 0, count: 0 };
        cur.sx += p[0];
        cur.maxY = Math.max(cur.maxY, p[1]);
        cur.sz += p[2];
        cur.count += 1;
        accum.set(key, cur);
      }
      for (const g of groupSummaries) {
        const acc = accum.get(g.key);
        if (!acc || acc.count === 0) continue;
        const label = g.collapsed
          ? `${g.key} (${g.count} collapsed)`
          : `${g.key} (${g.count})`;
        const sprite = createGroupBillboardSprite(
          label,
          g.collapsed ? '#f59e0b' : activePalette.manipulate,
        );
        if (sprite) {
          sprite.position.set(
            acc.sx / acc.count,
            flatten2D ? 2.6 : acc.maxY + 3.4,
            acc.sz / acc.count,
          );
          contentGroup.add(sprite);
        }
      }
    }

    // Active Request Trace Waypoints + Golden Trajectory Beam (Chain Trace OR Solver Kit Chronicle)
    const wps: THREE.Vector3[] = [];
    for (const id of traceHopIds.every((id) => visibleNodeIds.has(id)) ? traceHopIds : []) {
      const p = positions.get(id);
      if (p) wps.push(new THREE.Vector3(...p));
    }
    if (wps.length < 2 && agentTimelineItems.length >= 2 && agentTimelineItems[0]?.kind === 'chronicle') {
      const stageAnchors: THREE.Vector3[] = [];
      let prevId = '';
      for (const stageItem of agentTimelineItems) {
        const isReached =
          stageItem.status !== 'pending' || stageItem.index <= agentTimelineStepIndex;
        if (!isReached && stageAnchors.length >= 2) continue;
        const anchorId = stageItem.focusNodeIds.find(
          (nid) => visibleNodeIds.has(nid) && positions.has(nid),
        );
        if (!anchorId || anchorId === prevId) continue;
        const pos = positions.get(anchorId);
        if (pos) {
          stageAnchors.push(new THREE.Vector3(...pos));
          prevId = anchorId;
        }
      }
      if (stageAnchors.length >= 2) {
        wps.push(...stageAnchors);
      } else {
        const allAnchors: THREE.Vector3[] = [];
        let lastAny = '';
        for (const stageItem of agentTimelineItems) {
          const aid = stageItem.focusNodeIds.find(
            (nid) => visibleNodeIds.has(nid) && positions.has(nid),
          );
          if (!aid || aid === lastAny) continue;
          const pos = positions.get(aid);
          if (pos) {
            allAnchors.push(new THREE.Vector3(...pos));
            lastAny = aid;
          }
        }
        if (allAnchors.length >= 2) wps.push(...allAnchors);
      }
    }
    traceWaypointsRef.current = wps;
    if (wps.length >= 2) {
      const traceGeo = new THREE.BufferGeometry().setFromPoints(wps);
      const traceMat = new THREE.LineBasicMaterial({
        color: 0xfacc15,
        transparent: true,
        opacity: 0.96,
      });
      contentGroup.add(new THREE.Line(traceGeo, traceMat));
    }

    interiorPickablesRef.current = [];
    if (solverInterior && activeSolverTelemetry) {
      const reducedMotion =
        typeof window !== 'undefined' &&
        window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      renderSolverInteriorInGroup(
        contentGroup,
        activeSolverTelemetry,
        solverStep,
        interiorAnchorCenter,
        reducedMotion,
        polarity,
        interiorPickablesRef.current,
      );
    }

    syncCameraTelemetry();
  }, [
    visibleNodes,
    visibleEdges,
    visibleNodeIds,
    positions,
    selectedNodeId,
    coneNodeIds,
    polygonMode,
    activePalette,
    polarity,
    lens,
    edgeFilter,
    diffOverlay,
    degreeByNode,
    guardedTableIds,
    mutatorNodeIds,
    traceHopIds,
    traceHopSet,
    flatten2D,
    effectiveGroupBy,
    preCollapseGraph.nodes,
    groupSummaries,
    layoutMode,
    lifecycleProj,
    temporalProj,
    zWytheSlice,
    agentFocusNodeIds,
    agentHighlightEdgeIds,
    agentTimelineItems,
    agentTimelineStepIndex,
    solverInterior,
    solverStep,
    activeSolverTelemetry,
    interiorAnchorCenter,
    containerEntrypointIds,
    syncCameraTelemetry,
  ]);

  const legendItems = useMemo(
    () => getLensLegendItems(lens, Boolean(diffOverlay)),
    [lens, diffOverlay],
  );
  const edgeLegendItems = useMemo(
    () => getEdgeVerificationLegendItems(visibleEdges),
    [visibleEdges],
  );

  const visualFiducial = useMemo(
    () =>
      computeVisualFocusFiducial({
        nodes,
        findings,
        selectedNodeId,
        hoveredNodeId: hoverTip?.nodeId ?? null,
        diffOverlay,
        lens,
      }),
    [nodes, findings, selectedNodeId, hoverTip?.nodeId, diffOverlay, lens],
  );

  useEffect(() => {
    if (!onHoverFocusChange) return;
    const canvas = canvasRef.current;
    onHoverFocusChange({
      hoveredNodeId: hoverTip?.nodeId ?? null,
      district: visualFiducial?.district ?? null,
      visualHeadline: visualFiducial
        ? `${visualFiducial.headline} — ${visualFiducial.reason}`
        : null,
      cameraPosition: canvas?.dataset.camPos ?? null,
      cameraTarget: canvas?.dataset.camTarget ?? null,
      visibleNodeCount: visibleNodes.length,
    });
  }, [hoverTip?.nodeId, visualFiducial, visibleNodes.length, onHoverFocusChange, camSettleSeq]);

  useEffect(() => {
    if (!onRegisterLiveCapture) return;
    onRegisterLiveCapture(() => captureCompactViewportWebp(canvasRef.current, 1024, 0.82));
    return () => {
      onRegisterLiveCapture(null);
    };
  }, [onRegisterLiveCapture]);

  useEffect(() => {
    if (!onLiveViewportDigest) return;
    const cam = cameraRef.current;
    let projectToNdc: ((x: number, y: number, z: number) => [number, number, number]) | null = null;
    if (cam) {
      cam.updateMatrixWorld();
      const scratch = new THREE.Vector3();
      projectToNdc = (x: number, y: number, z: number) => {
        scratch.set(x, y, z).project(cam);
        return [scratch.x, scratch.y, scratch.z];
      };
    }
    const digest = buildLiveViewportDigest({
      activeSlug,
      sourceCommit,
      projectToNdc,
      visibleNodes,
      positions,
      edges: visibleEdges,
      findings,
      selectedNodeId,
      hoveredNodeId: hoverTip?.nodeId ?? null,
      coneNodeIds,
      lens,
      layoutMode,
      tierFilter,
      subkindFilter,
      edgeFilter,
      onlyFlagged,
      isolateCone,
      connectedOnly,
      neighborhoodHops,
      workingSetOnly: workingSetActive,
      compactVisible,
      flatten2D,
      groupBy,
      zWytheSlice,
      zoomStratum,
      renderedNodeIds: nodeBatchRef.current?.renderedNodeIds,
      overviewNodeIds: nodeBatchRef.current?.overviewNodeIds,
      traceIds: traceHopSet,
      searchQuery,
      diffOverlay,
      palette: activePalette,
      degreeByNode,
      guardedTableIds,
      mutatorNodeIds,
    });
    onLiveViewportDigest(digest);
  }, [
    onLiveViewportDigest,
    activeSlug,
    sourceCommit,
    visibleNodes,
    positions,
    edges,
    findings,
    selectedNodeId,
    hoverTip?.nodeId,
    coneNodeIds,
    lens,
    layoutMode,
    tierFilter,
    subkindFilter,
    edgeFilter,
    onlyFlagged,
    isolateCone,
    connectedOnly,
    neighborhoodHops,
    workingSetActive,
    compactVisible,
    flatten2D,
    groupBy,
    zWytheSlice,
    zoomStratum,
    traceHopSet,
    visibleEdges,
    searchQuery,
    diffOverlay,
    activePalette,
    degreeByNode,
    guardedTableIds,
    mutatorNodeIds,
    camSettleSeq,
  ]);

  const triggerWhatsThisSnapshot = useCallback(() => {
    if (!onTriggerWhatsThis) return;
    const canvas = canvasRef.current;
    const snap = canvas
      ? captureAnnotatedXrayPng(canvas, {
          targetSlug: activeSlug,
          sourceCommit,
          lensLabel: diffOverlay ? `${SCENE_LENS_LABELS[lens]} + ${diffOverlay.label}` : SCENE_LENS_LABELS[lens],
          headline: visualFiducial?.headline ?? `3D Stratified Lattice (${visibleNodes.length} visible nodes)`,
          reason: visualFiducial?.reason ?? `Viewing ${activeSlug} across 3 tiers`,
        })
      : null;
    onTriggerWhatsThis({
      snapshotDataUrl: snap,
      hoveredNodeId: hoverTip?.nodeId ?? null,
      district: visualFiducial?.district ?? null,
      visualHeadline: visualFiducial
        ? `${visualFiducial.headline} — ${visualFiducial.reason}`
        : null,
    });
  }, [
    onTriggerWhatsThis,
    activeSlug,
    sourceCommit,
    diffOverlay,
    lens,
    visualFiducial,
    visibleNodes.length,
    hoverTip?.nodeId,
  ]);

  const prevWhatsThisReq = useRef(0);
  useEffect(() => {
    if (whatsThisRequest > prevWhatsThisReq.current) {
      prevWhatsThisReq.current = whatsThisRequest;
      triggerWhatsThisSnapshot();
    }
  }, [whatsThisRequest, triggerWhatsThisSnapshot]);

  if (webglUnavailable) {
    return (
      <div className="flex h-[34rem] flex-col items-center justify-center border border-slate-800 bg-slate-950 p-8 text-center">
        <p className="font-mono text-xs uppercase tracking-widest text-amber-400">WebGL Unavailable</p>
        <p className="mt-2 max-w-md text-sm text-slate-300">
          Hardware 3D context could not be initialized in this browser environment. Switch to{' '}
          <strong className="text-slate-100">3-Tier Lineage</strong> or{' '}
          <strong className="text-slate-100">Index &amp; Adapters</strong> for full keyboard-accessible inspection.
        </p>
      </div>
    );
  }

  return (
    <div
      ref={containerRef}
      style={{ backgroundColor: activePalette.sceneBg }}
      className={`relative w-full overflow-hidden ${
        isFullscreen ? 'h-full flex-1 border-0' : 'h-[35rem] border border-slate-800'
      }`}
    >
      <canvas
        ref={canvasRef}
        tabIndex={0}
        onKeyDown={(e) => {
          if (e.key === 'Escape') {
            e.preventDefault();
            cameraSweepRef.current = null;
            onHumanInputYield?.('keydown_nav');
            onSelectNode(null);
          } else if (e.key === '[' || e.key === 'ArrowLeft') {
            e.preventDefault();
            cameraSweepRef.current = null;
            onHumanInputYield?.('keydown_nav');
            stepSelection(-1);
          } else if (e.key === ']' || e.key === 'ArrowRight') {
            e.preventDefault();
            cameraSweepRef.current = null;
            onHumanInputYield?.('keydown_nav');
            stepSelection(1);
          } else if (e.key.toLowerCase() === 'm' && selectedNodeId) {
            e.preventDefault();
            cameraSweepRef.current = null;
            onHumanInputYield?.('keydown_nav');
            centerCameraOnSelected();
          } else if (e.key.toLowerCase() === 'w') {
            e.preventDefault();
            triggerWhatsThisSnapshot();
          }
        }}
        className="block h-full w-full focus:outline-none focus:ring-2 focus:ring-inset focus:ring-teal-400"
        aria-label="3D Stratified Wythe Atlas — use Left and Right Arrow keys or Prev/Next buttons to step through nodes"
      />

      <div className="sr-only" aria-live="polite">
        {selectedNodeObj
          ? `Selected ${selectedNodeObj.tier} ${selectedNodeObj.subkind} ${selectedNodeObj.label}, status ${selectedNodeObj.status}, ${coneNodeIds.size} nodes in transitive 3-tier lineage cone.`
          : `Showing ${visibleNodes.length} nodes across 3D stratified atlas.`}
      </div>

      {visibleNodes.length === 0 && (
        <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
          <p role="status" className="border border-slate-700 bg-slate-950/95 px-4 py-3 text-sm text-slate-200">
            No nodes match this view. Adjust the filters to show more of the graph.
          </p>
        </div>
      )}

      {/* Stratum Labels */}
      <div className="pointer-events-none absolute left-4 top-4 space-y-1.5 font-mono text-[11px]">
        {solverInterior && activeSolverTelemetry ? (
          <div
            className={`max-w-[235px] border px-2 py-1 text-[10px] shadow-md backdrop-blur ${
              isLight
                ? 'border-[#059669] bg-[#ffffff]/95 text-[#0f172a]'
                : 'border-emerald-500/45 bg-slate-950/90 text-emerald-200'
            }`}
          >
            <div className={`font-semibold ${isLight ? 'text-[#065f46]' : 'text-emerald-300'}`}>
              Z=2 SOLVER INTERIOR
            </div>
            <div className={isLight ? 'text-[#334155]' : 'text-slate-300'}>
              {visibleNodes.length.toLocaleString()} nodes · {activeSolverTelemetry.telemetry_tier}
            </div>
          </div>
        ) : (
          <>
        {flatten2D ? (
          <div className="flex items-center gap-2 text-teal-300">
            <span className="inline-block h-2 w-2" style={{ backgroundColor: activePalette.manipulate }} />
            <span>
              2D WORKING PLANE · Y=0 ({polygonMode === 'atomic' ? 'Hex-12' : 'Boxes'} · {visibleNodes.length})
            </span>
          </div>
        ) : (
          <>
            <div className="flex items-center gap-2 text-blue-300">
              <span className="inline-block h-2 w-2" style={{ backgroundColor: activePalette.display }} />
              <span>
                TOP PLANE · FRONTEND DISPLAY ({polygonMode === 'atomic' ? 'Hex-12' : 'Boxes'} · {visibleByTier.display})
              </span>
            </div>
            <div className="flex items-center gap-2 text-sky-300">
              <span className="inline-block h-2 w-2 rotate-45" style={{ backgroundColor: activePalette.manipulate }} />
              <span>
                MID PLANE · BACKEND MANIPULATION ({polygonMode === 'atomic' ? 'Octa-8 / Solver-20' : 'Octahedra'} · {visibleByTier.manipulate})
              </span>
            </div>
            <div className="flex items-center gap-2 text-teal-300">
              <span className="inline-block h-2 w-2 rounded-full" style={{ backgroundColor: activePalette.truth }} />
              <span>
                BEDROCK · SQL TRUTH, GUARDS &amp; QUEUES ({polygonMode === 'atomic' ? 'Icosa-20 / Guard-8' : 'Cylinders'} · {visibleByTier.truth})
              </span>
            </div>
          </>
        )}
        <div className="mt-2 max-w-lg border border-slate-700 bg-slate-950/90 px-2 py-1 text-slate-200" aria-live="polite">
          <div>
            {visibleNodes.length.toLocaleString()} / {nodes.length.toLocaleString()} nodes · {visibleEdges.length.toLocaleString()} connections · {graph.hiddenCount.toLocaleString()} hidden by filters
            {graph.collapsedCount > 0 ? ` (${graph.collapsedCount.toLocaleString()} collapsed)` : ''}
          </div>
          <div className="text-slate-400">In view: {renderStats.overview.toLocaleString()} dots + {renderStats.detailed.toLocaleString()} detailed · zoom in for detail</div>
          <div className="text-[10px] text-slate-400">{SCENE_LAYOUT_DISTANCE_NOTES[layoutMode]}</div>
          {workingSetActive && (
            <div className="pointer-events-auto mt-1 flex flex-wrap items-center gap-2 text-[10px] text-teal-200">
              <span>
                Working set active ({workingSetIds?.size ?? 0} nodes{compactVisible ? ', compacted' : ''})
              </span>
              {graph.boundaryCrossings.crossingEdges.length > 0 && onExpandBoundary && (
                <button
                  type="button"
                  onClick={() => onExpandBoundary(graph.boundaryCrossings.externalNeighborIds)}
                  aria-label="Expand working set along boundary connections"
                  className="border border-teal-500/40 bg-teal-950/80 px-1.5 py-0.5 text-teal-100 hover:border-teal-300"
                >
                  {graph.boundaryCrossings.crossingEdges.length} boundary links · +Expand (+{graph.boundaryCrossings.externalNeighborIds.length})
                </button>
              )}
            </div>
          )}
          {effectiveGroupBy !== 'none' && groupSummaries.length > 0 && onToggleCollapseGroup && (
            <div className="pointer-events-auto mt-1.5 flex flex-wrap items-center gap-1">
              {groupSummaries.slice(0, 8).map((g) => (
                <button
                  key={g.key}
                  type="button"
                  onClick={() => onToggleCollapseGroup(g.key)}
                  aria-expanded={!g.collapsed}
                  aria-label={`${g.collapsed ? 'Expand' : 'Collapse'} ${effectiveGroupBy} group ${g.key}`}
                  className={`border px-1.5 py-0.5 text-[10px] ${
                    g.collapsed
                      ? 'border-amber-500/50 bg-amber-950/70 text-amber-200'
                      : 'border-slate-600 bg-slate-900/90 text-slate-200 hover:border-teal-400'
                  }`}
                >
                  {g.collapsed ? '[+] ' : '[-] '}
                  {g.key} ({g.count}{g.flaggedCount > 0 ? `, ${g.flaggedCount}!` : ''})
                </button>
              ))}
              {groupSummaries.length > 8 && (
                <span className="text-[10px] text-slate-400">+{groupSummaries.length - 8} more</span>
              )}
            </div>
          )}
          {graph.pinnedExtraCount > 0 && <div className="text-sky-300">Includes {graph.pinnedExtraCount} selected / traced nodes outside other filters</div>}
          {selectedNodeId && !visibleNodeIds.has(selectedNodeId) && <div className="text-amber-300">Selected node has no connection in this view and is hidden</div>}
        </div>
        {selectedNodeId && coneNodeIds.size > 0 && (
          <div className="mt-1 inline-block border border-sky-500/40 bg-slate-950/90 px-2 py-0.5 text-sky-300">
            Lineage Cone: <strong>{coneNodeIds.size}</strong> connected nodes (sky=read, amber=write, lime=SQL guard)
          </div>
        )}
        {diffOverlay && (
          <div className="mt-1 block border border-amber-500/40 bg-slate-950/90 px-2 py-0.5 text-amber-200">
            3D Blast Overlay ({diffOverlay.label}):{' '}
            <strong>{diffOverlay.touchedIds.size + diffOverlay.addedIds.size}</strong> touched ·{' '}
            <strong>{diffOverlay.impactedIds.size}</strong> impacted ·{' '}
            <strong>{diffOverlay.newFindingNodeIds.size}</strong> new findings
          </div>
        )}
        {visualFiducial && (
          <div
            className={`mt-1 max-w-xl border bg-slate-950/95 px-2.5 py-1 leading-snug backdrop-blur ${
              visualFiducial.tone === 'crimson'
                ? 'border-rose-500/50 text-rose-200'
                : visualFiducial.tone === 'amber'
                  ? 'border-amber-500/50 text-amber-200'
                  : 'border-teal-500/50 text-teal-200'
            }`}
          >
            <div className="font-semibold">
              X-Ray [{activeSlug}@{sourceCommit.slice(0, 8)}] · {visualFiducial.headline}
            </div>
            <div className="text-[10px] text-slate-200">{visualFiducial.reason}</div>
          </div>
        )}
          </>
        )}
      </div>

      {/* Agent Co-Navigation HUD Pill & Tour / Chronicle Timeline Scrubber (#86 / #88) */}
      <div
        className={`absolute right-4 top-4 z-10 flex max-h-[calc(100%-4.25rem)] flex-col items-end gap-1.5 overflow-y-auto pr-0.5 font-mono text-xs ${
          solverInterior ? 'w-[356px] max-w-[356px]' : 'max-w-[400px]'
        }`}
      >
        {onToggleAgentFollow && (
          <div
            className={`flex flex-wrap items-center gap-1.5 border px-2 py-1 shadow-xl backdrop-blur ${
              isLight ? 'border-[#94a3b8] bg-[#ffffff]/95 text-[#0f172a]' : 'border-slate-700 bg-slate-950/95'
            }`}
          >
            <button
              type="button"
              aria-pressed={agentFollowMode === 'following'}
              onClick={onToggleAgentFollow}
              className={`min-h-6 border px-2 py-0.5 text-[11px] font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400 ${
                agentFollowMode === 'following'
                  ? isLight
                    ? 'border-[#0d9488] bg-[#ccfbf1] text-[#115e59]'
                    : 'border-teal-400/60 bg-teal-500/20 text-teal-200'
                  : isLight
                    ? 'border-[#d97706] bg-[#fef3c7] text-[#78350f]'
                    : 'border-amber-400/80 bg-amber-950/90 text-amber-100'
              }`}
            >
              {agentFollowMode === 'following'
                ? 'Follow Agent Camera: Following'
                : 'Agent Follow Paused — Resume Follow'}
            </button>
            {agentFollowMode === 'paused' && hasPendingAgentCommand && onRejectPendingAgentCommand && (
              <button
                type="button"
                onClick={onRejectPendingAgentCommand}
                aria-label="Reject queued agent camera command"
                className={`min-h-6 border px-2 py-0.5 text-[10px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400 ${
                  isLight
                    ? 'border-[#be123c] bg-[#ffe4e6] text-[#881337]'
                    : 'border-rose-500/45 bg-rose-950/75 text-rose-200 hover:border-rose-300'
                }`}
              >
                Reject Queued
              </button>
            )}
            {agentPermalinkHash && (
              <button
                type="button"
                aria-label="Copy canonical viewport permalink URL"
                onClick={() => {
                  const fullUrl =
                    typeof window !== 'undefined'
                      ? `${window.location.origin}${window.location.pathname}${agentPermalinkHash}`
                      : agentPermalinkHash;
                  void copyTextToClipboard(fullUrl).then((ok) => {
                    if (ok) {
                      setCopiedPermalink(true);
                      window.setTimeout(() => setCopiedPermalink(false), 1800);
                    }
                  });
                }}
                className={`flex min-h-6 items-center gap-1 border px-2 py-0.5 text-[11px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400 ${
                  isLight
                    ? 'border-[#0284c7] bg-[#e0f2fe] text-[#0c4a6e]'
                    : 'border-sky-500/40 bg-sky-950/60 text-sky-200 hover:border-sky-300'
                }`}
              >
                <Copy className="h-3 w-3" />
                {copiedPermalink ? 'Copied Link' : 'Permalink'}
              </button>
            )}
          </div>
        )}

        {!solverInterior && (layoutMode === 'lifecycle_z' || layoutMode === 'temporal_z') && onChangeZWytheSlice && (
          <div
            role="group"
            aria-label="Filter Z-axis wythe or snapshot slice"
            className={`flex flex-wrap items-center gap-1 border px-2 py-1 text-[10px] backdrop-blur ${
              isLight ? 'border-[#94a3b8] bg-[#ffffff]/95' : 'border-slate-700 bg-slate-950/95'
            }`}
          >
            {(layoutMode === 'lifecycle_z'
              ? ([
                  ['all', 'All Z'],
                  ['z0_blueprint', 'Z=0 Blueprint'],
                  ['z1_built', 'Z=1 Crate'],
                  ['z2_runtime', 'Z=2 Runtime'],
                ] as const)
              : ([
                  ['all', 'Both Slices'],
                  ['z_base', 'Z_base'],
                  ['z_head', 'Z_head'],
                ] as const)
            ).map(([sKey, sLabel]) => (
              <button
                key={sKey}
                type="button"
                aria-pressed={zWytheSlice === sKey}
                onClick={() => onChangeZWytheSlice(sKey)}
                className={`min-h-6 border px-1.5 py-0.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400 ${
                  zWytheSlice === sKey
                    ? isLight
                      ? 'border-[#0d9488] bg-[#ccfbf1] font-semibold text-[#115e59]'
                      : 'border-teal-400/60 bg-teal-500/20 text-teal-200'
                    : isLight
                      ? 'border-[#94a3b8] bg-[#f1f5f9] text-[#0f172a]'
                      : 'border-slate-700 bg-slate-900 text-slate-300 hover:text-slate-100'
                }`}
              >
                {sLabel}
              </button>
            ))}
          </div>
        )}

        {(agentCaption || agentHaltedReason || agentTimelineItems.length > 0) && (
          <div
            className={`w-full border p-2 shadow-2xl backdrop-blur ${
              isLight
                ? 'border-[#0d9488] bg-[#ffffff]/95 text-[#0f172a]'
                : 'border-teal-500/45 bg-slate-950/95 text-slate-200'
            }`}
          >
            {agentCaption && (
              <div aria-live="polite" className={`font-sans text-[11px] leading-snug ${isLight ? 'text-[#0f172a]' : 'text-slate-100'}`}>
                {agentCaption}
              </div>
            )}
            {agentHaltedReason && (
              <div
                role="status"
                aria-live="polite"
                className={`mt-1 border px-2 py-0.5 font-mono text-[10px] ${
                  isLight ? 'border-[#be123c] bg-[#ffe4e6] text-[#881337]' : 'border-rose-500/50 bg-rose-950/60 text-rose-200'
                }`}
              >
                Live Follow Halted: {agentHaltedReason}
              </div>
            )}
            {agentTimelineItems.length > 0 && (() => {
              const curStep =
                agentTimelineItems[
                  Math.min(agentTimelineStepIndex, agentTimelineItems.length - 1)
                ];
              const isLiveFollowing = agentLiveFollowing && agentFollowMode === 'following';
              return (
                <div className={`mt-1.5 space-y-1.5 border-t pt-1.5 text-[11px] ${isLight ? 'border-[#cbd5e1]' : 'border-slate-800'}`}>
                  {!solverInterior &&
                    (chronicleMeta?.kitName ||
                      chronicleMeta?.statusHeadline ||
                      chronicleMeta?.verificationSummary) && (
                    <div className={`space-y-1 border px-2 py-1 text-[10px] ${isLight ? 'border-[#cbd5e1] bg-[#f8fafc]' : 'border-slate-800 bg-slate-900/75'}`}>
                      <div className="flex flex-wrap items-center justify-between gap-1">
                        {chronicleMeta.kitName && (
                          <span className={`font-semibold ${isLight ? 'text-[#115e59]' : 'text-teal-200'}`}>
                            {chronicleMeta.kitName}
                            {chronicleMeta.actionLabel ? ` · ${chronicleMeta.actionLabel}` : ''}
                          </span>
                        )}
                        {chronicleMeta.inputMode && (
                          <span className={`border px-1.5 py-0.5 text-[9px] ${isLight ? 'border-[#0284c7] bg-[#e0f2fe] text-[#0c4a6e]' : 'border-sky-500/40 bg-sky-950/60 text-sky-200'}`}>
                            {chronicleMeta.inputMode.replace(/_/g, ' ').toUpperCase()}
                          </span>
                        )}
                      </div>
                      {chronicleMeta.statusHeadline && (
                        <div className={isLight ? 'text-[#0f172a]' : 'text-slate-100'}>{chronicleMeta.statusHeadline}</div>
                      )}
                      <div className="flex flex-wrap items-center gap-1.5">
                        {chronicleMeta.verificationSummary && (
                          <span className={`border px-1.5 py-0.5 text-[9px] ${isLight ? 'border-[#059669] bg-[#d1fae5] text-[#065f46]' : 'border-emerald-500/40 bg-emerald-950/50 text-emerald-200'}`}>
                            {chronicleMeta.verificationSummary}
                          </span>
                        )}
                        {chronicleMeta.jaegerTraceUrl && (
                          <a
                            href={chronicleMeta.jaegerTraceUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className={`border px-1.5 py-0.5 text-[9px] underline ${isLight ? 'border-[#d97706] bg-[#fef3c7] text-[#78350f]' : 'border-amber-400/50 bg-amber-950/50 text-amber-200 hover:border-amber-300'}`}
                          >
                            Open trace in Jaeger
                          </a>
                        )}
                      </div>
                    </div>
                  )}
                  <div className="flex flex-wrap items-center justify-between gap-1">
                    <span className={`truncate font-semibold ${isLight ? 'text-[#115e59]' : 'text-teal-300'}`}>
                      {curStep.kind === 'chronicle' ? 'Chronicle' : 'Tour'}{' '}
                      {curStep.index + 1}/{agentTimelineItems.length}: {curStep.title}
                      {curStep.tier ? ` (${curStep.tier})` : ''}
                      {curStep.kind === 'chronicle' ? ` [${curStep.status}]` : ''}
                      {curStep.observedAtLabel ? ` @ ${curStep.observedAtLabel}` : ''}
                    </span>
                    {curStep.kind === 'chronicle' && onToggleAgentFollow && (
                      <button
                        type="button"
                        aria-pressed={isLiveFollowing}
                        onClick={onToggleAgentFollow}
                        className={`min-h-6 border px-1.5 py-0.5 text-[10px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400 ${
                          isLiveFollowing
                            ? isLight
                              ? 'border-[#0d9488] bg-[#ccfbf1] text-[#115e59]'
                              : 'border-teal-400/60 bg-teal-500/20 text-teal-200'
                            : isLight
                              ? 'border-[#d97706] bg-[#fef3c7] text-[#78350f]'
                              : 'border-amber-400/70 bg-amber-950/80 text-amber-200'
                        }`}
                      >
                        Live Follow: {isLiveFollowing ? 'Following' : 'Paused — Resume Follow'}
                      </button>
                    )}
                  </div>
                  {curStep.kind === 'chronicle' && (
                    <div className="flex flex-wrap items-center gap-1">
                      {agentTimelineItems.map((stItem) => {
                        const isCur = stItem.index === curStep.index;
                        return (
                          <button
                            key={`${stItem.index}-${stItem.phaseKey ?? stItem.title}`}
                            type="button"
                            aria-current={isCur ? 'step' : undefined}
                            onClick={() => onStepAgentTimeline?.({ index: stItem.index })}
                            className={`border px-1.5 py-0.5 text-[9px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400 ${
                              isCur
                                ? isLight
                                  ? 'border-[#d97706] bg-[#fef3c7] font-semibold text-[#78350f]'
                                  : 'border-amber-300 bg-amber-500/25 font-semibold text-amber-100'
                                : stItem.status === 'failed'
                                  ? isLight
                                    ? 'border-[#be123c] bg-[#ffe4e6] text-[#881337]'
                                    : 'border-rose-500/50 bg-rose-950/60 text-rose-200'
                                  : stItem.status === 'warning'
                                    ? isLight
                                      ? 'border-[#d97706] bg-[#fef3c7] text-[#78350f]'
                                      : 'border-amber-500/40 bg-amber-950/40 text-amber-200'
                                    : stItem.status === 'pending'
                                      ? isLight
                                        ? 'border-[#94a3b8] bg-[#f1f5f9] text-[#334155]'
                                        : 'border-slate-700 bg-slate-900 text-slate-400'
                                      : isLight
                                        ? 'border-[#0d9488] bg-[#ccfbf1] text-[#115e59]'
                                        : 'border-teal-500/40 bg-teal-950/40 text-teal-200'
                            }`}
                          >
                            {stItem.phaseKey ?? `#${stItem.index + 1}`}
                          </button>
                        );
                      })}
                      {onOverviewAgentTimeline && (
                        <button
                          type="button"
                          onClick={onOverviewAgentTimeline}
                          aria-label="Frame entire pipeline overview"
                          className={
                            isLight
                              ? 'border border-[#d97706] bg-[#fef3c7] px-1.5 py-0.5 text-[9px] font-semibold text-[#78350f] hover:bg-[#fde68a] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400'
                              : 'border border-amber-400/50 bg-amber-950/50 px-1.5 py-0.5 text-[9px] text-amber-200 hover:border-amber-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400'
                          }
                        >
                          Overview
                        </button>
                      )}
                      {activeSolverTelemetry && onToggleSolverInterior && (
                        <button
                          type="button"
                          aria-pressed={solverInterior}
                          onClick={onToggleSolverInterior}
                          className={`border px-1.5 py-0.5 text-[9px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400 ${
                            solverInterior
                              ? isLight
                                ? 'border-[#059669] bg-[#d1fae5] font-semibold text-[#065f46]'
                                : 'border-emerald-300 bg-emerald-500/25 font-semibold text-emerald-100'
                              : isLight
                                ? 'border-[#0e7490] bg-[#cffafe] font-medium text-[#155e75] hover:bg-[#a5f3fc]'
                                : 'border-cyan-500/45 bg-cyan-950/60 text-cyan-200 hover:border-cyan-300'
                          }`}
                        >
                          {solverInterior ? 'Exit Solver Interior (Z=2)' : 'Step Inside Solver (Z=2)'}
                        </button>
                      )}
                    </div>
                  )}
                  {solverInterior && activeSolverTelemetry && (() => {
                    const comp = computeInteriorKeyframeState(activeSolverTelemetry, solverStep, interiorAnchorCenter);
                    const kf = comp.keyframe;
                    const lastKf = activeSolverTelemetry.keyframes?.[Math.max(0, (activeSolverTelemetry.keyframes?.length ?? 1) - 1)];
                    const totalClockLabel = lastKf?.recorded_clock_label ?? kf.recorded_clock_label;
                    const speedTag = interiorSpeed < 1 ? `${interiorSpeed}x slow-mo` : '1x real-time';
                    const sourceProv = kf.source_label ?? (kf.source_line ? `line ${kf.source_line}` : null);
                    return (
                      <div className={`space-y-1 border p-1.5 text-[10px] ${
                        isLight ? 'border-[#059669] bg-[#ffffff] text-[#0f172a]' : 'border-emerald-500/40 bg-slate-900/90 text-slate-200'
                      }`}>
                        <div className="flex flex-wrap items-center justify-between gap-1">
                          <span className={`font-semibold ${isLight ? 'text-[#065f46]' : 'text-emerald-300'}`}>
                            Z=2 Solver Interior ({kf.step_index + 1}/{comp.totalSteps}) · {kf.recorded_clock_label} / {totalClockLabel} · {speedTag}
                          </span>
                          <span className={`border px-1 py-0.5 text-[9px] font-semibold ${
                            comp.isGapClosed
                              ? isLight
                                ? 'border-[#059669] bg-[#d1fae5] text-[#065f46]'
                                : 'border-emerald-400/50 bg-emerald-950/60 text-emerald-200'
                              : isLight
                                ? 'border-[#0e7490] bg-[#cffafe] text-[#155e75]'
                                : 'border-cyan-500/40 bg-cyan-950/60 text-cyan-200'
                          }`}>
                            {comp.isGapClosed ? 'OPTIMAL PROVED · Gap: 0' : comp.boundSide === 'ceiling' ? 'MAXIMIZE CEILING' : 'MINIMIZE FLOOR'}
                          </span>
                        </div>
                        <div className={`flex flex-wrap items-center gap-2 font-mono text-[9px] ${isLight ? 'text-[#0f172a]' : 'text-slate-200'}`}>
                          <span>Worker: {kf.worker}</span>
                          <span>Best: {formatSolverMetric(kf.incumbent_objective)}</span>
                          <span>Bound: {formatSolverMetric(kf.best_bound)}</span>
                          <span>Gap: {formatSolverMetric(kf.gap_abs)}</span>
                          {!kf.schedule_moved && kf.event_kind !== 'search_start' && (
                            <span className={`border px-1 font-semibold ${
                              isLight ? 'border-[#d97706] bg-[#fef3c7] text-[#78350f]' : 'border-amber-400/50 bg-amber-950/60 text-amber-200'
                            }`}>
                              Stationary best
                            </span>
                          )}
                        </div>
                        {sourceProv && (
                          <div
                            title={kf.source_line ? `Source log line ${kf.source_line}` : undefined}
                            className={`truncate font-mono text-[9px] ${isLight ? 'text-[#0c4a6e]' : 'text-sky-200/90'}`}
                          >
                            Source: {sourceProv}
                          </div>
                        )}
                        <div className={isLight ? 'text-[#334155]' : 'text-slate-300'}>{kf.caption}</div>
                        {comp.waypoints.length > 1 && onStepSolverStep && (
                          <div className="flex max-h-12 flex-wrap items-center gap-1 overflow-y-auto pt-0.5">
                            {comp.waypoints.map((wp) => (
                              <button
                                key={wp.stepIndex}
                                type="button"
                                aria-current={wp.active ? 'step' : undefined}
                                title={wp.keyframe.source_label ?? wp.label}
                                onClick={() => onStepSolverStep({ index: wp.stepIndex })}
                                className={`border px-1 py-0.5 text-[9px] ${
                                  wp.active
                                    ? isLight
                                      ? 'border-[#059669] bg-[#d1fae5] font-semibold text-[#065f46]'
                                      : 'border-emerald-300 bg-emerald-500/25 font-semibold text-emerald-100'
                                    : wp.isImprovement
                                      ? isLight
                                        ? 'border-[#0d9488] bg-[#ccfbf1] text-[#115e59]'
                                        : 'border-teal-500/40 bg-teal-950/40 text-teal-200'
                                      : isLight
                                        ? 'border-[#94a3b8] bg-[#f1f5f9] text-[#0f172a]'
                                        : 'border-slate-700 bg-slate-950 text-slate-400'
                                }`}
                              >
                                #{wp.stepIndex + 1}{wp.isImprovement ? '★' : ''}
                              </button>
                            ))}
                          </div>
                        )}
                        <div className="flex flex-wrap items-center justify-between gap-1">
                          <div className="flex flex-wrap items-center gap-1">
                            {onStepSolverStep && (
                              <>
                                <button type="button" onClick={() => onStepSolverStep({ index: 0 })} aria-label="First solver interior step" className={`border px-1.5 py-0.5 ${isLight ? 'border-[#94a3b8] bg-[#f1f5f9] text-[#0f172a] hover:border-[#059669]' : 'border-slate-700 bg-slate-950 text-slate-200 hover:border-emerald-400'}`}>|&lt;</button>
                                <button type="button" onClick={() => onStepSolverStep(-1)} aria-label="Previous solver interior step" className={`border px-1.5 py-0.5 ${isLight ? 'border-[#94a3b8] bg-[#f1f5f9] text-[#0f172a] hover:border-[#059669]' : 'border-slate-700 bg-slate-950 text-slate-200 hover:border-emerald-400'}`}>Prev</button>
                                <button type="button" onClick={() => setInteriorPlaying((v) => !v)} className={`border px-1.5 py-0.5 font-semibold ${isLight ? 'border-[#059669] bg-[#d1fae5] text-[#065f46]' : 'border-emerald-500/40 bg-emerald-950/60 text-emerald-200'}`}>{interiorPlaying ? 'Pause' : 'Play'}</button>
                                <button type="button" onClick={() => onStepSolverStep(1)} aria-label="Next solver interior step" className={`border px-1.5 py-0.5 ${isLight ? 'border-[#94a3b8] bg-[#f1f5f9] text-[#0f172a] hover:border-[#059669]' : 'border-slate-700 bg-slate-950 text-slate-200 hover:border-emerald-400'}`}>Next</button>
                                <button type="button" onClick={() => onStepSolverStep({ index: Math.max(0, comp.totalSteps - 1) })} aria-label="Last solver interior step" className={`border px-1.5 py-0.5 ${isLight ? 'border-[#94a3b8] bg-[#f1f5f9] text-[#0f172a] hover:border-[#059669]' : 'border-slate-700 bg-slate-950 text-slate-200 hover:border-emerald-400'}`}>&gt;|</button>
                              </>
                            )}
                          </div>
                          <div className="flex items-center gap-1" role="group" aria-label="Solver interior replay speed">
                            {([1, 0.25, 0.1] as const).map((spd) => (
                              <button
                                key={spd}
                                type="button"
                                aria-pressed={interiorSpeed === spd}
                                onClick={() => setInteriorSpeed(spd)}
                                className={`border px-1 py-0.5 text-[9px] ${
                                  interiorSpeed === spd
                                    ? isLight
                                      ? 'border-[#0284c7] bg-[#e0f2fe] font-semibold text-[#0c4a6e]'
                                      : 'border-sky-400 bg-sky-500/25 font-semibold text-sky-100'
                                    : isLight
                                      ? 'border-[#94a3b8] bg-[#f1f5f9] text-[#334155]'
                                      : 'border-slate-700 bg-slate-950 text-slate-400'
                                }`}
                              >
                                {spd}x
                              </button>
                            ))}
                          </div>
                        </div>
                        {activeSolverTelemetry.telemetry_tier === 'stock_log' ? (
                          <div className={`text-[9px] ${isLight ? 'text-[#334155]' : 'text-slate-400'}`}>
                            Stock console log: incumbent &amp; bound trajectory only (0 rule bricks synthesized).
                          </div>
                        ) : comp.hasTier2Details && (
                          <div className={`space-y-0.5 border-t pt-1 text-[9px] ${isLight ? 'border-[#cbd5e1]' : 'border-slate-700/40'}`}>
                            {comp.changedChoices.length > 0 && (
                              <div className="flex flex-wrap items-center gap-1">
                                <span className={`font-semibold ${isLight ? 'text-[#0c4a6e]' : 'text-sky-300'}`}>Choice Δ:</span>
                                {comp.changedChoices.slice(0, 2).map((ch, idx) => (
                                  <span key={idx} title={ch} className={`max-w-[138px] truncate border px-1 ${isLight ? 'border-[#0284c7] bg-[#e0f2fe] text-[#0c4a6e]' : 'border-sky-500/40 bg-sky-950/60 text-sky-200'}`}>{ch}</span>
                                ))}
                                {comp.changedChoices.length > 2 && (
                                  <span className={isLight ? 'text-[#0c4a6e]' : 'text-sky-300'}>+{comp.changedChoices.length - 2}</span>
                                )}
                              </div>
                            )}
                            {comp.forcedRipples.length > 0 && (
                              <div className="flex flex-wrap items-center gap-1">
                                <span className={`font-semibold ${isLight ? 'text-[#78350f]' : 'text-amber-300'}`}>Forced Ripples:</span>
                                {comp.forcedRipples.slice(0, 2).map((rp, idx) => (
                                  <span key={idx} title={rp} className={`max-w-[138px] truncate border px-1 ${isLight ? 'border-[#d97706] bg-[#fef3c7] text-[#78350f]' : 'border-amber-500/40 bg-amber-950/60 text-amber-200'}`}>{rp}</span>
                                ))}
                                {comp.forcedRipples.length > 2 && (
                                  <span className={isLight ? 'text-[#78350f]' : 'text-amber-300'}>+{comp.forcedRipples.length - 2}</span>
                                )}
                              </div>
                            )}
                            {comp.bricks.length > 0 && (
                              <div className="flex flex-wrap items-center gap-1">
                                <span className={`font-semibold ${isLight ? 'text-[#065f46]' : 'text-emerald-300'}`}>Rule Deltas:</span>
                                {comp.bricks.slice(0, 3).map((br) => (
                                  <button
                                    key={br.sample.brick_id}
                                    type="button"
                                    title={br.label}
                                    disabled={!br.sample.node_id}
                                    onClick={() => br.sample.node_id && onSelectNode(br.sample.node_id)}
                                    className={`max-w-[148px] truncate border px-1 ${
                                      isLight ? 'border-[#64748b] bg-[#f1f5f9] text-[#0f172a]' : 'border-slate-700 bg-slate-950 text-slate-200'
                                    } ${br.sample.node_id ? 'hover:border-teal-400 cursor-pointer' : 'cursor-default'}`}
                                  >
                                    {br.label}
                                  </button>
                                ))}
                                {comp.bricks.length > 3 && (
                                  <span className={isLight ? 'text-[#065f46]' : 'text-emerald-300'}>+{comp.bricks.length - 3}</span>
                                )}
                              </div>
                            )}
                            {comp.transfers.length > 0 && (
                              <div className={`truncate text-[9px] font-medium ${isLight ? 'text-[#881337]' : 'text-rose-200'}`} title={comp.transfers.map((t) => `${t.transfer.from_brick_id}→${t.transfer.to_brick_id} (${t.label})`).join(' · ')}>
                                {comp.transfers.slice(0, 2).map((t) => `${t.transfer.from_brick_id}→${t.transfer.to_brick_id} (${t.label})`).join(' · ')}
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })()}
                  <div className="flex flex-wrap items-center gap-1">
                    {onStepAgentTimeline && (
                      <button
                        type="button"
                        onClick={() => onStepAgentTimeline({ index: 0 })}
                        aria-label="First tour or chronicle step"
                        className={`min-h-6 border px-1.5 py-0.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400 ${
                          isLight ? 'border-[#94a3b8] bg-[#f1f5f9] text-[#0f172a]' : 'border-slate-700 bg-slate-900 text-slate-200 hover:border-teal-400'
                        }`}
                      >
                        |&lt;
                      </button>
                    )}
                    {onStepAgentTimeline && (
                      <button
                        type="button"
                        onClick={() => onStepAgentTimeline(-1)}
                        aria-label="Previous tour or chronicle step"
                        className={`min-h-6 border px-2 py-0.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400 ${
                          isLight ? 'border-[#94a3b8] bg-[#f1f5f9] text-[#0f172a]' : 'border-slate-700 bg-slate-900 text-slate-200 hover:border-teal-400'
                        }`}
                      >
                        Prev
                      </button>
                    )}
                    {onToggleAgentPlay && (
                      <button
                        type="button"
                        onClick={onToggleAgentPlay}
                        aria-label={agentTimelinePlaying ? 'Pause walkthrough' : 'Play walkthrough'}
                        className={`flex min-h-6 items-center gap-1 border px-2 py-0.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400 ${
                          isLight
                            ? 'border-[#0d9488] bg-[#ccfbf1] font-semibold text-[#115e59]'
                            : 'border-teal-500/40 bg-teal-950/70 text-teal-200 hover:border-teal-300'
                        }`}
                      >
                        {agentTimelinePlaying ? (
                          <Pause className="h-3 w-3" />
                        ) : (
                          <Play className="h-3 w-3" />
                        )}
                        {agentTimelinePlaying ? 'Pause' : 'Play'}
                      </button>
                    )}
                    {onStepAgentTimeline && (
                      <button
                        type="button"
                        onClick={() => onStepAgentTimeline(1)}
                        aria-label="Next tour or chronicle step"
                        className={`min-h-6 border px-2 py-0.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400 ${
                          isLight ? 'border-[#94a3b8] bg-[#f1f5f9] text-[#0f172a]' : 'border-slate-700 bg-slate-900 text-slate-200 hover:border-teal-400'
                        }`}
                      >
                        Next
                      </button>
                    )}
                    {onStepAgentTimeline && (
                      <button
                        type="button"
                        onClick={() =>
                          onStepAgentTimeline({ index: Math.max(0, agentTimelineItems.length - 1) })
                        }
                        aria-label="Last tour or chronicle step"
                        className={`min-h-6 border px-1.5 py-0.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400 ${
                          isLight ? 'border-[#94a3b8] bg-[#f1f5f9] text-[#0f172a]' : 'border-slate-700 bg-slate-900 text-slate-200 hover:border-teal-400'
                        }`}
                      >
                        &gt;|
                      </button>
                    )}
                    {curStep.substeps.length > 0 && (
                      <button
                        type="button"
                        aria-expanded={showHudSubsteps}
                        onClick={() => setShowHudSubsteps((v) => !v)}
                        className={`min-h-6 border px-2 py-0.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400 ${
                          isLight ? 'border-[#0284c7] bg-[#e0f2fe] text-[#0c4a6e]' : 'border-sky-500/40 bg-sky-950/60 text-sky-200'
                        }`}
                      >
                        {showHudSubsteps ? 'Hide' : 'Substeps'} ({curStep.substeps.length})
                      </button>
                    )}
                    {onExitAgentTimeline && (
                      <button
                        type="button"
                        onClick={onExitAgentTimeline}
                        aria-label="Exit tour or chronicle playback"
                        className={`min-h-6 border px-2 py-0.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400 ${
                          isLight
                            ? 'border-[#be123c] bg-[#ffe4e6] text-[#881337]'
                            : 'border-rose-500/40 bg-rose-950/70 text-rose-200 hover:border-rose-300'
                        }`}
                      >
                        Exit
                      </button>
                    )}
                  </div>
                  {showHudSubsteps && curStep.substeps.length > 0 && (
                    <ol className="max-h-24 list-decimal space-y-0.5 overflow-y-auto pl-4 font-sans text-[10px] text-slate-300">
                      {curStep.substeps.map((sub, idx) => (
                        <li key={idx}>{sub}</li>
                      ))}
                    </ol>
                  )}
                </div>
              );
            })()}
          </div>
        )}

        {/* Animated Request Packet Trace Narrator HUD */}
        {activeTraceChain && traceHopIds.length > 0 && (
          <div className="max-w-md border border-amber-400/50 bg-slate-950/95 p-3 font-mono text-xs shadow-2xl backdrop-blur">
          <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-1.5">
            <span className="flex items-center gap-1.5 font-semibold text-amber-300">
              <Play className="h-3.5 w-3.5 fill-amber-300" />
              Live 3D Request Packet Trace ({activeTraceChain.http_method} {activeTraceChain.http_path})
            </span>
            {onExitTrace && (
              <button
                type="button"
                onClick={onExitTrace}
                aria-label="Exit 3D request trace"
                className="text-slate-300 hover:text-slate-100"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
          <p className="mt-1.5 font-sans text-[11px] leading-relaxed text-slate-200">
            Follow the glowing packet from <strong className="text-blue-300">Display UI</strong>{' '}
            down through typed hooks/HTTP routes into{' '}
            <strong className="text-sky-300">Backend Manipulation</strong> and{' '}
            <strong className="text-teal-300">SQL Bedrock</strong>. Click any hop to inspect its code without moving your camera:
          </p>
          <div className="mt-2 flex max-h-28 flex-wrap gap-1 overflow-y-auto pr-1">
            {traceHopIds.map((hid, idx) => {
              const hopNode = nodesById.get(hid);
              const isCur = hid === selectedNodeId;
              return (
                <button
                  key={hid}
                  type="button"
                  onClick={() => onSelectNode(hid)}
                  className={`border px-1.5 py-0.5 text-[10px] ${
                    isCur
                      ? isLight
                        ? 'border-[#d97706] bg-[#fef3c7] font-semibold text-[#78350f]'
                        : 'border-amber-300 bg-amber-500/25 text-amber-100'
                      : 'border-slate-700 bg-slate-900 text-slate-200 hover:border-teal-400'
                  }`}
                >
                  {idx + 1}. {hopNode?.label ?? hid}
                </button>
              );
            })}
          </div>
        </div>
      )}
      </div>

      {/* Camera / Keyboard / Legend Bar */}
      <div className="absolute bottom-3 left-4 right-4 flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-3 bg-slate-950/90 px-3 py-1.5 font-mono text-[11px] text-slate-200 backdrop-blur">
          {legendItems.map((item) => (
            <span key={item.label} className="flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full" style={{ backgroundColor: item.color }} />
              {item.label}
            </span>
          ))}
          <span
            className="flex flex-wrap items-center gap-2.5 border-l border-slate-700/80 pl-2.5"
            title="Static AST/route edge verification states (never implies runtime execution)"
          >
            {edgeLegendItems.map((edgeItem) => {
              const borderStyle =
                edgeItem.pattern === 'dashed'
                  ? 'border-dashed'
                  : edgeItem.pattern === 'dotted'
                    ? 'border-dotted'
                    : edgeItem.pattern === 'broken_gap'
                      ? 'border-double'
                      : 'border-solid';
              return (
                <span key={edgeItem.verification} className="flex items-center gap-1">
                  <span
                    className={`inline-block w-3.5 border-t-2 ${borderStyle}`}
                    style={{ borderColor: edgeItem.color }}
                  />
                  {edgeItem.label}: {edgeItem.count}
                </span>
              );
            })}
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 border border-slate-300" />{' '}
            {polygonMode === 'atomic' ? 'hollow = unwired' : 'wireframe = unwired'}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {onTriggerWhatsThis && (
            <button
              type="button"
              onClick={triggerWhatsThisSnapshot}
              aria-label="What's This — sync live 3D X-Ray to MCP and open annotated vision card"
              title="Zero copy-paste Human <-> Vision/MCP Bridge: sync live cluster/node X-Ray & annotated PNG [W]"
              className="flex items-center gap-1 border border-teal-400/60 bg-teal-500/20 px-2.5 py-1 font-mono text-xs font-medium text-teal-200 hover:bg-teal-500/30"
            >
              <Sparkles className="h-3.5 w-3.5" />
              What&apos;s This? [W]
            </button>
          )}
          {onOpenAskAi && (
            <button
              type="button"
              onClick={onOpenAskAi}
              aria-label="Ask Wythe On-Device AI about this 3D view"
              title="Ask Apple Intelligence, Chrome Gemini Nano, or Local OpenAI /v1 directly about this view [A]"
              className="flex items-center gap-1 border border-sky-400/60 bg-sky-500/20 px-2.5 py-1 font-mono text-xs font-medium text-sky-200 hover:bg-sky-500/30"
            >
              <Bot className="h-3.5 w-3.5" />
              Ask AI [A]
            </button>
          )}
          {onTogglePolygonMode && (
            <button
              type="button"
              onClick={onTogglePolygonMode}
              className="border border-slate-700 bg-slate-900/90 px-2.5 py-1 font-mono text-xs text-slate-200 hover:border-teal-400 hover:text-teal-300"
            >
              {polygonMode === 'atomic' ? 'Mode: Atomic [P]' : 'Mode: Simple [P]'}
            </button>
          )}
          {selectedNodeId && (
            <>
              {onToggleWorkingSetNode && (
                <button
                  type="button"
                  onClick={() => onToggleWorkingSetNode(selectedNodeId)}
                  aria-label={workingSetIds?.has(selectedNodeId) ? 'Remove selected node from working set' : 'Add selected node to working set'}
                  className={`border px-2.5 py-1 font-mono text-xs ${
                    workingSetIds?.has(selectedNodeId)
                      ? 'border-teal-400/60 bg-teal-950/80 text-teal-200'
                      : 'border-slate-600 bg-slate-900/90 text-slate-200 hover:border-teal-400'
                  }`}
                >
                  {workingSetIds?.has(selectedNodeId) ? 'In Set ✓' : '+ Set'}
                </button>
              )}
              {onTogglePinNode && (
                <button
                  type="button"
                  onClick={() => onTogglePinNode(selectedNodeId, positions.get(selectedNodeId))}
                  aria-label={
                    pinnedPositions && selectedNodeId in pinnedPositions
                      ? 'Unpin selected node position'
                      : 'Pin selected node position across layout changes'
                  }
                  className={`border px-2.5 py-1 font-mono text-xs ${
                    pinnedPositions && selectedNodeId in pinnedPositions
                      ? 'border-amber-400/60 bg-amber-950/80 text-amber-200'
                      : 'border-slate-600 bg-slate-900/90 text-slate-200 hover:border-amber-400'
                  }`}
                >
                  {pinnedPositions && selectedNodeId in pinnedPositions ? 'Pinned ★' : 'Pin'}
                </button>
              )}
              <button
                type="button"
                onClick={centerCameraOnSelected}
                aria-label="Center camera on selected node"
                title="Opt-in: smoothly center orbit pivot on selected node without changing zoom angle"
                className="flex items-center gap-1 border border-sky-500/40 bg-sky-950/80 px-2.5 py-1 font-mono text-xs text-sky-200 hover:border-sky-400"
              >
                <Crosshair className="h-3 w-3" />
                Center [M]
              </button>
              <button
                type="button"
                onClick={() => onSelectNode(null)}
                aria-label="Clear selected node"
                className="border border-rose-500/40 bg-rose-950/80 px-2.5 py-1 font-mono text-xs text-rose-200 hover:border-rose-400 hover:text-rose-100"
              >
                Clear (Esc)
              </button>
            </>
          )}
          {onResetOverview &&
            (workingSetActive || compactVisible || flatten2D || (collapsedGroups?.size ?? 0) > 0 || Object.keys(pinnedPositions ?? {}).length > 0) && (
              <button
                type="button"
                onClick={onResetOverview}
                aria-label="Reset working set and layout overrides to full overview"
                className="border border-slate-600 bg-slate-900/90 px-2.5 py-1 font-mono text-xs text-slate-200 hover:border-teal-400"
              >
                Reset overview
              </button>
            )}
          <button
            type="button"
            onClick={() => {
              cameraSweepRef.current = null;
              onHumanInputYieldRef.current?.('pointerdown');
              stepSelection(-1);
            }}
            aria-label="Select previous node in 3D atlas"
            className="border border-slate-700 bg-slate-900/90 px-2.5 py-1 font-mono text-xs text-slate-200 hover:border-teal-400 hover:text-teal-300"
          >
            ← Prev
          </button>
          <button
            type="button"
            onClick={() => {
              cameraSweepRef.current = null;
              onHumanInputYieldRef.current?.('pointerdown');
              stepSelection(1);
            }}
            aria-label="Select next node in 3D atlas"
            className="border border-slate-700 bg-slate-900/90 px-2.5 py-1 font-mono text-xs text-slate-200 hover:border-teal-400 hover:text-teal-300"
          >
            Next →
          </button>
          <button
            type="button"
            onClick={() => {
              cameraSweepRef.current = null;
              onHumanInputYieldRef.current?.('pointerdown');
              setFitSerial((s) => s + 1);
            }}
            className="border border-slate-700 bg-slate-900/90 px-2.5 py-1 font-mono text-xs text-slate-200 hover:border-teal-400 hover:text-teal-300"
          >
            Fit view ({visibleNodes.length} nodes)
          </button>
          {onToggleFullscreen && (
            <button
              type="button"
              onClick={onToggleFullscreen}
              aria-label={isFullscreen ? 'Exit fullscreen 3D mode' : 'Enter fullscreen 3D mode'}
              className="flex items-center gap-1.5 border border-teal-500/50 bg-teal-500/15 px-2.5 py-1 font-mono text-xs text-teal-300 hover:bg-teal-500/25"
            >
              {isFullscreen ? (
                <>
                  <Minimize2 className="h-3.5 w-3.5" />
                  Exit Fullscreen [F]
                </>
              ) : (
                <>
                  <Maximize2 className="h-3.5 w-3.5" />
                  Fullscreen [F]
                </>
              )}
            </button>
          )}
        </div>
      </div>

      {hoverTip && (
        <div
          style={{ left: hoverTip.x, top: hoverTip.y }}
          className="pointer-events-none absolute z-20 border border-slate-700 bg-slate-950/95 px-2.5 py-1.5 font-mono text-xs shadow-xl"
        >
          <div className="font-semibold text-slate-100">{hoverTip.label}</div>
          <div className="text-[11px] text-slate-300">
            {hoverTip.tier} · {hoverTip.subkind} · {hoverTip.cluster}
            {hoverTip.metrics} · <span className="text-teal-300">{hoverTip.status}</span>
          </div>
        </div>
      )}
    </div>
  );
}
