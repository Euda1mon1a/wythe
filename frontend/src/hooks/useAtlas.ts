/**
 * TanStack Query hooks for Truth Atlas read and audited-mutation flows.
 */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  atlasApi,
  type AskWytheRequest,
  type AuditRulingCreate,
  type PolicyVocabularyCreate,
  type PolicyVocabularyUpdate,
  type RatchetCaptureRequest,
  type RulePolicyUpdate,
  type TargetProjectCreate,
  type TruthAtlasReport,
  type UiFocusStatePayload,
} from '@/api/atlas';
import { ApiRequestError } from '@/lib/api';
import { scanViewQuery } from '@/lib/wytheScanView';

export const atlasKeys = {
  targets: ['targets'] as const,
  scan: (slug: string) => ['scan', slug] as const,
  scanStatus: (slug: string) => ['scan-status', slug] as const,
  history: (slug: string) => ['history', slug] as const,
  compare: (slug: string, baseId: number, headId: number) =>
    ['compare', slug, baseId, headId] as const,
  diff: (slug: string, baseRef: string) => ['diff', slug, baseRef] as const,
  governanceBundle: (slug: string) => ['governance-bundle', slug] as const,
  baselines: (slug: string) => ['baselines', slug] as const,
  rules: ['rules'] as const,
  vocabularies: ['vocabularies'] as const,
  rulings: (slug: string) => ['rulings', slug] as const,
  source: (slug: string, relPath: string, line: number) =>
    ['source', slug, relPath, line] as const,
  nodeStrata: (slug: string, nodeId: string, zoom: 2 | 3, unfilteredIr: boolean) =>
    ['node-strata', slug, nodeId, zoom, unfilteredIr] as const,
  viewportState: (slug: string, sessionId?: string | null) =>
    ['viewport-state', slug, sessionId ?? ''] as const,
  healthz: ['healthz'] as const,
  slots: ['adapter-slots'] as const,
  plugins: ['adapter-plugins'] as const,
  pluginInventory: ['plugin-inventory'] as const,
  scanViews: (slug: string) => ['scan-views', slug] as const,
  scanView: (slug: string, viewKey: string, digest: string) =>
    ['scan-view', slug, viewKey, digest] as const,
  profiles: ['stack-profiles'] as const,
};

export const WYTHE_STATIC_VERSION = '0.2.11';

export function useWytheVersion() {
  return useQuery({
    queryKey: atlasKeys.healthz,
    queryFn: async () => {
      try {
        const res = await atlasApi.getHealthz();
        return {
          status: res.status || 'ok',
          version: res.version?.trim() || WYTHE_STATIC_VERSION,
        };
      } catch {
        return {
          status: 'offline',
          version: WYTHE_STATIC_VERSION,
        };
      }
    },
    initialData: { status: 'ok', version: WYTHE_STATIC_VERSION },
    initialDataUpdatedAt: 0,
    staleTime: 60_000,
    retry: false,
    refetchOnWindowFocus: false,
  });
}

export function useTargets() {
  return useQuery({
    queryKey: atlasKeys.targets,
    queryFn: () => atlasApi.listTargets(),
  });
}

export function useTargetScan(slug: string) {
  return useQuery({
    queryKey: atlasKeys.scan(slug),
    queryFn: () => atlasApi.getScan(slug),
    enabled: Boolean(slug),
    // A scan that failed is reported at once: each automatic retry would repeat the whole scan.
    retry: (failures, err) => !(err instanceof ApiRequestError) && failures < 3,
  });
}

/** Whether the server is scanning this target now, and its last completed scan (#159). */
export function useScanStatus(slug: string, enabled: boolean) {
  return useQuery({
    queryKey: atlasKeys.scanStatus(slug),
    queryFn: () => atlasApi.getScanStatus(slug),
    enabled: Boolean(slug) && enabled,
    staleTime: 0,
    refetchInterval: 2_000,
    retry: false,
  });
}

/** Structured views enabled plugins can derive from this target's scan (#146). */
export function useScanViews(slug: string) {
  return useQuery({
    queryKey: atlasKeys.scanViews(slug),
    queryFn: () => atlasApi.listScanViews(slug),
    enabled: Boolean(slug),
    staleTime: 60_000,
  });
}

/** One plugin view of exactly the scan `scanDigest` names; any other scan is an error (#156). */
export function useScanView(slug: string, viewKey: string, scanDigest: string, enabled: boolean) {
  return useQuery({
    ...scanViewQuery(atlasKeys.scanView(slug, viewKey, scanDigest), scanDigest, () =>
      atlasApi.getScanView(slug, viewKey, scanDigest),
    ),
    enabled: Boolean(slug && viewKey && scanDigest) && enabled,
  });
}

/** Load the current scan after a digest mismatch, then its views. */
export function useReloadScan(slug: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async () => {
      const shown = () => qc.getQueryData<TruthAtlasReport>(atlasKeys.scan(slug))?.content_digest;
      const before = shown();
      await qc.refetchQueries({ queryKey: atlasKeys.scan(slug), exact: true });
      // A new digest gives each view a new key, which fetches by itself.
      if (shown() === before) await qc.refetchQueries({ queryKey: ['scan-view', slug] });
    },
  });
}

export function useScanHistory(slug: string) {
  return useQuery({
    queryKey: atlasKeys.history(slug),
    queryFn: () => atlasApi.getScanHistory(slug),
    enabled: Boolean(slug),
  });
}

export function useRules() {
  return useQuery({
    queryKey: atlasKeys.rules,
    queryFn: () => atlasApi.listRules(),
  });
}

export function useAdapterSlots() {
  return useQuery({
    queryKey: atlasKeys.slots,
    queryFn: () => atlasApi.listAdapterSlots(),
  });
}

export function usePlugins() {
  return useQuery({
    queryKey: atlasKeys.plugins,
    queryFn: () => atlasApi.listPlugins(),
  });
}

/** Plugin inventory (#148). It only changes when `wythe serve` restarts, so cache it. */
export function usePluginInventory() {
  return useQuery({
    queryKey: atlasKeys.pluginInventory,
    queryFn: () => atlasApi.getPluginInventory(),
    staleTime: 5 * 60_000,
  });
}

export function useStackProfiles() {
  return useQuery({
    queryKey: atlasKeys.profiles,
    queryFn: () => atlasApi.listStackProfiles(),
  });
}

export function useTriggerScan(slug: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => atlasApi.triggerScan(slug),
    onSuccess: (fresh) => {
      qc.setQueryData(atlasKeys.scan(slug), fresh);
      void qc.invalidateQueries({ queryKey: atlasKeys.history(slug) });
    },
  });
}

export function useUpdateRule(activeSlug: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ code, payload }: { code: string; payload: RulePolicyUpdate }) =>
      atlasApi.updateRule(code, payload),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: atlasKeys.rules });
      if (activeSlug) {
        void qc.invalidateQueries({ queryKey: atlasKeys.scan(activeSlug) });
      }
    },
  });
}

export function useCreateRuling(slug: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: AuditRulingCreate) => atlasApi.createRuling(slug, payload),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: atlasKeys.rulings(slug) });
      void qc.invalidateQueries({ queryKey: atlasKeys.scan(slug) });
    },
  });
}

export function useCaptureRatchet(slug: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: RatchetCaptureRequest) =>
      atlasApi.captureBaselines(slug, payload),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: atlasKeys.baselines(slug) });
      void qc.invalidateQueries({ queryKey: atlasKeys.scan(slug) });
    },
  });
}

export function useRegisterTarget() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: TargetProjectCreate) => atlasApi.registerTarget(payload),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: atlasKeys.targets });
    },
  });
}

export function useDetectStack() {
  return useMutation({
    mutationFn: (repoPath: string) => atlasApi.detectStack(repoPath),
  });
}

export function useVocabularies() {
  return useQuery({
    queryKey: atlasKeys.vocabularies,
    queryFn: () => atlasApi.listVocabularies(),
  });
}

export function useCreateVocabulary(activeSlug: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: PolicyVocabularyCreate) => atlasApi.createVocabulary(payload),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: atlasKeys.vocabularies });
      if (activeSlug) {
        void qc.invalidateQueries({ queryKey: atlasKeys.scan(activeSlug) });
      }
    },
  });
}

export function useUpdateVocabulary(activeSlug: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, payload }: { id: number; payload: PolicyVocabularyUpdate }) =>
      atlasApi.updateVocabulary(id, payload),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: atlasKeys.vocabularies });
      if (activeSlug) {
        void qc.invalidateQueries({ queryKey: atlasKeys.scan(activeSlug) });
      }
    },
  });
}

export function useScanDiff(slug: string, baseRef: string) {
  return useQuery({
    queryKey: atlasKeys.diff(slug, baseRef),
    queryFn: () => atlasApi.getScanDiff(slug, baseRef),
    enabled: Boolean(slug && baseRef),
  });
}

export function useCompareSnapshots(
  slug: string,
  baseId: number | null,
  headId: number | null,
) {
  return useQuery({
    queryKey: atlasKeys.compare(slug, baseId ?? 0, headId ?? 0),
    queryFn: () => atlasApi.compareSnapshots(slug, baseId!, headId!),
    enabled: Boolean(slug && baseId && headId && baseId !== headId),
  });
}

export function useGovernanceBundle(slug: string) {
  return useQuery({
    queryKey: atlasKeys.governanceBundle(slug),
    queryFn: () => atlasApi.getGovernanceBundle(slug),
    enabled: Boolean(slug),
  });
}

export function useSyncGovernanceBundle(slug: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (direction: 'export' | 'import') =>
      atlasApi.syncGovernanceBundle(slug, direction),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: atlasKeys.governanceBundle(slug) });
      void qc.invalidateQueries({ queryKey: atlasKeys.rules });
      void qc.invalidateQueries({ queryKey: atlasKeys.vocabularies });
      void qc.invalidateQueries({ queryKey: atlasKeys.scan(slug) });
    },
  });
}

export function useDownloadSarif(slug: string) {
  return useMutation({
    mutationFn: () => atlasApi.getScanSarif(slug),
  });
}

export function useDownloadOpenLineage(slug: string) {
  return useMutation({
    mutationFn: () => atlasApi.getScanOpenLineage(slug),
  });
}

export function useFetchLlmsBrief(slug: string) {
  return useMutation({
    mutationFn: () => atlasApi.getScanLlmsBrief(slug),
  });
}

export function useFetchContextCone(slug: string) {
  return useMutation({
    mutationFn: (input: string | { query: string; maxNodes?: number; full?: boolean }) =>
      typeof input === 'string'
        ? atlasApi.getScanContextCone(slug, input)
        : atlasApi.getScanContextCone(slug, input.query, {
            maxNodes: input.maxNodes,
            full: input.full,
          }),
  });
}

export function useSourceSnippet(slug: string, relPath: string, line: number, enabled = true) {
  return useQuery({
    queryKey: atlasKeys.source(slug, relPath, line),
    queryFn: () => atlasApi.getScanSourceSnippet(slug, relPath, line, 12),
    enabled: Boolean(slug && relPath && enabled),
  });
}

export function useNodeStrata(
  slug: string,
  nodeId: string | null,
  zoom: 2 | 3,
  unfilteredIr = false,
  enabled = false,
) {
  return useQuery({
    queryKey: atlasKeys.nodeStrata(slug, nodeId ?? '', zoom, unfilteredIr),
    queryFn: () => atlasApi.getNodeStrata(slug, nodeId!, zoom, unfilteredIr),
    enabled: Boolean(slug && nodeId && enabled),
    retry: false,
  });
}

export function useViewportState(
  slug: string,
  enabled = true,
  sessionId?: string | null,
  options?: {
    clientId?: string;
    selectedEdgeId?: string | null;
    selectedFindingId?: string | null;
    followState?: 'following' | 'paused';
  },
) {
  return useQuery({
    queryKey: atlasKeys.viewportState(slug, sessionId),
    queryFn: () =>
      atlasApi.getViewportState(slug, {
        ...(sessionId ? { sessionId } : {}),
        ...(options?.clientId ? { clientId: options.clientId } : {}),
        actor: 'human',
        ...(options?.selectedEdgeId ? { selectedEdgeId: options.selectedEdgeId } : {}),
        ...(options?.selectedFindingId
          ? { selectedFindingId: options.selectedFindingId }
          : {}),
        ...(options?.followState ? { followState: options.followState } : {}),
      }),
    enabled: Boolean(slug && enabled),
    retry: false,
  });
}

export function useSyncUiFocus() {
  return useMutation({
    mutationFn: (payload: UiFocusStatePayload) => atlasApi.syncUiFocus(payload),
  });
}

export function useFetchUiFocus() {
  return useMutation({
    mutationFn: (
      input?:
        | string
        | {
            targetSlug?: string;
            sessionId?: string | null;
            clientId?: string | null;
            selectedEdgeId?: string | null;
            selectedFindingId?: string | null;
            followState?: 'following' | 'paused' | null;
          },
    ) => {
      if (!input || typeof input === 'string') {
        return atlasApi.getUiFocus(input);
      }
      return atlasApi.getUiFocus(input.targetSlug, {
        sessionId: input.sessionId,
        clientId: input.clientId,
        actor: 'human',
        selectedEdgeId: input.selectedEdgeId,
        selectedFindingId: input.selectedFindingId,
        followState: input.followState,
      });
    },
  });
}

export function useAskEngines(localBaseUrl?: string, enabled = true) {
  return useQuery({
    queryKey: ['ask-engines', localBaseUrl ?? ''] as const,
    queryFn: () => atlasApi.listAskEngines(localBaseUrl || undefined),
    enabled,
  });
}

export function useAskWythe() {
  return useMutation({
    mutationFn: (payload: AskWytheRequest) => atlasApi.askWythe(payload),
  });
}
