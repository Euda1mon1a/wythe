/**
 * Plugin status model for the GUI (#148). Pure functions over the `GET /api/v1/plugins`
 * inventory and a scan's `plugin_runs`, so the header pill, the Plugins drawer, the Hub map
 * empty state and the node inspector all use the same words as `wythe plugins`.
 *
 * No imports: compiled and tested under `npm run test:scene` with plain Node.
 */

export type PluginState = 'active' | 'blocked' | 'failed' | 'disabled' | 'shadowed' | 'available';
export type PluginRunOutcome = 'ran' | 'failed' | 'disabled' | 'blocked' | 'on_demand';
export type PluginTone = 'teal' | 'amber' | 'rose' | 'slate' | 'sky';
export type PluginGroupKey = 'attention' | 'active' | 'off' | 'available';

export interface PluginRow {
  name: string;
  state: PluginState;
  origin?: string | null;
  kind?: string | null;
  version?: string;
  description?: string;
  distribution?: string | null;
  reason?: string;
  next_step?: string;
  command?: string;
  adds?: string[];
  views?: string[];
}

export interface PluginInventoryLike {
  wythe_version?: string;
  needs_attention: number;
  counts?: Partial<Record<PluginState, number>>;
  plugins?: PluginRow[];
  problems?: PluginRow[];
  available?: PluginRow[];
}

export interface PluginRunLike {
  name: string;
  outcome: PluginRunOutcome;
  phases?: string[];
  finding_count?: number;
  note?: string;
}

export interface PluginStateMeta {
  label: string;
  tone: PluginTone;
  meaning: string;
  group: PluginGroupKey;
}

export const PLUGIN_STATE_META: Record<PluginState, PluginStateMeta> = {
  active: { label: 'Active', tone: 'teal', meaning: 'Installed, trusted and running.', group: 'active' },
  blocked: {
    label: 'Blocked',
    tone: 'amber',
    meaning: 'Installed, but Wythe refused to load it.',
    group: 'attention',
  },
  failed: {
    label: 'Failed',
    tone: 'rose',
    meaning: 'Installed and trusted, but it crashed while loading.',
    group: 'attention',
  },
  disabled: { label: 'Disabled', tone: 'slate', meaning: 'Switched off on purpose.', group: 'off' },
  shadowed: {
    label: 'Duplicate',
    tone: 'slate',
    meaning: 'Another plugin with the same name is in use.',
    group: 'off',
  },
  available: {
    label: 'Not installed',
    tone: 'sky',
    meaning: 'Ships with Wythe; install it to use it.',
    group: 'available',
  },
};

export const PLUGIN_GROUPS: readonly { key: PluginGroupKey; title: string }[] = [
  { key: 'attention', title: 'Needs attention' },
  { key: 'active', title: 'Active' },
  { key: 'off', title: 'Disabled or not loaded' },
  { key: 'available', title: 'Available, not installed' },
];

/** Same folding as the backend's `normalize_plugin_name`. */
export function normalizePluginName(name: string): string {
  const folded = name.trim().toLowerCase().replace(/[-_.\s]+/g, '-').replace(/^-+|-+$/g, '');
  return folded.startsWith('wythe-plugin-') ? folded.slice('wythe-plugin-'.length) : folded;
}

export function needsAttention(state: PluginState): boolean {
  return PLUGIN_STATE_META[state].group === 'attention';
}

export function allPluginRows(inv: PluginInventoryLike): PluginRow[] {
  return [...(inv.plugins ?? []), ...(inv.problems ?? []), ...(inv.available ?? [])];
}

export function groupPluginRows(
  inv: PluginInventoryLike,
): { key: PluginGroupKey; title: string; rows: PluginRow[] }[] {
  const rows = allPluginRows(inv);
  return PLUGIN_GROUPS.map((g) => ({
    ...g,
    rows: rows
      .filter((r) => PLUGIN_STATE_META[r.state].group === g.key)
      .sort((a, b) => a.name.localeCompare(b.name)),
  })).filter((g) => g.rows.length > 0);
}

export function pluginSummaryLabel(inv: PluginInventoryLike): { text: string; tone: PluginTone; attention: boolean } {
  if (inv.needs_attention > 0) {
    const n = inv.needs_attention;
    return { text: `${n} ${n === 1 ? 'needs' : 'need'} attention`, tone: 'amber', attention: true };
  }
  const active = inv.counts?.active ?? (inv.plugins ?? []).filter((p) => p.state === 'active').length;
  return { text: `${active} active`, tone: 'teal', attention: false };
}

export function findPluginRow(inv: PluginInventoryLike | undefined, name: string): PluginRow | undefined {
  if (!inv) return undefined;
  const key = normalizePluginName(name);
  return allPluginRows(inv).find(
    (r) =>
      normalizePluginName(r.name) === key ||
      (r.distribution != null && normalizePluginName(r.distribution) === key),
  );
}

export function indexPluginRuns(runs: readonly PluginRunLike[] | undefined): Map<string, PluginRunLike> {
  const out = new Map<string, PluginRunLike>();
  for (const r of runs ?? []) out.set(normalizePluginName(r.name), r);
  return out;
}

/** "This scan" column text for one plugin. */
export function describePluginRun(run: PluginRunLike | undefined): string {
  if (!run) return 'Not in this scan';
  switch (run.outcome) {
    case 'ran': {
      const n = run.finding_count ?? 0;
      return n === 0 ? 'Ran · no findings' : `Ran · ${n} finding${n === 1 ? '' : 's'}`;
    }
    case 'on_demand':
      return 'On demand';
    case 'failed':
      return 'Failed this scan';
    case 'disabled':
      return 'Skipped (disabled)';
    case 'blocked':
      return 'Did not run (blocked)';
    default:
      return 'Unknown';
  }
}

export interface PluginGuidance {
  state: PluginState | 'unknown';
  title: string;
  body: string;
  command?: string;
}

/** What to tell the user when a plugin-provided view is missing, by the plugin's real state. */
export function viewPluginGuidance(
  inv: PluginInventoryLike | undefined,
  pluginName: string,
  viewTitle: string,
): PluginGuidance {
  const row = findPluginRow(inv, pluginName);
  if (!row) {
    return {
      state: 'unknown',
      title: `${viewTitle} needs a plugin`,
      body: `This view comes from the ${pluginName} plugin. Open Plugins to see whether it is installed.`,
    };
  }
  const command = row.command || undefined;
  switch (row.state) {
    case 'available':
      return {
        state: row.state,
        title: `${viewTitle} needs a plugin`,
        body: `${row.name} ships with Wythe but is not installed. From a Wythe checkout, install it in the same environment as Wythe, then restart wythe serve.`,
        command,
      };
    case 'blocked':
      return {
        state: row.state,
        title: `${row.name} is installed but blocked`,
        body: `Wythe refused to load it: ${row.reason ?? 'untrusted install location'}. Install it into the same environment as Wythe, then restart. Do not use --allow-local-plugins to get around this.`,
        command,
      };
    case 'failed':
      return {
        state: row.state,
        title: `${row.name} failed to load`,
        body: `${row.reason ?? 'The plugin raised while loading.'} ${row.next_step ?? ''}`.trim(),
      };
    case 'disabled':
    case 'shadowed':
      return {
        state: row.state,
        title: `${row.name} is ${row.state === 'disabled' ? 'switched off' : 'not loaded'}`,
        body: row.next_step || PLUGIN_STATE_META[row.state].meaning,
      };
    default:
      return {
        state: row.state,
        title: `${viewTitle} is not available for this target`,
        body: `${row.name} is active but did not offer this view. Rescan the target, or check the wythe serve log.`,
      };
  }
}
