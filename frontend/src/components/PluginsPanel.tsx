'use client';

import { useRef, useState } from 'react';
import { Check, CircleCheck, CircleX, Copy, Download, Layers, PowerOff, Puzzle, ShieldAlert, X } from 'lucide-react';
import type { PluginInventory, PluginRunSummary } from '@/api/atlas';
import { useDialogFocusTrap } from '@/lib/wytheDialogFocus';
import {
  PLUGIN_STATE_META,
  describePluginRun,
  groupPluginRows,
  indexPluginRuns,
  normalizePluginName,
  pluginSummaryLabel,
  type PluginRow,
  type PluginState,
  type PluginTone,
} from '@/lib/wythePlugins';

const TONE_CLASSES: Record<PluginTone, string> = {
  teal: 'border-teal-500/40 bg-teal-500/10 text-teal-200',
  amber: 'border-amber-500/60 bg-amber-500/15 text-amber-200',
  rose: 'border-rose-500/60 bg-rose-500/15 text-rose-200',
  slate: 'border-slate-700 bg-slate-900 text-slate-300',
  sky: 'border-sky-500/40 bg-sky-500/10 text-sky-200',
};

const STATE_ICONS: Record<PluginState, typeof Check> = {
  active: CircleCheck,
  blocked: ShieldAlert,
  failed: CircleX,
  disabled: PowerOff,
  shadowed: Layers,
  available: Download,
};

/** State as text plus icon, never colour alone. */
export function PluginStateBadge({ state }: { state: PluginState }) {
  const meta = PLUGIN_STATE_META[state];
  const Icon = STATE_ICONS[state];
  return (
    <span
      title={meta.meaning}
      className={`inline-flex items-center gap-1 border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${TONE_CLASSES[meta.tone]}`}
    >
      <Icon className="h-3 w-3" aria-hidden="true" />
      {meta.label}
    </span>
  );
}

/** Header button: "Plugins · 12 active", amber "Plugins · 2 need attention" when anything is wrong. */
export function PluginSummaryPill({
  inventory,
  isLoading,
  onOpen,
}: {
  inventory: PluginInventory | undefined;
  isLoading: boolean;
  onOpen: () => void;
}) {
  const summary = inventory ? pluginSummaryLabel(inventory) : null;
  const tone = summary?.tone ?? 'slate';
  const text = isLoading ? 'checking…' : summary?.text ?? 'unavailable';
  return (
    <button
      type="button"
      onClick={onOpen}
      aria-label={`Plugins: ${text}. Open the plugin list`}
      title="Installed, blocked, disabled and available plugins (same list as `wythe plugins`)"
      className={`flex min-h-6 min-w-6 items-center gap-1.5 border px-2.5 py-1 font-mono text-xs hover:brightness-125 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400 ${TONE_CLASSES[tone]}`}
    >
      {summary?.attention ? <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" /> : <Puzzle className="h-3.5 w-3.5" aria-hidden="true" />}
      <span>Plugins · {text}</span>
    </button>
  );
}

function CopyCommand({ command, name }: { command: string; name: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="mt-1 flex items-start gap-1">
      <code className="min-w-0 flex-1 break-all border border-slate-800 bg-slate-900 px-1.5 py-1 text-[10px] text-slate-200">
        {command}
      </code>
      <button
        type="button"
        aria-label={`Copy the command for ${name}`}
        onClick={() => {
          void navigator.clipboard?.writeText(command).then(() => {
            setCopied(true);
            window.setTimeout(() => setCopied(false), 1500);
          });
        }}
        className="inline-flex min-h-6 min-w-6 items-center justify-center border border-slate-700 bg-slate-900 p-1 text-slate-300 hover:border-teal-400 hover:text-teal-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400"
      >
        {copied ? <Check className="h-3.5 w-3.5" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
      </button>
    </div>
  );
}

function PluginRowView({ row, runText }: { row: PluginRow; runText: string }) {
  const showNext = row.state !== 'active' && (row.next_step || row.command);
  return (
    <tr className="border-t border-slate-800 align-top">
      <th scope="row" className="py-2 pr-2 text-left font-normal">
        <div className="font-semibold text-slate-100">{row.name}</div>
        <div className="text-[10px] text-slate-400">
          {row.version && row.version !== 'unknown' ? `v${row.version} · ` : ''}
          {row.description || row.distribution || ''}
        </div>
      </th>
      <td className="py-2 pr-2">
        <PluginStateBadge state={row.state} />
      </td>
      <td className="py-2 pr-2 text-slate-300">{(row.adds ?? []).join('; ') || '—'}</td>
      <td className="py-2 pr-2 text-slate-300">{row.state === 'available' ? '—' : runText}</td>
      <td className="py-2 text-slate-300 [overflow-wrap:anywhere]">
        {row.reason && row.state !== 'active' ? <div className="text-slate-400">{row.reason}</div> : null}
        {showNext && row.next_step ? <div className="mt-0.5">{row.next_step}</div> : null}
        {row.command ? <CopyCommand command={row.command} name={row.name} /> : null}
        {!showNext && !row.command ? '—' : null}
      </td>
    </tr>
  );
}

/** Every plugin in one table, grouped by state (#148). */
export function PluginsDrawer({
  open,
  onClose,
  inventory,
  isLoading,
  error,
  pluginRuns,
  targetSlug,
}: {
  open: boolean;
  onClose: () => void;
  inventory: PluginInventory | undefined;
  isLoading: boolean;
  error: unknown;
  pluginRuns: readonly PluginRunSummary[] | undefined;
  targetSlug: string;
}) {
  const containerRef = useRef<HTMLElement>(null);
  useDialogFocusTrap({ open, containerRef, onClose });
  if (!open) return null;
  const runs = indexPluginRuns(pluginRuns);
  const groups = inventory ? groupPluginRows(inventory) : [];
  const disabledByConfig = inventory?.disabled_by_config ?? [];
  return (
    <aside
      ref={containerRef}
      role="dialog"
      aria-modal="true"
      aria-labelledby="wythe-plugins-title"
      className="fixed inset-y-0 right-0 z-50 flex w-full max-w-3xl flex-col border-l border-teal-500/50 bg-slate-950/95 font-mono text-xs text-slate-200 shadow-2xl backdrop-blur-md"
    >
      <div className="flex items-start justify-between gap-2 border-b border-slate-800 p-4">
        <div>
          <h2 id="wythe-plugins-title" className="flex items-center gap-1.5 text-sm font-semibold text-slate-100">
            <Puzzle className="h-4 w-4 text-teal-300" aria-hidden="true" />
            Plugins
          </h2>
          <p className="mt-1 text-[11px] text-slate-400">
            The same list as <code>wythe plugins</code>. &ldquo;This scan&rdquo; shows what each plugin did in the
            latest scan of <span className="text-teal-300">{targetSlug || 'this target'}</span>.
          </p>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close plugins"
          className="inline-flex min-h-6 min-w-6 items-center justify-center border border-slate-700 bg-slate-900 p-1 text-slate-300 hover:border-teal-400 hover:text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>
      <div className="flex-1 space-y-4 overflow-y-auto p-4">
        {isLoading && <p role="status">Checking installed plugins…</p>}
        {error ? (
          <p role="alert" className="border border-rose-500/50 bg-rose-950/30 p-2 text-rose-200">
            Could not load the plugin list: {error instanceof Error ? error.message : String(error)}
          </p>
        ) : null}
        {disabledByConfig.length > 0 && (
          <p className="text-[11px] text-slate-400">
            Switched off by configuration: {disabledByConfig.join(', ')}
          </p>
        )}
        {groups.map((group) => (
          <table key={group.key} className="w-full table-fixed border-collapse text-left text-[11px]">
            <caption className={`mb-1 text-left text-[11px] font-semibold uppercase tracking-wide ${group.key === 'attention' ? 'text-amber-300' : 'text-slate-300'}`}>
              {group.title} ({group.rows.length})
            </caption>
            <thead className="text-[10px] uppercase text-slate-500">
              <tr>
                <th scope="col" className="w-[22%] pb-1 pr-2 font-normal">Plugin</th>
                <th scope="col" className="w-[12%] pb-1 pr-2 font-normal">State</th>
                <th scope="col" className="w-[22%] pb-1 pr-2 font-normal">Adds</th>
                <th scope="col" className="w-[14%] pb-1 pr-2 font-normal">This scan</th>
                <th scope="col" className="pb-1 font-normal">Next step</th>
              </tr>
            </thead>
            <tbody>
              {group.rows.map((row) => (
                <PluginRowView
                  key={`${row.state}:${row.name}`}
                  row={row}
                  runText={describePluginRun(runs.get(normalizePluginName(row.name)))}
                />
              ))}
            </tbody>
          </table>
        ))}
      </div>
    </aside>
  );
}
