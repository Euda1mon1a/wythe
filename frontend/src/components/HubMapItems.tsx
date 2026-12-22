'use client';

import { ArrowRightLeft, Database, DoorOpen, LayoutPanelLeft, PanelRight, SquareStack } from 'lucide-react';
import type { KeyboardEvent, ReactNode } from 'react';
import {
  describeSurface,
  type DoorRow,
  type HubMapLineage,
  type HubRow,
  type SurfaceRow,
  type TableRow,
} from '@/lib/wytheHubMap';

export interface HubMapItemShellProps {
  id: string;
  active: boolean;
  related: boolean;
  dimmed: boolean;
  isCursor: boolean;
  label: string;
  onActivate: () => void;
  onFocusItem: () => void;
  onKeyDown: (e: KeyboardEvent<HTMLButtonElement>) => void;
  registerRef: (el: HTMLButtonElement | null) => void;
  children: ReactNode;
}

/** One roving-tabindex button; only the cursor item is in the tab order. */
export function HubMapItemShell(props: HubMapItemShellProps) {
  const { active, related, dimmed, isCursor } = props;
  const tone = active
    ? 'border-teal-400 bg-teal-500/15'
    : related
      ? 'border-teal-700 bg-slate-900'
      : 'border-slate-800 bg-slate-950 hover:border-slate-600';
  return (
    <li>
      <button
        ref={props.registerRef}
        type="button"
        data-hub-map-id={props.id}
        aria-pressed={active}
        aria-label={props.label}
        tabIndex={isCursor ? 0 : -1}
        onClick={props.onActivate}
        onFocus={props.onFocusItem}
        onKeyDown={props.onKeyDown}
        className={`w-full min-h-6 border px-2.5 py-2 text-left font-mono text-xs transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400 ${tone} ${
          dimmed ? 'opacity-60' : ''
        }`}
      >
        {props.children}
      </button>
    </li>
  );
}

function Badge({ tone, children }: { tone: 'read' | 'write' | 'muted' | 'warn' | 'block'; children: ReactNode }) {
  const cls = {
    read: 'border-sky-500/50 text-sky-300',
    write: 'border-amber-500/50 text-amber-300',
    muted: 'border-slate-700 text-slate-300',
    warn: 'border-amber-500/40 text-amber-200',
    block: 'border-rose-500/50 text-rose-300',
  }[tone];
  return <span className={`inline-flex items-center border px-1 text-[10px] leading-4 ${cls}`}>{children}</span>;
}

export function HubItemBody({ hub, doorsById }: { hub: HubRow; doorsById: Map<string, DoorRow> }) {
  const reads = hub.door_ids.filter((d) => doorsById.get(d)?.access === 'read').length;
  const writes = hub.door_ids.length - reads;
  return (
    <span className="flex flex-col gap-1">
      <span className="flex items-center gap-1.5 text-slate-100">
        <LayoutPanelLeft className="h-3.5 w-3.5 shrink-0 text-teal-300" aria-hidden="true" />
        <strong className="truncate">{hub.name}</strong>
      </span>
      <span className="truncate text-slate-300">
        {hub.route_prefixes.join(' · ') || hub.origin.replace(/_/g, ' ')}
        {hub.topic ? ` — ${hub.topic}` : ''}
      </span>
      <span className="flex flex-wrap gap-1">
        <Badge tone="read">R {reads}</Badge>
        <Badge tone="write">W {writes}</Badge>
        {hub.borrowed_doors.length > 0 && <Badge tone="muted">borrowed {hub.borrowed_doors.length}</Badge>}
        <Badge tone="muted">{hub.outgoing_surface_ids.length} out · {hub.incoming_surface_ids.length} in</Badge>
        {hub.finding_counts.blocking > 0 && <Badge tone="block">{hub.finding_counts.blocking} blocking</Badge>}
        {hub.finding_counts.warning > 0 && <Badge tone="warn">{hub.finding_counts.warning} warn</Badge>}
      </span>
    </span>
  );
}

export function SurfaceItemBody({ surface, hubName }: { surface: SurfaceRow; hubName: (id: string) => string }) {
  const Icon =
    surface.kind === 'hands_off_to' ? ArrowRightLeft : surface.peek_style === 'side_peek' ? PanelRight : SquareStack;
  const first = surface.occurrences[0];
  return (
    <span className="flex flex-col gap-1">
      <span className="flex items-center gap-1.5 text-slate-100">
        <Icon className="h-3.5 w-3.5 shrink-0 text-violet-300" aria-hidden="true" />
        <strong>{describeSurface(surface)}</strong>
        {surface.evidence_strength !== 'ast_exact' && <Badge tone="muted">{surface.evidence_strength}</Badge>}
      </span>
      <span className="truncate text-slate-200">{surface.label}</span>
      <span className="truncate text-slate-300">
        {hubName(surface.source_hub_id)} → {surface.target_hub_name || hubName(surface.target_hub_id)}
      </span>
      {first && (
        <span className="truncate text-slate-400">
          {first.source_file}:{first.line}
          {surface.occurrences.length > 1 ? ` (+${surface.occurrences.length - 1})` : ''}
        </span>
      )}
    </span>
  );
}

export function DoorItemBody({ door, borrowed }: { door: DoorRow; borrowed: boolean }) {
  return (
    <span className="flex flex-col gap-1">
      <span className="flex items-center gap-1.5">
        <DoorOpen className="h-3.5 w-3.5 shrink-0 text-sky-300" aria-hidden="true" />
        <Badge tone={door.access}>{door.access === 'read' ? 'READ' : 'WRITE'}</Badge>
        <strong className="text-slate-100">{door.method}</strong>
        {!door.verified && <Badge tone="muted">declared</Badge>}
        {borrowed && <Badge tone="muted">borrowed</Badge>}
        {door.attribution_scope === 'module' && <Badge tone="warn">module scope</Badge>}
      </span>
      <span className="break-all text-slate-200">{door.path}</span>
    </span>
  );
}

export function TableItemBody({ table, lineage }: { table: TableRow; lineage: HubMapLineage | null }) {
  const scope = (ids: string[]) => (lineage ? ids.filter((d) => lineage.doorIds.has(d)) : ids);
  const reads = scope(table.read_by_door_ids).length;
  const writes = scope(table.written_by_door_ids).length;
  const moduleOnly = scope(table.module_scope_door_ids).length;
  return (
    <span className="flex flex-col gap-1">
      <span className="flex items-center gap-1.5 text-slate-100">
        <Database className="h-3.5 w-3.5 shrink-0 text-teal-300" aria-hidden="true" />
        <strong className="break-all">{table.label}</strong>
      </span>
      <span className="flex flex-wrap gap-1">
        {reads > 0 && <Badge tone="read">read by {reads}</Badge>}
        {writes > 0 && <Badge tone="write">written by {writes}</Badge>}
        {moduleOnly > 0 && <Badge tone="warn">{moduleOnly} at module scope</Badge>}
        {table.status !== 'clean' && <Badge tone="warn">{table.status.replace(/_/g, ' ')}</Badge>}
      </span>
    </span>
  );
}
