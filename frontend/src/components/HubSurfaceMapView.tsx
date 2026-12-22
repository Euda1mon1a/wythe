'use client';

import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import type { BoundaryFinding, TruthAtlasReport } from '@/api/atlas';
import { usePluginInventory, useReloadScan, useScanView, useScanViews } from '@/hooks/useAtlas';
import { viewPluginGuidance } from '@/lib/wythePlugins';
import { isScanDigestMismatch } from '@/lib/wytheScanView';
import {
  HUB_MAP_COLUMNS,
  HUB_TOPOLOGY_VIEW_KEY,
  buildHubMapColumns,
  computeHubLineage,
  describeSurface,
  hubMapDrillNodeId,
  nextHubMapCursor,
  parseHubTopology,
  type HubMapColumn,
  type HubMapCursor,
} from '@/lib/wytheHubMap';
import { DoorItemBody, HubItemBody, HubMapItemShell, SurfaceItemBody, TableItemBody } from './HubMapItems';

const COLUMN_TITLES: Record<HubMapColumn, string> = {
  hubs: 'Hubs (home)',
  surfaces: 'Embedded views · Peeks · Handoffs',
  doors: 'API doors (read / write)',
  tables: 'Database truth',
};

export interface HubSurfaceMapViewProps {
  activeSlug: string;
  report: TruthAtlasReport;
  hubFocusId: string | null;
  onHubFocusChange: (id: string | null) => void;
  onSelectNode: (id: string | null) => void;
  onSelectFinding: (id: string | null) => void;
  onOpenLineageIn3d: (nodeIds: string[], selectedNodeId: string | null) => void;
  onOpenPlugins?: () => void;
}

export function HubSurfaceMapView(props: HubSurfaceMapViewProps) {
  const { activeSlug, report, hubFocusId, onHubFocusChange, onSelectNode } = props;
  const views = useScanViews(activeSlug);
  const pluginInventory = usePluginInventory();
  const available = Boolean(views.data?.views?.some((v) => v.key === HUB_TOPOLOGY_VIEW_KEY));
  const view = useScanView(activeSlug, HUB_TOPOLOGY_VIEW_KEY, report.content_digest, available);
  const reloadScan = useReloadScan(activeSlug);
  const parsed = useMemo(() => (view.data ? parseHubTopology(view.data.payload) : null), [view.data]);
  const topology = parsed?.topology ?? null;
  const lineage = useMemo(() => (topology ? computeHubLineage(topology, hubFocusId) : null), [topology, hubFocusId]);
  const columns = useMemo(() => (topology ? buildHubMapColumns(topology, lineage) : null), [topology, lineage]);
  // The roving cursor follows an item id, so narrowing a column keeps it on the same item.
  const [cursorKey, setCursorKey] = useState<{ column: number; id: string | null }>({ column: 0, id: null });
  const cursor: HubMapCursor = useMemo(() => {
    if (!columns) return { column: 0, row: 0 };
    const ids = columns[HUB_MAP_COLUMNS[cursorKey.column]];
    const row = cursorKey.id ? ids.indexOf(cursorKey.id) : 0;
    return row >= 0 ? { column: cursorKey.column, row } : { column: 0, row: 0 };
  }, [columns, cursorKey]);
  const setCursor = (next: HubMapCursor) => {
    const ids = columns ? columns[HUB_MAP_COLUMNS[next.column]] : [];
    setCursorKey({ column: next.column, id: ids[next.row] ?? null });
  };
  const itemRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const lookups = useMemo(() => {
    if (!topology) return null;
    return {
      hubs: new Map(topology.hubs.map((h) => [h.id, h])),
      surfaces: new Map(topology.surfaces.map((s) => [s.id, s])),
      doors: new Map(topology.doors.map((d) => [d.id, d])),
      tables: new Map(topology.tables.map((t) => [t.id, t])),
    };
  }, [topology]);

  // A focus set by an agent, a permalink or a session replay may sit far down a long column.
  useEffect(() => {
    if (!hubFocusId || !lineage) return;
    for (const id of [lineage.hubId, hubFocusId]) {
      itemRefs.current.get(id)?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }
  }, [hubFocusId, lineage]);

  const drillNode = useCallback(
    (column: HubMapColumn, id: string) => {
      if (!topology) return;
      const nodeId = hubMapDrillNodeId(topology, column, id);
      if (nodeId) onSelectNode(nodeId);
    },
    [topology, onSelectNode],
  );

  const activate = useCallback(
    (column: HubMapColumn, id: string) => {
      if (column === 'hubs' || column === 'surfaces') onHubFocusChange(hubFocusId === id ? null : id);
      else drillNode(column, id);
    },
    [hubFocusId, onHubFocusChange, drillNode],
  );

  // `O` and the details-panel button both open the focused lineage, anchored on the focused
  // hub's entry page or the surface's target, never on whichever item the cursor rests on.
  const openFocusIn3d = () => {
    if (!topology || !lineage) return;
    const anchor = lineage.surfaceId
      ? hubMapDrillNodeId(topology, 'surfaces', lineage.surfaceId)
      : hubMapDrillNodeId(topology, 'hubs', lineage.hubId);
    props.onOpenLineageIn3d([...lineage.nodeIds], anchor);
  };

  const handleKey = (e: KeyboardEvent<HTMLButtonElement>, column: HubMapColumn, id: string) => {
    if (!columns) return;
    // Keys handled here never reach the workspace-level shortcuts (`1`-`5`, `Escape`, ...).
    const consume = () => {
      e.preventDefault();
      e.stopPropagation();
    };
    if (e.key === 'Escape' && hubFocusId) {
      consume();
      onHubFocusChange(null);
      return;
    }
    if (e.key === 'i' || e.key === 'I') {
      consume();
      drillNode(column, id);
      return;
    }
    if ((e.key === 'o' || e.key === 'O') && lineage) {
      consume();
      openFocusIn3d();
      return;
    }
    const next = nextHubMapCursor(columns, cursor, e.key);
    if (!next) return;
    consume();
    setCursor(next);
    itemRefs.current.get(columns[HUB_MAP_COLUMNS[next.column]][next.row])?.focus();
  };

  if (views.isLoading) return <p className="font-mono text-xs text-slate-300">Checking installed plugin views…</p>;
  if (!available) {
    // Explain the plugin's real state (#148): never "install it" when it is installed but blocked.
    const guidance = viewPluginGuidance(pluginInventory.data, HUB_TOPOLOGY_VIEW_KEY, 'Hub & Surface Map');
    const warn = guidance.state === 'blocked' || guidance.state === 'failed';
    return (
      <section
        aria-labelledby="hub-map-missing"
        className={`space-y-2 border p-5 font-mono text-xs text-slate-300 ${warn ? 'border-amber-500/50 bg-amber-950/20' : 'border-slate-800 bg-slate-950'}`}
      >
        <h2 id="hub-map-missing" className="text-sm font-semibold text-slate-100">{guidance.title}</h2>
        <p>{guidance.body}</p>
        {guidance.command ? (
          <pre className="overflow-x-auto border border-slate-800 bg-slate-900 p-2 text-slate-200">{guidance.command}</pre>
        ) : null}
        <p>Hubs come from Next.js / React route roots and feature folders, or from an optional <code>.wythe/hubs.yaml</code>.</p>
        {props.onOpenPlugins ? (
          <button
            type="button"
            onClick={props.onOpenPlugins}
            className="min-h-6 border border-slate-700 bg-slate-900 px-2 py-0.5 text-slate-200 hover:border-teal-400 hover:text-teal-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400"
          >
            Open plugin list
          </button>
        ) : null}
      </section>
    );
  }
  if (view.isLoading) return <p className="font-mono text-xs text-slate-300">Rolling up hubs, surfaces and lineage…</p>;
  if (isScanDigestMismatch(view.error)) {
    return (
      <section
        role="alert"
        aria-labelledby="hub-map-other-scan"
        className="space-y-2 border border-amber-500/50 bg-amber-950/20 p-5 font-mono text-xs text-slate-300"
      >
        <h2 id="hub-map-other-scan" className="text-sm font-semibold text-slate-100">This hub map belongs to a different scan</h2>
        <p>The repository or its rules changed after this page loaded its scan, so the map is not shown here.</p>
        <p className="break-all text-slate-400">{(view.error as Error).message}</p>
        <button
          type="button"
          disabled={reloadScan.isPending}
          onClick={() => reloadScan.mutate()}
          className="min-h-6 border border-slate-700 bg-slate-900 px-2 py-0.5 text-slate-200 hover:border-teal-400 hover:text-teal-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400 disabled:opacity-50"
        >
          {reloadScan.isPending ? 'Loading the current scan…' : 'Load the current scan'}
        </button>
      </section>
    );
  }
  if (view.error || parsed?.error || !topology || !columns || !lookups) {
    const msg = parsed?.error ?? (view.error as Error | null)?.message ?? 'No hub topology returned.';
    return <p role="alert" className="border border-rose-500/30 bg-rose-950/20 p-4 font-mono text-xs text-rose-300">{msg}</p>;
  }

  const hubName = (id: string) => lookups.hubs.get(id)?.name ?? id.replace(/^hub:/, '');
  const focusHub = lineage ? lookups.hubs.get(lineage.hubId) : undefined;
  const focusSurface = lineage?.surfaceId ? lookups.surfaces.get(lineage.surfaceId) : undefined;
  const memberIds = new Set(lineage ? lineage.nodeIds : []);
  const focusFindings: BoundaryFinding[] = lineage
    ? report.findings.filter((f) => f.node_id && memberIds.has(f.node_id)).slice(0, 12)
    : [];
  const announce = lineage
    ? `${focusSurface ? describeSurface(focusSurface) : 'Hub'} ${focusSurface?.label ?? focusHub?.name ?? ''}: ` +
      `${columns.surfaces.length} surfaces, ${columns.doors.length} API doors, ${columns.tables.length} tables.`
    : `${topology.hubs.length} hubs, ${topology.surfaces.length} cross-hub surfaces.`;

  const renderItem = (column: HubMapColumn, id: string, row: number) => {
    const colIdx = HUB_MAP_COLUMNS.indexOf(column);
    const related =
      column === 'hubs' ? Boolean(lineage?.hubIds.has(id)) : Boolean(lineage);
    let body = null;
    let label = id;
    if (column === 'hubs') {
      const hub = lookups.hubs.get(id)!;
      body = <HubItemBody hub={hub} doorsById={lookups.doors} />;
      label = `Hub ${hub.name}${hub.route_prefixes.length ? `, routes ${hub.route_prefixes.join(', ')}` : ''}`;
    } else if (column === 'surfaces') {
      const s = lookups.surfaces.get(id)!;
      body = <SurfaceItemBody surface={s} hubName={hubName} />;
      label = `${describeSurface(s)} ${s.label} from ${hubName(s.source_hub_id)} to ${s.target_hub_name}`;
    } else if (column === 'doors') {
      const d = lookups.doors.get(id)!;
      body = <DoorItemBody door={d} borrowed={Boolean(lineage?.borrowedDoorIds.has(id))} />;
      label = `${d.access === 'read' ? 'Read' : 'Write'} door ${d.method} ${d.path}${d.attribution_scope === 'module' ? ', module scope' : ''}`;
    } else {
      const t = lookups.tables.get(id)!;
      body = <TableItemBody table={t} lineage={lineage} />;
      label = `Table ${t.label}`;
    }
    return (
      <HubMapItemShell
        key={id}
        id={id}
        label={label}
        active={hubFocusId === id}
        related={related}
        dimmed={column === 'hubs' && Boolean(lineage) && !related}
        isCursor={cursor.column === colIdx && cursor.row === row}
        onActivate={() => activate(column, id)}
        onFocusItem={() => setCursor({ column: colIdx, row })}
        onKeyDown={(e) => handleKey(e, column, id)}
        registerRef={(el) => {
          if (el) itemRefs.current.set(id, el);
          else itemRefs.current.delete(id);
        }}
      >
        {body}
      </HubMapItemShell>
    );
  };

  return (
    <section aria-labelledby="hub-map-title" className="space-y-3">
      <header className="flex flex-wrap items-baseline justify-between gap-2 font-mono text-xs text-slate-300">
        <h2 id="hub-map-title" className="text-sm font-semibold text-slate-100">Hub &amp; Surface Map</h2>
        <span>
          hubs from <strong className="text-slate-100">{topology.source}</strong> · surfaces via{' '}
          <strong className="text-slate-100">{topology.classifier === 'treesitter_cst' ? 'syntax tree' : 'import graph'}</strong>
          {hubFocusId && (
            <button type="button" onClick={() => onHubFocusChange(null)} className="ml-3 min-h-6 border border-slate-700 px-2 text-slate-200 hover:border-teal-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400">
              Clear focus
            </button>
          )}
        </span>
      </header>
      {topology.manifest.status === 'invalid' && (
        <p role="alert" className="border border-amber-500/40 bg-amber-950/20 p-2 font-mono text-xs text-amber-200">
          {topology.manifest.path} was not used: {topology.manifest.errors.slice(0, 3).join(' ')}
        </p>
      )}
      <p id="hub-map-help" className="font-mono text-[11px] text-slate-400">
        Arrow keys move · Enter focuses a hub or surface (or inspects a door/table) · I inspects the symbol · O opens the focused lineage in 3D · Esc clears the focus.
      </p>
      <p className="sr-only" aria-live="polite">{announce}</p>
      <div role="group" aria-label="Hub and surface map" aria-describedby="hub-map-help" className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
        {HUB_MAP_COLUMNS.map((column) => (
          <section key={column} aria-labelledby={`hub-col-${column}`} className="min-w-0">
            <h3 id={`hub-col-${column}`} className="mb-1.5 font-mono text-[11px] uppercase tracking-wide text-slate-300">
              {COLUMN_TITLES[column]} <span className="text-slate-400">({columns[column].length})</span>
            </h3>
            {columns[column].length === 0 ? (
              <p className="border border-dashed border-slate-800 p-2 font-mono text-[11px] text-slate-400">
                {lineage ? 'Nothing in this lineage.' : 'None found.'}
              </p>
            ) : (
              <ul className="max-h-[60vh] space-y-1.5 overflow-y-auto pr-1">
                {columns[column].map((id, row) => renderItem(column, id, row))}
              </ul>
            )}
          </section>
        ))}
      </div>
      {lineage && (
        <section aria-labelledby="hub-detail-title" className="space-y-2 border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-slate-300">
          <h3 id="hub-detail-title" className="font-semibold text-slate-100">
            {focusSurface ? `${describeSurface(focusSurface)}: ${focusSurface.label}` : `Hub: ${focusHub?.name ?? ''}`}
          </h3>
          {focusSurface && (
            <ul className="space-y-1">
              {focusSurface.occurrences.map((o) => (
                <li key={`${o.source_file}:${o.line}`}>
                  <button type="button" onClick={() => o.source_node_ids[0] && onSelectNode(o.source_node_ids[0])} className="min-h-6 text-left text-sky-300 underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400">
                    {o.source_file}:{o.line}
                  </button>{' '}
                  <span className="text-slate-400">{o.evidence}</span>
                </li>
              ))}
            </ul>
          )}
          <div className="flex flex-wrap gap-2">
            <button type="button" onClick={openFocusIn3d} className="min-h-6 border border-teal-600 px-2 text-teal-200 hover:bg-teal-500/10 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400">
              Open lineage in 3D ({lineage.nodeIds.size} symbols)
            </button>
          </div>
          {focusFindings.length > 0 && (
            <ul aria-label="Findings in this lineage" className="space-y-1">
              {focusFindings.map((f) => (
                <li key={f.id}>
                  <button type="button" onClick={() => { onSelectNode(f.node_id ?? null); props.onSelectFinding(f.id); }} className="min-h-6 text-left hover:text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-400">
                    <span className={f.blocks_gate ? 'text-rose-300' : 'text-amber-200'}>{f.rule_code}</span> {f.title}
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}
      {topology.notes.length > 0 && (
        <ul className="space-y-0.5 font-mono text-[11px] text-slate-400">
          {topology.notes.map((n) => <li key={n}>{n}</li>)}
        </ul>
      )}
    </section>
  );
}
