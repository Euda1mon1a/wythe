/**
 * Hub & Surface Map model (#146): parses the `hub-topology` plugin view, resolves a hub or
 * surface focus into its exact lineage, and drives keyboard navigation across the four
 * stratified columns (Hubs -> Surfaces -> API doors -> DB truth). Pure and DOM-free.
 */

export const HUB_TOPOLOGY_SCHEMA = 'wythe.hub-topology/v1';
export const HUB_TOPOLOGY_VIEW_KEY = 'hub-topology';

export type HubSurfaceKind = 'embeds_view' | 'opens_peek' | 'hands_off_to';
export type HubPeekStyle = 'center_peek' | 'side_peek';
export type HubMapColumn = 'hubs' | 'surfaces' | 'doors' | 'tables';
export const HUB_MAP_COLUMNS: readonly HubMapColumn[] = ['hubs', 'surfaces', 'doors', 'tables'];

export interface HubBorrowedDoor {
  door_id: string;
  from_hub_id: string;
  via_node_id: string;
}

export interface HubRow {
  id: string;
  key: string;
  name: string;
  topic: string | null;
  origin: string;
  route_prefixes: string[];
  entry_node_ids: string[];
  member_node_ids: string[];
  door_ids: string[];
  borrowed_doors: HubBorrowedDoor[];
  table_ids: string[];
  outgoing_surface_ids: string[];
  incoming_surface_ids: string[];
  finding_counts: { blocking: number; warning: number };
}

export interface SurfaceOccurrence {
  source_file: string;
  line: number;
  evidence: string;
  source_node_ids: string[];
}

export interface SurfaceRow {
  id: string;
  kind: HubSurfaceKind;
  peek_style: HubPeekStyle | null;
  source_hub_id: string;
  target_hub_id: string;
  target_hub_name: string;
  label: string;
  container: string | null;
  target_route: string | null;
  evidence_strength: string;
  occurrences: SurfaceOccurrence[];
  target_node_ids: string[];
  door_ids: string[];
  table_ids: string[];
}

export interface DoorRow {
  id: string;
  method: string;
  path: string;
  access: 'read' | 'write';
  verified: boolean;
  route_node_ids: string[];
  manipulator_node_ids: string[];
  read_table_ids: string[];
  write_table_ids: string[];
  /** `module`: some tables are known only for the whole module, not for this endpoint's handler. */
  attribution_scope: 'handler' | 'module';
}

export interface TableRow {
  id: string;
  label: string;
  status: string;
  read_by_door_ids: string[];
  written_by_door_ids: string[];
  module_scope_door_ids: string[];
}

export interface HubTopology {
  source: string;
  classifier: string;
  manifest: { path: string; status: string; errors: string[] };
  hubs: HubRow[];
  surfaces: SurfaceRow[];
  doors: DoorRow[];
  tables: TableRow[];
  notes: string[];
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const str = (v: unknown, fallback = ''): string => (typeof v === 'string' ? v : fallback);
const strOrNull = (v: unknown): string | null => (typeof v === 'string' && v ? v : null);
const strList = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []);
const num = (v: unknown): number => (typeof v === 'number' && Number.isFinite(v) ? v : 0);
const objList = (v: unknown): Record<string, unknown>[] => (Array.isArray(v) ? v.filter(isObj) : []);

/** Validate an untrusted plugin payload; malformed rows are dropped rather than rendered. */
export function parseHubTopology(raw: unknown): { topology: HubTopology | null; error: string | null } {
  if (!isObj(raw)) return { topology: null, error: 'Hub topology payload is not a JSON object.' };
  if (raw.schema !== HUB_TOPOLOGY_SCHEMA) {
    return { topology: null, error: `Unsupported hub topology schema ${JSON.stringify(raw.schema)}.` };
  }
  const manifest = isObj(raw.manifest) ? raw.manifest : {};
  const hubs: HubRow[] = objList(raw.hubs)
    .filter((h) => str(h.id).startsWith('hub:'))
    .map((h) => {
      const fc = isObj(h.finding_counts) ? h.finding_counts : {};
      return {
        id: str(h.id), key: str(h.key), name: str(h.name, str(h.key)), topic: strOrNull(h.topic),
        origin: str(h.origin), route_prefixes: strList(h.route_prefixes),
        entry_node_ids: strList(h.entry_node_ids), member_node_ids: strList(h.member_node_ids),
        door_ids: strList(h.door_ids), table_ids: strList(h.table_ids),
        borrowed_doors: objList(h.borrowed_doors).map((b) => ({
          door_id: str(b.door_id), from_hub_id: str(b.from_hub_id), via_node_id: str(b.via_node_id),
        })),
        outgoing_surface_ids: strList(h.outgoing_surface_ids),
        incoming_surface_ids: strList(h.incoming_surface_ids),
        finding_counts: { blocking: num(fc.blocking), warning: num(fc.warning) },
      };
    });
  const kinds = new Set<HubSurfaceKind>(['embeds_view', 'opens_peek', 'hands_off_to']);
  const surfaces: SurfaceRow[] = objList(raw.surfaces)
    .filter((s) => str(s.id).startsWith('surface:') && kinds.has(s.kind as HubSurfaceKind))
    .map((s) => ({
      id: str(s.id), kind: s.kind as HubSurfaceKind,
      peek_style: s.peek_style === 'center_peek' || s.peek_style === 'side_peek' ? s.peek_style : null,
      source_hub_id: str(s.source_hub_id), target_hub_id: str(s.target_hub_id),
      target_hub_name: str(s.target_hub_name), label: str(s.label), container: strOrNull(s.container),
      target_route: strOrNull(s.target_route), evidence_strength: str(s.evidence_strength, 'heuristic'),
      occurrences: objList(s.occurrences).map((o) => ({
        source_file: str(o.source_file), line: num(o.line) || 1, evidence: str(o.evidence),
        source_node_ids: strList(o.source_node_ids),
      })),
      target_node_ids: strList(s.target_node_ids), door_ids: strList(s.door_ids), table_ids: strList(s.table_ids),
    }));
  const doors: DoorRow[] = objList(raw.doors)
    .filter((d) => str(d.id).startsWith('door:'))
    .map((d) => ({
      id: str(d.id), method: str(d.method), path: str(d.path),
      access: d.access === 'write' ? 'write' : 'read', verified: d.verified === true,
      route_node_ids: strList(d.route_node_ids), manipulator_node_ids: strList(d.manipulator_node_ids),
      read_table_ids: strList(d.read_table_ids), write_table_ids: strList(d.write_table_ids),
      // Plugin payloads without the field attributed every table to the whole route module.
      attribution_scope:
        d.attribution_scope === 'handler' || !(strList(d.read_table_ids).length + strList(d.write_table_ids).length)
          ? 'handler'
          : 'module',
    }));
  const tables: TableRow[] = objList(raw.tables).map((t) => ({
    id: str(t.id), label: str(t.label, str(t.id)), status: str(t.status, 'clean'),
    read_by_door_ids: strList(t.read_by_door_ids), written_by_door_ids: strList(t.written_by_door_ids),
    module_scope_door_ids: strList(t.module_scope_door_ids),
  }));
  return {
    topology: {
      source: str(raw.source), classifier: str(raw.classifier),
      manifest: { path: str(manifest.path), status: str(manifest.status, 'absent'), errors: strList(manifest.errors) },
      hubs, surfaces, doors, tables, notes: strList(raw.notes),
    },
    error: null,
  };
}

export interface HubMapLineage {
  focusKind: 'hub' | 'surface';
  hubId: string;
  surfaceId: string | null;
  hubIds: Set<string>;
  surfaceIds: Set<string>;
  doorIds: Set<string>;
  borrowedDoorIds: Set<string>;
  tableIds: Set<string>;
  nodeIds: Set<string>;
}

/** Resolve `hub:<key>` / `surface:...` into the exact surfaces, doors, tables and nodes it touches. */
export function computeHubLineage(topology: HubTopology, focusId: string | null): HubMapLineage | null {
  if (!focusId) return null;
  const doorsById = new Map(topology.doors.map((d) => [d.id, d]));
  const surfacesById = new Map(topology.surfaces.map((s) => [s.id, s]));
  const hub = topology.hubs.find((h) => h.id === focusId);
  const surface = hub ? undefined : surfacesById.get(focusId);
  if (!hub && !surface) return null;
  const lineage: HubMapLineage = {
    focusKind: hub ? 'hub' : 'surface', hubId: hub ? hub.id : surface!.source_hub_id,
    surfaceId: surface ? surface.id : null, hubIds: new Set(), surfaceIds: new Set(), doorIds: new Set(),
    borrowedDoorIds: new Set(), tableIds: new Set(), nodeIds: new Set(),
  };
  const addSurface = (s: SurfaceRow) => {
    lineage.surfaceIds.add(s.id);
    lineage.hubIds.add(s.source_hub_id).add(s.target_hub_id);
    s.door_ids.forEach((d) => lineage.doorIds.add(d));
    s.target_node_ids.forEach((n) => lineage.nodeIds.add(n));
  };
  if (hub) {
    lineage.hubIds.add(hub.id);
    hub.door_ids.forEach((d) => lineage.doorIds.add(d));
    hub.borrowed_doors.forEach((b) => { lineage.doorIds.add(b.door_id); lineage.borrowedDoorIds.add(b.door_id); });
    hub.member_node_ids.forEach((n) => lineage.nodeIds.add(n));
    for (const sid of [...hub.outgoing_surface_ids, ...hub.incoming_surface_ids]) {
      const s = surfacesById.get(sid);
      if (s) addSurface(s);
    }
  } else if (surface) {
    addSurface(surface);
    surface.occurrences.forEach((o) => o.source_node_ids.forEach((n) => lineage.nodeIds.add(n)));
  }
  for (const did of lineage.doorIds) {
    const door = doorsById.get(did);
    if (!door) continue;
    [...door.read_table_ids, ...door.write_table_ids].forEach((t) => lineage.tableIds.add(t));
    [...door.route_node_ids, ...door.manipulator_node_ids].forEach((n) => lineage.nodeIds.add(n));
  }
  lineage.tableIds.forEach((t) => lineage.nodeIds.add(t));
  return lineage;
}

/** Ordered item ids per column; a focus isolates columns 2-4 to its lineage, hubs stay listed. */
export function buildHubMapColumns(
  topology: HubTopology,
  lineage: HubMapLineage | null,
): Record<HubMapColumn, string[]> {
  const keep = (ids: Set<string> | undefined) => (id: string) => !lineage || Boolean(ids?.has(id));
  const surfaceRank: Record<HubSurfaceKind, number> = { embeds_view: 0, opens_peek: 1, hands_off_to: 2 };
  return {
    hubs: topology.hubs.map((h) => h.id),
    surfaces: [...topology.surfaces]
      .filter((s) => keep(lineage?.surfaceIds)(s.id))
      .sort((a, b) => a.source_hub_id.localeCompare(b.source_hub_id) || surfaceRank[a.kind] - surfaceRank[b.kind] || a.label.localeCompare(b.label))
      .map((s) => s.id),
    doors: [...topology.doors]
      .filter((d) => keep(lineage?.doorIds)(d.id))
      .sort((a, b) => (a.access === b.access ? 0 : a.access === 'read' ? -1 : 1) || a.path.localeCompare(b.path) || a.method.localeCompare(b.method))
      .map((d) => d.id),
    tables: topology.tables.filter((t) => keep(lineage?.tableIds)(t.id)).map((t) => t.id),
  };
}

export interface HubMapCursor {
  column: number;
  row: number;
}

/** Arrow/Home/End roving-focus model across the four columns (skips empty columns). */
export function nextHubMapCursor(
  columns: Record<HubMapColumn, string[]>,
  cursor: HubMapCursor,
  key: string,
): HubMapCursor | null {
  const lens = HUB_MAP_COLUMNS.map((c) => columns[c].length);
  const clampRow = (col: number, row: number) => Math.max(0, Math.min(row, lens[col] - 1));
  if (key === 'ArrowDown') return lens[cursor.column] ? { column: cursor.column, row: clampRow(cursor.column, cursor.row + 1) } : null;
  if (key === 'ArrowUp') return lens[cursor.column] ? { column: cursor.column, row: clampRow(cursor.column, cursor.row - 1) } : null;
  if (key === 'Home') return { column: cursor.column, row: 0 };
  if (key === 'End') return { column: cursor.column, row: Math.max(0, lens[cursor.column] - 1) };
  const step = key === 'ArrowRight' ? 1 : key === 'ArrowLeft' ? -1 : 0;
  if (!step) return null;
  for (let col = cursor.column + step; col >= 0 && col < HUB_MAP_COLUMNS.length; col += step) {
    if (lens[col] > 0) return { column: col, row: clampRow(col, cursor.row) };
  }
  return null;
}

export function describeSurface(s: Pick<SurfaceRow, 'kind' | 'peek_style'>): string {
  if (s.kind === 'opens_peek') return s.peek_style === 'side_peek' ? 'Side peek' : 'Center peek';
  return s.kind === 'hands_off_to' ? 'Handoff' : 'Embedded view';
}

/** The symbol node a map item drills into in the Inspector / 3D cone. */
export function hubMapDrillNodeId(topology: HubTopology, column: HubMapColumn, id: string): string | null {
  if (column === 'hubs') {
    const h = topology.hubs.find((x) => x.id === id);
    return h?.entry_node_ids[0] ?? h?.member_node_ids[0] ?? null;
  }
  if (column === 'surfaces') {
    const s = topology.surfaces.find((x) => x.id === id);
    return s?.target_node_ids[0] ?? s?.occurrences[0]?.source_node_ids[0] ?? null;
  }
  if (column === 'doors') return topology.doors.find((x) => x.id === id)?.route_node_ids[0] ?? null;
  return topology.tables.some((t) => t.id === id) ? id : null;
}
