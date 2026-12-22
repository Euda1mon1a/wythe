import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  buildViewportPermalinkHash,
  isPureDrawerRefreshCommand,
  parseViewportPermalinkHash,
} from '../wytheCameraChoreography';
import {
  buildHubMapColumns,
  computeHubLineage,
  describeSurface,
  hubMapDrillNodeId,
  nextHubMapCursor,
  parseHubTopology,
} from '../wytheHubMap';

const PAYLOAD = {
  schema: 'wythe.hub-topology/v1',
  source: 'convention',
  classifier: 'treesitter_cst',
  manifest: { path: '.wythe/hubs.yaml', status: 'absent', errors: [] },
  hubs: [
    {
      id: 'hub:inbox', key: 'inbox', name: 'Inbox', topic: null, origin: 'next_app_router',
      route_prefixes: ['/inbox'], entry_node_ids: ['d:page:inbox'], member_node_ids: ['d:page:inbox'],
      door_ids: ['door:GET /api/inbox'], borrowed_doors: [], table_ids: ['t:inbox_items'],
      outgoing_surface_ids: ['surface:inbox:embeds_view:claims:Queue', 'surface:inbox:hands_off_to:shifts:/shifts'],
      incoming_surface_ids: [], finding_counts: { blocking: 1, warning: 0 },
    },
    {
      id: 'hub:claims', key: 'claims', name: 'Claims', topic: 'Dispatch', origin: 'feature_dir',
      route_prefixes: [], entry_node_ids: [], member_node_ids: ['d:component:Queue'],
      door_ids: ['door:GET /api/claims', 'door:POST /api/claims'], borrowed_doors: [],
      table_ids: ['t:claims'], outgoing_surface_ids: [],
      incoming_surface_ids: ['surface:inbox:embeds_view:claims:Queue'], finding_counts: { blocking: 0, warning: 2 },
    },
    {
      id: 'hub:shifts', key: 'shifts', name: 'Shifts', topic: null, origin: 'next_app_router',
      route_prefixes: ['/shifts'], entry_node_ids: ['d:page:shifts'], member_node_ids: ['d:page:shifts'],
      door_ids: [], borrowed_doors: [{ door_id: 'door:GET /api/claims', from_hub_id: 'hub:claims', via_node_id: 'd:api:claims' }],
      table_ids: ['t:claims'], outgoing_surface_ids: [],
      incoming_surface_ids: ['surface:inbox:hands_off_to:shifts:/shifts'], finding_counts: { blocking: 0, warning: 0 },
    },
    { id: 'not-a-hub', key: 'x' },
  ],
  surfaces: [
    {
      id: 'surface:inbox:embeds_view:claims:Queue', kind: 'embeds_view', peek_style: null,
      source_hub_id: 'hub:inbox', target_hub_id: 'hub:claims', target_hub_name: 'Claims', label: 'Queue',
      container: null, target_route: null, evidence_strength: 'ast_exact',
      occurrences: [{ source_file: 'app/inbox/page.tsx', line: 9, evidence: '<Queue>', source_node_ids: ['d:page:inbox'] }],
      target_node_ids: ['d:component:Queue'], door_ids: ['door:GET /api/claims', 'door:POST /api/claims'], table_ids: ['t:claims'],
    },
    {
      id: 'surface:inbox:hands_off_to:shifts:/shifts', kind: 'hands_off_to', peek_style: null,
      source_hub_id: 'hub:inbox', target_hub_id: 'hub:shifts', target_hub_name: 'Shifts', label: '/shifts',
      container: null, target_route: '/shifts', evidence_strength: 'ast_exact',
      occurrences: [{ source_file: 'app/inbox/page.tsx', line: 12, evidence: '<Link href=…>', source_node_ids: ['d:page:inbox'] }],
      target_node_ids: ['d:page:shifts'], door_ids: [], table_ids: [],
    },
    { id: 'surface:bad', kind: 'teleports' },
  ],
  doors: [
    { id: 'door:GET /api/inbox', method: 'GET', path: '/api/inbox', access: 'read', verified: true, route_node_ids: ['m:inbox'], manipulator_node_ids: [], read_table_ids: ['t:inbox_items'], write_table_ids: [] },
    { id: 'door:POST /api/claims', method: 'POST', path: '/api/claims', access: 'write', verified: true, route_node_ids: ['m:claims'], manipulator_node_ids: ['m:svc'], read_table_ids: [], write_table_ids: ['t:claims'] },
    { id: 'door:GET /api/claims', method: 'GET', path: '/api/claims', access: 'read', verified: true, route_node_ids: ['m:claims'], manipulator_node_ids: [], read_table_ids: ['t:claims'], write_table_ids: [] },
  ],
  tables: [
    { id: 't:claims', label: 'claims', status: 'clean', read_by_door_ids: ['door:GET /api/claims'], written_by_door_ids: ['door:POST /api/claims'] },
    { id: 't:inbox_items', label: 'inbox_items', status: 'clean', read_by_door_ids: ['door:GET /api/inbox'], written_by_door_ids: [] },
  ],
  notes: ['Tables are attributed per route handler.'],
};

test('parseHubTopology rejects unknown schemas and drops malformed rows', () => {
  assert.match(parseHubTopology({ schema: 'other/v9' }).error ?? '', /Unsupported/);
  assert.match(parseHubTopology(['nope']).error ?? '', /not a JSON object/);
  const { topology, error } = parseHubTopology(PAYLOAD);
  assert.equal(error, null);
  assert.deepEqual(topology!.hubs.map((h) => h.id), ['hub:inbox', 'hub:claims', 'hub:shifts']);
  assert.deepEqual(topology!.surfaces.map((s) => s.kind), ['embeds_view', 'hands_off_to']);
});

test('parseHubTopology keeps the attribution scope and reads older payloads as module scope', () => {
  const scoped = {
    ...PAYLOAD,
    doors: [
      { ...PAYLOAD.doors[0], attribution_scope: 'handler' },
      { ...PAYLOAD.doors[1], attribution_scope: 'module', module_write_table_ids: ['t:claims'] },
      { ...PAYLOAD.doors[2], id: 'door:GET /api/ping', read_table_ids: [] },
    ],
    tables: [{ ...PAYLOAD.tables[0], module_scope_door_ids: ['door:POST /api/claims', 7] }],
  };
  const topo = parseHubTopology(scoped).topology!;
  assert.deepEqual(topo.doors.map((d) => d.attribution_scope), ['handler', 'module', 'handler']);
  assert.deepEqual(topo.tables[0].module_scope_door_ids, ['door:POST /api/claims']);

  const older = parseHubTopology(PAYLOAD).topology!;
  assert.ok(older.doors.every((d) => d.attribution_scope === 'module'));
  assert.deepEqual(older.tables[0].module_scope_door_ids, []);
});

test('hub focus isolates its surfaces, own and borrowed doors, and tables', () => {
  const topo = parseHubTopology(PAYLOAD).topology!;
  const inbox = computeHubLineage(topo, 'hub:inbox')!;
  assert.equal(inbox.focusKind, 'hub');
  assert.deepEqual([...inbox.surfaceIds].sort(), [
    'surface:inbox:embeds_view:claims:Queue',
    'surface:inbox:hands_off_to:shifts:/shifts',
  ]);
  assert.deepEqual([...inbox.doorIds].sort(), ['door:GET /api/claims', 'door:GET /api/inbox', 'door:POST /api/claims']);
  assert.deepEqual([...inbox.tableIds].sort(), ['t:claims', 't:inbox_items']);
  assert.ok(inbox.nodeIds.has('m:svc') && inbox.nodeIds.has('d:component:Queue'));

  const shifts = computeHubLineage(topo, 'hub:shifts')!;
  assert.deepEqual([...shifts.borrowedDoorIds], ['door:GET /api/claims']);
  assert.equal(computeHubLineage(topo, 'hub:unknown'), null);
  assert.equal(computeHubLineage(topo, null), null);
});

test('surface focus narrows to that peek or embed and keeps hubs listed', () => {
  const topo = parseHubTopology(PAYLOAD).topology!;
  const embed = computeHubLineage(topo, 'surface:inbox:embeds_view:claims:Queue')!;
  assert.equal(embed.focusKind, 'surface');
  assert.equal(embed.hubId, 'hub:inbox');
  const cols = buildHubMapColumns(topo, embed);
  assert.deepEqual(cols.hubs, ['hub:inbox', 'hub:claims', 'hub:shifts']);
  assert.deepEqual(cols.surfaces, ['surface:inbox:embeds_view:claims:Queue']);
  assert.deepEqual(cols.doors, ['door:GET /api/claims', 'door:POST /api/claims']);
  assert.deepEqual(cols.tables, ['t:claims']);
  const handoff = computeHubLineage(topo, 'surface:inbox:hands_off_to:shifts:/shifts')!;
  assert.equal(buildHubMapColumns(topo, handoff).doors.length, 0);
  assert.equal(describeSurface({ kind: 'opens_peek', peek_style: 'side_peek' }), 'Side peek');
  assert.equal(describeSurface({ kind: 'hands_off_to', peek_style: null }), 'Handoff');
});

test('unfocused columns list read doors before write doors', () => {
  const topo = parseHubTopology(PAYLOAD).topology!;
  const cols = buildHubMapColumns(topo, null);
  assert.deepEqual(cols.doors, ['door:GET /api/claims', 'door:GET /api/inbox', 'door:POST /api/claims']);
});

test('keyboard cursor moves within and across columns, skipping empty ones', () => {
  const cols = { hubs: ['a', 'b', 'c'], surfaces: [], doors: ['d1'], tables: ['t1', 't2'] };
  assert.deepEqual(nextHubMapCursor(cols, { column: 0, row: 0 }, 'ArrowDown'), { column: 0, row: 1 });
  assert.deepEqual(nextHubMapCursor(cols, { column: 0, row: 2 }, 'ArrowDown'), { column: 0, row: 2 });
  assert.deepEqual(nextHubMapCursor(cols, { column: 0, row: 2 }, 'ArrowRight'), { column: 2, row: 0 });
  assert.deepEqual(nextHubMapCursor(cols, { column: 2, row: 0 }, 'ArrowLeft'), { column: 0, row: 0 });
  assert.deepEqual(nextHubMapCursor(cols, { column: 3, row: 0 }, 'End'), { column: 3, row: 1 });
  assert.equal(nextHubMapCursor(cols, { column: 3, row: 1 }, 'ArrowRight'), null);
  assert.equal(nextHubMapCursor(cols, { column: 0, row: 0 }, 'Enter'), null);
});

test('drill-down maps each column to the symbol node the inspector should open', () => {
  const topo = parseHubTopology(PAYLOAD).topology!;
  assert.equal(hubMapDrillNodeId(topo, 'hubs', 'hub:claims'), 'd:component:Queue');
  assert.equal(hubMapDrillNodeId(topo, 'surfaces', 'surface:inbox:embeds_view:claims:Queue'), 'd:component:Queue');
  assert.equal(hubMapDrillNodeId(topo, 'doors', 'door:POST /api/claims'), 'm:claims');
  assert.equal(hubMapDrillNodeId(topo, 'tables', 't:claims'), 't:claims');
  assert.equal(hubMapDrillNodeId(topo, 'tables', 't:missing'), null);
});

test('hub focus round-trips through the viewport permalink and is not a pure drawer refresh', () => {
  const surfaceId = 'surface:shifts:hands_off_to:claims:claimsHref()';
  const hash = buildViewportPermalinkHash({ target_slug: 'fixture', active_tab: 'hubs', hub_focus_id: surfaceId });
  assert.match(hash, /tab=hubs/);
  assert.match(hash, /hub_focus=surface%3Ashifts/);
  const parsed = parseViewportPermalinkHash(hash, 'fixture');
  assert.equal(parsed?.active_tab, 'hubs');
  assert.equal(parsed?.hub_focus_id, surfaceId);
  assert.equal(parseViewportPermalinkHash('#target=fixture&hub_focus=javascript%3Aalert(1)', 'fixture')?.hub_focus_id, undefined);
  assert.equal(isPureDrawerRefreshCommand({ open_drawer: true, hub_focus_id: 'hub:claims' }), false);
});
