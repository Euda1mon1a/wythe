import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  PLUGIN_STATE_META,
  describePluginRun,
  findPluginRow,
  groupPluginRows,
  indexPluginRuns,
  needsAttention,
  normalizePluginName,
  pluginSummaryLabel,
  viewPluginGuidance,
  type PluginInventoryLike,
  type PluginState,
} from '../wythePlugins';

const INV: PluginInventoryLike = {
  wythe_version: '0.2.11',
  needs_attention: 1,
  counts: { active: 2, blocked: 1, disabled: 1, available: 1 },
  plugins: [
    { name: 'tach-boundaries', state: 'active', origin: 'builtin' },
    { name: 'container-sources', state: 'active', origin: 'builtin' },
    { name: 'wiretap', state: 'disabled', next_step: 'Remove wiretap from WYTHE_DISABLED_PLUGINS.' },
  ],
  problems: [
    {
      name: 'hub-topology',
      state: 'blocked',
      distribution: 'wythe-plugin-hub-topology',
      reason: 'outside trusted site-packages prefixes',
      command: "uv tool install --with ./plugins/wythe-plugin-hub-topology 'wythe[treesitter]>=0.2.11'",
    },
  ],
  available: [
    {
      name: 'cpsat',
      state: 'available',
      command: "uv tool install --with ./plugins/wythe-plugin-cpsat 'wythe[treesitter]>=0.2.11'",
    },
  ],
};

test('every state has meta, and only blocked and failed need attention', () => {
  const states: PluginState[] = ['active', 'blocked', 'failed', 'disabled', 'shadowed', 'available'];
  for (const s of states) assert.ok(PLUGIN_STATE_META[s].label.length > 0, s);
  assert.deepEqual(states.filter(needsAttention), ['blocked', 'failed']);
});

test('normalizePluginName folds separators, case and the distribution prefix', () => {
  assert.equal(normalizePluginName('wythe-plugin-Compiler_IR'), 'compiler-ir');
  assert.equal(normalizePluginName(' apple_ipc '), 'apple-ipc');
});

test('groupPluginRows orders attention first, sorts names, and drops empty groups', () => {
  const groups = groupPluginRows(INV);
  assert.deepEqual(
    groups.map((g) => g.key),
    ['attention', 'active', 'off', 'available'],
  );
  assert.deepEqual(groups[1].rows.map((r) => r.name), ['container-sources', 'tach-boundaries']);
  const quiet = groupPluginRows({ ...INV, problems: [], available: [] });
  assert.deepEqual(quiet.map((g) => g.key), ['active', 'off']);
});

test('pluginSummaryLabel turns amber only when something needs attention', () => {
  assert.deepEqual(pluginSummaryLabel(INV), { text: '1 needs attention', tone: 'amber', attention: true });
  assert.deepEqual(pluginSummaryLabel({ ...INV, needs_attention: 0 }), {
    text: '2 active',
    tone: 'teal',
    attention: false,
  });
});

test('findPluginRow matches by name or distribution across all lists', () => {
  assert.equal(findPluginRow(INV, 'wythe-plugin-hub-topology')?.state, 'blocked');
  assert.equal(findPluginRow(INV, 'CPSAT')?.state, 'available');
  assert.equal(findPluginRow(INV, 'nope'), undefined);
  assert.equal(findPluginRow(undefined, 'cpsat'), undefined);
});

test('describePluginRun phrases every outcome', () => {
  const runs = indexPluginRuns([
    { name: 'agent_harness', outcome: 'ran', finding_count: 3 },
    { name: 'binary', outcome: 'ran', finding_count: 0 },
  ]);
  assert.equal(describePluginRun(runs.get('agent-harness')), 'Ran · 3 findings');
  assert.equal(describePluginRun(runs.get('binary')), 'Ran · no findings');
  assert.equal(describePluginRun({ name: 'x', outcome: 'on_demand' }), 'On demand');
  assert.equal(describePluginRun({ name: 'x', outcome: 'blocked' }), 'Did not run (blocked)');
  assert.equal(describePluginRun({ name: 'x', outcome: 'disabled' }), 'Skipped (disabled)');
  assert.equal(describePluginRun({ name: 'x', outcome: 'failed' }), 'Failed this scan');
  assert.equal(describePluginRun(undefined), 'Not in this scan');
});

test('viewPluginGuidance never tells the user to install a plugin that is installed', () => {
  const blocked = viewPluginGuidance(INV, 'hub-topology', 'Hub & Surface Map');
  assert.equal(blocked.state, 'blocked');
  assert.match(blocked.title, /installed but blocked/);
  assert.match(blocked.body, /--allow-local-plugins/);
  assert.ok(blocked.command?.includes('wythe-plugin-hub-topology'));

  const missing = viewPluginGuidance(INV, 'cpsat', 'CP-SAT');
  assert.equal(missing.state, 'available');
  assert.match(missing.title, /needs a plugin/);
  assert.ok(missing.command?.startsWith('uv tool install'));

  const off = viewPluginGuidance(INV, 'wiretap', 'Wiretap');
  assert.equal(off.state, 'disabled');
  assert.match(off.body, /WYTHE_DISABLED_PLUGINS/);

  const active = viewPluginGuidance(INV, 'tach-boundaries', 'Some view');
  assert.match(active.title, /not available for this target/);

  assert.equal(viewPluginGuidance(undefined, 'hub-topology', 'Hub & Surface Map').state, 'unknown');
});
