import assert from 'node:assert/strict';
import { test } from 'node:test';
import { describeLastScan, describeRunningScan, formatElapsedSeconds } from '../wytheScanStatus';

test('formatElapsedSeconds stays short from seconds to hours', () => {
  assert.equal(formatElapsedSeconds(0.4), '0 s');
  assert.equal(formatElapsedSeconds(59.9), '59 s');
  assert.equal(formatElapsedSeconds(200), '3 min 20 s');
  assert.equal(formatElapsedSeconds(3725), '1 h 2 min');
  assert.equal(formatElapsedSeconds(-3), '0 s');
});

test('a running scan says when it started, and an idle server never claims to be scanning', () => {
  assert.equal(
    describeRunningScan({ running: true, running_seconds: 12.7 }),
    'Scanning, started 12 s ago',
  );
  assert.equal(describeRunningScan({ running: false, running_seconds: null }), null);
  assert.equal(describeRunningScan(undefined), null);
});

test('the last completed scan is dated, and its absence is stated once the status is known', () => {
  const text = describeLastScan({
    running: true,
    running_seconds: 3,
    last_completed_at: '2026-03-04T05:06:07+00:00',
    last_completed_digest: 'abcdef0123456789',
  });
  assert.match(text ?? '', /^Last completed scan: Mar \d{2}, .*\(abcdef012345\)$/);
  assert.match(describeLastScan({ running: true }) ?? '', /^No completed scan/);
  assert.equal(describeLastScan(null), null);
});
