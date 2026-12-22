import assert from 'node:assert/strict';
import { test } from 'node:test';
import { QueryClient } from '@tanstack/react-query';
import { ScanDigestMismatchError, isScanDigestMismatch, scanViewQuery } from '../wytheScanView';

const view = (digest: string) => ({ content_digest: digest, source_commit: 'c1', payload: { hubs: 2 } });
const key = (digest: string) => ['scan-view', 'parcels', 'hub-topology', digest] as const;

test('a view of the requested scan is cached under that scan', async () => {
  const qc = new QueryClient();
  const got = await qc.fetchQuery(scanViewQuery(key('A'), 'A', async () => view('A')));
  assert.equal(got.content_digest, 'A');
  assert.deepEqual(qc.getQueryData(key('A')), view('A'));
  qc.clear();
});

test('A to B on the same target and commit is an error and is never cached as A', async () => {
  const qc = new QueryClient();
  let served = 'B';
  const ask = (digest: string) =>
    qc.fetchQuery(scanViewQuery(key(digest), digest, async () => view(served)));

  await assert.rejects(ask('A'), (err: unknown) => {
    assert.ok(err instanceof ScanDigestMismatchError);
    assert.ok(isScanDigestMismatch(err));
    assert.match(err.message, /scan B, not the requested A/);
    return true;
  });
  assert.equal(qc.getQueryData(key('A')), undefined);
  assert.equal(qc.getQueryState(key('A'))?.status, 'error');

  // Loading the current scan asks under its own digest, and the error did not stick to A.
  assert.equal((await ask('B')).content_digest, 'B');
  served = 'A';
  assert.equal((await ask('A')).content_digest, 'A');
  qc.clear();
});

test('the server\'s 409 counts as a mismatch, and other failures do not', () => {
  assert.equal(isScanDigestMismatch(Object.assign(new Error('conflict'), { status: 409 })), true);
  assert.equal(isScanDigestMismatch(Object.assign(new Error('bad'), { status: 502 })), false);
  assert.equal(isScanDigestMismatch(new Error('offline')), false);
  assert.equal(isScanDigestMismatch(null), false);
});
