/**
 * Words for a scan in progress (#159): what the viewer says while a map loads.
 *
 * Pure functions over `GET /api/v1/scans/{slug}/status`, tested by `npm run test:scene`.
 */

import { formatObservedInstant } from './clock';

export interface ScanStatusLike {
  running: boolean;
  running_seconds?: number | null;
  last_completed_at?: string | null;
  last_completed_digest?: string | null;
}

export function formatElapsedSeconds(seconds: number): string {
  const total = Math.max(0, Math.floor(seconds));
  if (total < 60) return `${total} s`;
  const minutes = Math.floor(total / 60);
  if (minutes < 60) return `${minutes} min ${total % 60} s`;
  return `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

/** `Scanning, started 12 s ago`, or null when this server is not scanning the target. */
export function describeRunningScan(status: ScanStatusLike | null | undefined): string | null {
  if (!status?.running || status.running_seconds == null) return null;
  return `Scanning, started ${formatElapsedSeconds(status.running_seconds)} ago`;
}

export function describeLastScan(status: ScanStatusLike | null | undefined): string | null {
  if (!status) return null;
  if (!status.last_completed_at) return 'No completed scan of this repository is recorded yet.';
  const digest = status.last_completed_digest ? ` (${status.last_completed_digest.slice(0, 12)})` : '';
  return `Last completed scan: ${formatObservedInstant(status.last_completed_at)}${digest}`;
}
