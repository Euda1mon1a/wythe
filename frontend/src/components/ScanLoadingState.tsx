'use client';

import { useScanStatus } from '@/hooks/useAtlas';
import { describeLastScan, describeRunningScan } from '@/lib/wytheScanStatus';

/** Shown while a map loads: how long the scan has run, and what the last finished one was. */
export function ScanLoadingState({ activeSlug }: { activeSlug: string }) {
  const { data: status } = useScanStatus(activeSlug, true);
  const last = describeLastScan(status);
  return (
    <div className="flex h-96 flex-col items-center justify-center gap-2 font-mono text-xs text-slate-300">
      <p>{describeRunningScan(status) ?? 'Checking for a finished scan of this repository…'}</p>
      {last && <p className="text-slate-400">{last}</p>}
    </div>
  );
}
