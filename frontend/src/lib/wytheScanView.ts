/**
 * Binds a plugin view to the scan it was asked for (#156).
 *
 * The server answers 409 when its current scan has another digest. The returned digest is
 * checked here too, so a view of scan B can never be cached or drawn as a view of scan A.
 *
 * No imports: compiled and tested under `npm run test:scene` with plain Node.
 */

export class ScanDigestMismatchError extends Error {
  readonly status = 409;

  constructor(expectedDigest: string, returnedDigest: string) {
    super(`This view was made from scan ${returnedDigest}, not the requested ${expectedDigest}.`);
    this.name = 'ScanDigestMismatchError';
  }
}

/** True for the check below and for the server's own 409. */
export function isScanDigestMismatch(error: unknown): boolean {
  return (error as { status?: number } | null | undefined)?.status === 409;
}

/** Query options that only ever succeed with a view of the scan named by `scanDigest`. */
export function scanViewQuery<K extends readonly unknown[], V extends { content_digest: string }>(
  queryKey: K,
  scanDigest: string,
  fetchView: () => Promise<V>,
) {
  return {
    queryKey,
    queryFn: async (): Promise<V> => {
      const view = await fetchView();
      if (view.content_digest !== scanDigest) {
        throw new ScanDigestMismatchError(scanDigest, view.content_digest);
      }
      return view;
    },
    staleTime: Infinity,
    retry: false as const,
  };
}
