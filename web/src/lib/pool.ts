/** Status lookups run at a time for a list (receipts, stored requests): a long list must not trip the rate limit. */
export const STATUS_CHECK_CONCURRENCY = 4;

/**
 * Runs `fn` over `items` with at most `limit` calls in flight, in order. `fn` should handle its
 * own errors (a rejection stops only that worker). Once `stop()` returns true no new item starts,
 * e.g. after the page that asked has gone away.
 */
export async function forEachLimited<T>(
  items: readonly T[],
  limit: number,
  fn: (item: T) => Promise<void>,
  stop: () => boolean = () => false,
): Promise<void> {
  let next = 0;
  const worker = async () => {
    while (next < items.length && !stop()) {
      await fn(items[next++]!);
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, worker));
}
