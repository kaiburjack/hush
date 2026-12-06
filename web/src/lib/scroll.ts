/**
 * Before a long-running action swaps a page's content for a shorter or taller result (a link
 * that is ready, a reply that was sent), scroll to the top and let that paint first.
 *
 * Otherwise a page scrolled down to its submit button would see the footer move when the
 * document's height changes: a layout shift, because the result arrives long after the click.
 * At the top the footer is below the fold (main has min-height: 100svh), and scrolling itself
 * is never a layout shift, so the swap that follows moves nothing visible.
 */
export function toTopBeforeSwap(): Promise<void> {
  if (typeof window === "undefined" || typeof document === "undefined") return Promise.resolve();
  if (document.hidden || (window.scrollY ?? 0) === 0) return Promise.resolve();
  window.scrollTo({ top: 0, left: 0, behavior: "instant" });
  return new Promise((resolve) => {
    // Two frames: the first paints the scrolled page, the swap renders in a later one. The timer
    // is a fallback for when frames don't run (e.g. the tab is hidden mid-way).
    const fallback = setTimeout(resolve, 250);
    requestAnimationFrame(() =>
      requestAnimationFrame(() => {
        clearTimeout(fallback);
        resolve();
      }),
    );
  });
}
