/** Mobile screen checks shared by specs: overflow, 44 px tap targets, 16 px inputs. */
import { expect, type Page } from "@playwright/test";

/** Visible elements a finger has to hit, with their sizes. Inline links in running text are exempt (WCAG 2.5.8). */
export async function smallTargets(page: Page) {
  return page.evaluate(() => {
    const out: string[] = [];
    const sel = "button, a.btn, nav a, .nav-button, select, input:not([type=hidden]):not([type=file]), textarea, summary, [role=tab]";
    for (const el of document.querySelectorAll<HTMLElement>(sel)) {
      if (el.closest(".skip-link") || el.classList.contains("skip-link")) continue;
      const style = getComputedStyle(el);
      if (style.visibility === "hidden" || style.display === "none") continue;
      let r = el.getBoundingClientRect();
      if (r.width === 0 && r.height === 0) continue;
      // A switch is operated through its whole label.
      if (el.getAttribute("role") === "switch") {
        const label = el.closest(".toggle")?.querySelector("label");
        if (label) r = label.getBoundingClientRect();
      }
      if (r.height < 44 || r.width < 44) {
        out.push(
          `${el.tagName.toLowerCase()} "${(el.textContent || el.getAttribute("aria-label") || (el as HTMLInputElement).name || "").trim().slice(0, 30)}" ${Math.round(r.width)}x${Math.round(r.height)}`,
        );
      }
    }
    return out;
  });
}

export async function smallInputs(page: Page) {
  return page.evaluate(() =>
    [...document.querySelectorAll<HTMLElement>("input:not([type=checkbox]):not([type=radio]):not([type=file]), select, textarea")]
      .filter((el) => el.getBoundingClientRect().height > 0)
      .map((el) => [el.getAttribute("aria-label") || el.id, parseFloat(getComputedStyle(el).fontSize)] as const)
      .filter(([, size]) => size < 16),
  );
}

export async function overflow(page: Page) {
  return page.evaluate(() => {
    const vw = document.documentElement.clientWidth;
    /** Inside a box that scrolls sideways and itself fits (the header nav's row): reachable, not overflow. */
    const clipped = (el: HTMLElement) => {
      for (let a = el.parentElement; a && a !== document.body; a = a.parentElement) {
        if (/^(auto|scroll)$/.test(getComputedStyle(a).overflowX)) return a.getBoundingClientRect().right <= vw + 1;
      }
      return false;
    };
    const wide = [...document.querySelectorAll<HTMLElement>("body *")]
      .filter((el) => {
        const r = el.getBoundingClientRect();
        return r.width > 0 && r.right > vw + 1 && !el.closest(".visually-hidden, .skip-link") && !clipped(el);
      })
      .slice(0, 5)
      .map((el) => `${el.tagName.toLowerCase()}.${el.className} right=${Math.round(el.getBoundingClientRect().right)}`);
    // Only a positive difference is overflow. With classic (non-overlay) scrollbars, as on the
    // Linux CI runners, Chrome reports the root's scrollWidth below clientWidth (by the scrollbar's
    // width) on a page tall enough to scroll, because of `scrollbar-gutter: stable`.
    return { scroll: Math.max(0, document.documentElement.scrollWidth - vw), wide };
  });
}

/** Whether the current project is a touch device (phone/tablet projects). */
export const isTouch = (projectUse: { hasTouch?: boolean }) => !!projectUse.hasTouch;

/** No horizontal overflow on any screen; on touch projects also 44 px targets and 16 px inputs. */
export async function checkScreen(page: Page, what: string, touch = true) {
  await page.waitForTimeout(150);
  expect(await overflow(page), `horizontal overflow on ${what}`).toEqual({ scroll: 0, wide: [] });
  if (!touch) return;
  expect(await smallTargets(page), `tap targets under 44px on ${what}`).toEqual([]);
  expect(await smallInputs(page), `inputs under 16px on ${what}`).toEqual([]);
}
