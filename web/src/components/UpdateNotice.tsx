import { useEffect, useId } from "react";
import { useI18n } from "../i18n/react";
import { buildWatcher, isIdFreePath, pageNav, useBuildState } from "../lib/buildWatch";

/**
 * When the server has settled on a newer UI, the next in-app link to an ID-free page (no secret,
 * request or inbox ID in its URL) loads that page in full, which picks up the new bundle, instead
 * of routing in place. Nothing is lost: the page being left goes away either way, and nothing on
 * it holds off reloads (see lib/buildWatch).
 */
export function useReloadOnNavigation() {
  useEffect(() => {
    const onClick = (e: MouseEvent) => {
      if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
      const a = e.target instanceof Element ? e.target.closest<HTMLAnchorElement>("a[href]") : null;
      if (!a || (a.target && a.target !== "_self") || a.hasAttribute("download")) return;
      const url = new URL(a.href, window.location.href);
      if (url.origin !== window.location.origin || !isIdFreePath(url.pathname)) return;
      // An anchor on this page (the skip link): no navigation at all.
      if (url.hash && url.pathname === window.location.pathname && url.search === window.location.search) return;
      const w = buildWatcher();
      if (!w.canReloadSilently()) return;
      // Runs before the router's own handler (capture on document), which skips prevented clicks.
      e.preventDefault();
      w.markReload();
      pageNav.assign(url.href);
    };
    document.addEventListener("click", onClick, true);
    return () => document.removeEventListener("click", onClick, true);
  }, []);
}

/**
 * "Update available — Reload": floats over the page (fixed, so it moves nothing), never takes
 * focus, and is announced politely by a live region that is always present. Hidden while the page
 * holds off reloads (a revealed secret, a one-time secret held in this tab, a transfer, unsaved
 * input) and once dismissed: its Reload never destroys anything.
 */
export function UpdateNotice() {
  const { t } = useI18n();
  const { update, held, dismissed } = useBuildState();
  const titleId = useId();
  const visible = update !== null && !held && !dismissed;
  return (
    <>
      <div className="visually-hidden" role="status">
        {visible ? t("layout.updateAnnounce") : ""}
      </div>
      {visible && (
        <section className="update-notice" aria-labelledby={titleId} data-testid="update-notice">
          <p className="update-notice-text">
            <strong id={titleId}>{t("layout.updateTitle")}</strong> <span>{t("layout.updateBody")}</span>
          </p>
          <div className="update-notice-actions">
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => {
                const w = buildWatcher();
                // Something must not be lost (e.g. a burned secret held in memory): never reload.
                if (w.snapshot().held) return;
                w.markReload();
                pageNav.reload();
              }}
            >
              {t("layout.updateReload")}
            </button>
            <button type="button" className="btn btn-quiet" onClick={() => buildWatcher().dismiss()}>
              {t("layout.dismiss")}
            </button>
          </div>
        </section>
      )}
    </>
  );
}
