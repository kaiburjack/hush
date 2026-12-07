import { useEffect, useLayoutEffect, useRef, useState, type MouseEvent } from "react";
import { Link, NavLink, Outlet, useLocation } from "../lib/router";
import { applyThemeChoice, saveThemeChoice, storedTheme, useConfig, type ThemeChoice } from "../config";
import type { MsgKey } from "../i18n/core";
import { LanguageSwitcher, useI18n } from "../i18n/react";
import { useWaitingReplies } from "../lib/requestStatus";
import { clearRevocationFailed, revocationFailed, signOut } from "../lib/signOut";
import { ErrorBoundary, Notice } from "./ui";
import { UpdateNotice, useReloadOnNavigation } from "./UpdateNotice";

function Mark() {
  // Default mark: a closed envelope flap, drawn in the primary color.
  return (
    <svg className="brand-mark" viewBox="0 0 32 32" width="28" height="28" aria-hidden="true">
      <rect x="3" y="7" width="26" height="18" rx="3" fill="none" stroke="currentColor" strokeWidth="2.2" />
      <path d="M4.5 9 16 18l11.5-9" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinejoin="round" />
    </svg>
  );
}

const THEMES: { value: ThemeChoice; label: MsgKey }[] = [
  { value: "system", label: "layout.themeSystem" },
  { value: "light", label: "layout.themeLight" },
  { value: "dark", label: "layout.themeDark" },
];

function ThemeSwitcher() {
  const { t } = useI18n();
  const [choice, setChoice] = useState<ThemeChoice>(() => storedTheme() ?? "system");
  return (
    <label className="theme-switcher">
      <span className="visually-hidden">{t("layout.theme")}</span>
      <select
        value={choice}
        onChange={(e) => {
          const c = e.target.value as ThemeChoice;
          setChoice(c);
          saveThemeChoice(c);
          applyThemeChoice(c);
        }}
      >
        {THEMES.map((th) => (
          <option key={th.value} value={th.value}>
            {t(th.label as "layout.themeSystem")}
          </option>
        ))}
      </select>
    </label>
  );
}

/**
 * On narrow screens the nav is one row that scrolls sideways when it doesn't fit (styles.css
 * "Header"): keeps the current page's link in view and fades the edge(s) with more links behind.
 * Scrolling and masks move nothing (no layout shift).
 */
function useNavStrip(path: string) {
  const ref = useRef<HTMLElement>(null);
  useLayoutEffect(() => {
    const nav = ref.current;
    if (!nav) return;
    const update = () => {
      const more = nav.scrollWidth - nav.clientWidth;
      nav.dataset.fade = more <= 1 ? "" : nav.scrollLeft <= 1 ? "end" : nav.scrollLeft >= more - 1 ? "start" : "both";
    };
    const active = nav.querySelector<HTMLElement>("a.active");
    if (active && nav.scrollWidth > nav.clientWidth) {
      const left = active.offsetLeft - nav.offsetLeft;
      const pad = 24; // keep it clear of the fade
      if (left < nav.scrollLeft + pad) nav.scrollLeft = left - pad;
      else if (left + active.offsetWidth > nav.scrollLeft + nav.clientWidth - pad) nav.scrollLeft = left + active.offsetWidth - nav.clientWidth + pad;
    }
    update();
    nav.addEventListener("scroll", update, { passive: true });
    window.addEventListener("resize", update);
    // The links change too (language, sign-in): watch the row's content as well as its box.
    const ro = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(update);
    ro?.observe(nav);
    for (const el of nav.children) ro?.observe(el);
    return () => {
      nav.removeEventListener("scroll", update);
      window.removeEventListener("resize", update);
      ro?.disconnect();
    };
  }, [path]);
  return ref;
}

/** Focuses <main> without touching the URL fragment (which may hold a decryption key). */
function skipToMain(e: MouseEvent) {
  e.preventDefault();
  const main = document.getElementById("main");
  main?.focus();
}

export function Layout() {
  const cfg = useConfig();
  const { t } = useI18n();
  const loc = useLocation();
  const [signingOut, setSigningOut] = useState(false);
  const canCreate = !cfg.features.readOnly;
  const showRequests = canCreate && cfg.features.requests;
  const waiting = useWaitingReplies(showRequests);
  const navRef = useNavStrip(loc.pathname);
  useReloadOnNavigation();
  // Shown once, from the first render of the page sign-out led to, so it moves nothing (M7).
  const [revokeFailed, setRevokeFailed] = useState(revocationFailed);
  useEffect(() => {
    if (revokeFailed) clearRevocationFailed();
  }, [revokeFailed]);

  return (
    <div className="shell">
      <a className="skip-link" href="#main" onClick={skipToMain}>
        {t("layout.skip")}
      </a>
      <header className="topbar">
        <Link to="/" className="brand" aria-label={cfg.ui.hideAppName ? cfg.appName : undefined}>
          {cfg.logoUrl ? <img src={cfg.logoUrl} alt="" className="brand-logo" width="28" height="28" /> : <Mark />}
          {!cfg.ui.hideAppName && <span className="brand-name">{cfg.appName}</span>}
        </Link>
        <nav className="nav" ref={navRef} aria-label={t("layout.navMain")}>
          {canCreate && (
            <NavLink to="/" end>
              {t("layout.navShare")}
            </NavLink>
          )}
          {showRequests && (
            <NavLink to="/request" className="nav-badged">
              {t("layout.navRequests")}
              {/* Drawn over the link's top-right corner, outside the flow: a count arriving moves nothing. */}
              {waiting > 0 && (
                <span className="nav-badge" aria-hidden="true">
                  {waiting > 9 ? "9+" : waiting}
                </span>
              )}
              {waiting > 0 && (
                <span className="visually-hidden">{t("layout.repliesWaiting", { count: waiting })}</span>
              )}
            </NavLink>
          )}
          {canCreate && cfg.features.receipts && <NavLink to="/receipts">{t("layout.navReceipts")}</NavLink>}
          {cfg.user && <NavLink to="/dashboard">{t("layout.navMyLinks")}</NavLink>}
          {cfg.ui.helpPage && <NavLink to="/help">{t("layout.navHelp")}</NavLink>}
        </nav>
        {/* An action, not a place: next to the brand on narrow screens, after the nav otherwise. */}
        {cfg.auth.enabled && (
          <div className="account">
            {cfg.user ? (
              <button
                type="button"
                className="nav-button"
                disabled={signingOut}
                title={cfg.user.email}
                onClick={async () => {
                  setSigningOut(true);
                  window.location.assign(await signOut(cfg.auth.logoutUrl));
                }}
              >
                {t("layout.signOut")}
              </button>
            ) : (
              <a className="nav-button" href={`${cfg.auth.loginUrl}?next=${encodeURIComponent(loc.pathname)}`}>
                {t("layout.signIn")}
              </a>
            )}
          </div>
        )}
      </header>
      <main id="main" className="main" tabIndex={-1}>
        {revokeFailed && (
          <div className="session-notice" role="status">
            <Notice tone="warn" title={t("layout.revokeFailedTitle")}>
              {t("layout.revokeFailedBody")}
            </Notice>
            <button type="button" className="btn btn-small btn-quiet" onClick={() => setRevokeFailed(false)}>
              {t("layout.dismiss")}
            </button>
          </div>
        )}
        <ErrorBoundary key={loc.pathname}>
          <Outlet />
        </ErrorBoundary>
      </main>
      <footer className="footer">
        <p>{cfg.footer ?? t("layout.footerDefault")}</p>
        {cfg.user && <p className="footer-user break-anywhere">{t("layout.signedInAs", { email: cfg.user.email })}</p>}
        <div className="footer-row">
          {(cfg.ui.privacyNoticeUrl || cfg.ui.imprintUrl) && (
            <nav className="footer-links" aria-label={t("layout.legal")}>
              {cfg.ui.privacyNoticeUrl && (
                <a href={cfg.ui.privacyNoticeUrl} rel="noopener noreferrer">
                  {t("layout.privacy")}
                </a>
              )}
              {cfg.ui.imprintUrl && (
                <a href={cfg.ui.imprintUrl} rel="noopener noreferrer">
                  {t("layout.imprint")}
                </a>
              )}
            </nav>
          )}
          <div className="footer-controls">
            {cfg.ui.languageSwitcher && (
              <div className="lang-slot" data-slot="language">
                <LanguageSwitcher />
              </div>
            )}
            {cfg.ui.themeSwitcher && <ThemeSwitcher />}
          </div>
        </div>
      </footer>
      <UpdateNotice />
    </div>
  );
}
