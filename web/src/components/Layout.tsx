import { useEffect, useState, type MouseEvent } from "react";
import { Link, NavLink, Outlet, useLocation } from "react-router";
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
        <nav className="nav" aria-label={t("layout.navMain")}>
          {canCreate && (
            <NavLink to="/" end>
              {t("layout.navShare")}
            </NavLink>
          )}
          {showRequests && (
            <NavLink to="/request" className="nav-badged">
              {t("layout.navRequests")}
              {/* The badge slot is always there (fixed size), so a count arriving shifts nothing. */}
              <span className={`nav-badge${waiting > 0 ? "" : " is-empty"}`} aria-hidden="true">
                {waiting > 0 ? waiting : ""}
              </span>
              {waiting > 0 && (
                <span className="visually-hidden">{t("layout.repliesWaiting", { count: waiting })}</span>
              )}
            </NavLink>
          )}
          {canCreate && cfg.features.receipts && <NavLink to="/receipts">{t("layout.navReceipts")}</NavLink>}
          {cfg.user && <NavLink to="/dashboard">{t("layout.navMyLinks")}</NavLink>}
          {cfg.ui.helpPage && <NavLink to="/help">{t("layout.navHelp")}</NavLink>}
          {cfg.auth.enabled &&
            (cfg.user ? (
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
            ))}
        </nav>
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
