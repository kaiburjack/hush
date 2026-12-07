import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { DEFAULT_POLICY, DEFAULT_UI, api, setTimeouts, type AppConfig } from "./api";
import { detectLang, getLang, setLang } from "./i18n/core";
import { UiError, describeError } from "./i18n/errors";
import { useI18n } from "./i18n/react";
import { applyColors, applyThemeChoice, isColor, THEME_KEY, themeChoice, type ThemeChoice } from "./lib/theme";

export { applyThemeChoice, storedTheme, type ThemeChoice } from "./lib/theme";

export function saveThemeChoice(choice: ThemeChoice) {
  try {
    localStorage.setItem(THEME_KEY, choice);
  } catch {
    /* storage disabled: the choice lasts for this page only */
  }
  applyThemeChoice(choice);
}

/** Fills in sections an older server (or a test) may not send. */
export function normalizeConfig(c: AppConfig): AppConfig {
  // prefetchSecret may come at the top level or under policy (like the CLI accepts); absent = true.
  const prefetch = c.prefetchSecret ?? c.policy?.prefetchSecret;
  return {
    ...c,
    prefetchSecret: prefetch !== false,
    linksUrl: c.linksUrl ?? null,
    auth: { requireForAll: false, logoutRedirect: false, ...c.auth },
    features: { restrictedRecipients: false, emailCodes: false, notifications: false, maxNoteLength: 0, ...c.features },
    policy: { ...DEFAULT_POLICY, ...c.policy, prefetchSecret: prefetch !== false },
    ui: { ...DEFAULT_UI, ...c.ui },
  };
}

const ConfigContext = createContext<AppConfig | null>(null);

/** A fixed config, without loading one (the build's prerender, src/prerender/render.tsx). */
export function StaticConfig({ config, children }: { config: AppConfig; children: ReactNode }) {
  return <ConfigContext.Provider value={config}>{children}</ConfigContext.Provider>;
}

export function useConfig(): AppConfig {
  const c = useContext(ConfigContext);
  if (!c) throw new Error("useConfig outside ConfigProvider");
  return c;
}

/** Applies the operator's theme; resolves once a stylesheet it adds has loaded (or failed). */
function applyTheme(cfg: AppConfig): Promise<void> {
  const { primary, accent, mode, customCss } = cfg.theme ?? {};
  applyColors(primary, accent);
  // A visitor's own choice wins when the switcher is enabled.
  applyThemeChoice(themeChoice(cfg.ui.themeSwitcher, mode));

  document.title = cfg.appName;

  // Without the switcher, the visitor's saved choice no longer applies (like the theme).
  if (!cfg.ui.languageSwitcher) {
    const lang = detectLang(false);
    if (lang !== getLang()) setLang(lang);
  }

  if (isColor(primary)) setThemeColor(primary);
  setFavicon(cfg.theme?.faviconUrl);
  return addCustomCss(customCss);
}

/** Absolute form of a URL from the config (relative ones are on the page's origin). */
function resolved(url: string): string | null {
  try {
    const u = new URL(url, document.baseURI);
    return u.protocol === "https:" || u.protocol === "http:" ? u.href : null;
  } catch {
    return null;
  }
}

/** <meta name="theme-color">: rendered by Hush for the embedded UI, added here for a separately hosted one. */
function setThemeColor(color: string) {
  let meta = document.querySelector<HTMLMetaElement>('meta[name="theme-color"]');
  if (meta?.content === color) return;
  if (!meta) {
    meta = document.createElement("meta");
    meta.name = "theme-color";
    document.head.appendChild(meta);
  }
  meta.content = color;
}

/** The operator's favicon (theme.faviconUrl) replaces the built-in one, unless it is already in place. */
function setFavicon(url: string | null | undefined) {
  const href = url ? resolved(url) : null;
  if (!href) return;
  const icons = [...document.querySelectorAll<HTMLLinkElement>('link[rel~="icon"]')];
  if (icons.some((l) => l.href === href)) return;
  const link = icons[0] ?? document.createElement("link");
  link.rel = "icon";
  link.removeAttribute("type"); // the operator's file may be a PNG or ICO
  link.href = href;
  if (!link.isConnected) document.head.appendChild(link);
}

/** How long the first render waits for the operator's stylesheet (then it renders without it). */
export const CUSTOM_CSS_WAIT_MS = 3000;

/**
 * The operator's stylesheet (theme.customCss). The embedded UI gets it in the server-rendered
 * HTML; a separately hosted UI adds it here, and the app's first render waits for it (briefly),
 * so the page never shows unstyled and then jumps.
 */
function addCustomCss(url: string | null | undefined): Promise<void> {
  const href = url ? resolved(url) : null;
  if (!href) return Promise.resolve();
  const present = [...document.querySelectorAll<HTMLLinkElement>('link[rel="stylesheet"]')].some((l) => l.href === href);
  if (present || document.getElementById("hush-custom-css")) return Promise.resolve();
  const link = document.createElement("link");
  link.id = "hush-custom-css";
  link.rel = "stylesheet";
  link.href = href;
  return new Promise<void>((done) => {
    const timer = setTimeout(done, CUSTOM_CSS_WAIT_MS);
    const finish = () => {
      clearTimeout(timer);
      done();
    };
    link.addEventListener("load", finish, { once: true });
    link.addEventListener("error", finish, { once: true });
    document.head.appendChild(link);
  });
}

const isUiError = (e: unknown, key: string) => e instanceof UiError && e.key === key;

type LoadState = { status: "loading" } | { status: "error"; error: unknown } | { status: "ready"; config: AppConfig };

/** Loads /api/config and applies its theme; `live()` false: stop before changing anything. */
async function loadConfig(live: () => boolean): Promise<LoadState | null> {
  try {
    const config = normalizeConfig(await api.config());
    if (!live()) return null;
    setTimeouts(config.timeouts);
    await applyTheme(config);
    return { status: "ready", config };
  } catch (error) {
    return { status: "error", error };
  }
}

let preloaded: LoadState | null = null;

/**
 * Loads the config before the app's first render (main.tsx, over a prerendered page): the first
 * render then draws the finished view, without a loading state in between.
 */
export async function preloadConfig(): Promise<void> {
  preloaded = await loadConfig(() => true);
}

export function ConfigProvider({ children }: { children: ReactNode }) {
  const { t } = useI18n();
  const [state, setState] = useState<LoadState>(() => {
    const p = preloaded;
    preloaded = null;
    return p ?? { status: "loading" };
  });
  const [attempt, setAttempt] = useState(0);
  const [preloadedFirst] = useState(() => state.status !== "loading");

  useEffect(() => {
    if (attempt === 0 && preloadedFirst) return;
    let cancelled = false;
    void loadConfig(() => !cancelled).then((s) => {
      if (s && !cancelled) setState(s);
    });
    return () => {
      cancelled = true;
    };
  }, [attempt, preloadedFirst]);

  if (state.status === "loading") {
    return (
      <div className="boot" aria-busy="true">
        <span className="spinner" aria-hidden="true" />
        <span className="visually-hidden">{t("boot.loading")}</span>
      </div>
    );
  }
  if (state.status === "error") {
    return (
      <div className="boot">
        <div className="boot-error" role="alert">
          <h1>{isUiError(state.error, "boot.badRuntimeConfig") ? t("boot.misconfigured") : t("boot.unreachable")}</h1>
          <p>{describeError(state.error)}</p>
          <button className="btn" onClick={() => { setState({ status: "loading" }); setAttempt((a) => a + 1); }}>
            {t("boot.tryAgain")}
          </button>
        </div>
      </div>
    );
  }
  return <ConfigContext.Provider value={state.config}>{children}</ConfigContext.Provider>;
}
