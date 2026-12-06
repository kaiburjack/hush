import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { DEFAULT_POLICY, DEFAULT_UI, api, setTimeouts, type AppConfig } from "./api";
import { detectLang, getLang, setLang } from "./i18n/core";
import { UiError, describeError } from "./i18n/errors";
import { useI18n } from "./i18n/react";

export type ThemeChoice = "system" | "light" | "dark";
const THEME_KEY = "hush:theme";

export function storedTheme(): ThemeChoice | null {
  try {
    const v = localStorage.getItem(THEME_KEY);
    return v === "light" || v === "dark" || v === "system" ? v : null;
  } catch {
    return null;
  }
}

/** Applies a light/dark/system choice to <html data-theme>. */
export function applyThemeChoice(choice: ThemeChoice) {
  const root = document.documentElement;
  if (choice === "light" || choice === "dark") root.dataset.theme = choice;
  else delete root.dataset.theme;
}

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

export function useConfig(): AppConfig {
  const c = useContext(ConfigContext);
  if (!c) throw new Error("useConfig outside ConfigProvider");
  return c;
}

function isColor(v: string | undefined | null): v is string {
  return !!v && typeof CSS !== "undefined" && CSS.supports("color", v);
}

/** Picks black or white text for a background color using relative luminance. */
function readableOn(color: string): string {
  const probe = document.createElement("span");
  probe.style.color = color;
  document.body.appendChild(probe);
  const rgb = getComputedStyle(probe).color.match(/[\d.]+/g)?.map(Number) ?? [0, 0, 0];
  probe.remove();
  const [r, g, b] = rgb.slice(0, 3).map((c) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  }) as [number, number, number];
  const lum = 0.2126 * r + 0.7152 * g + 0.0722 * b;
  return lum > 0.4 ? "#10181f" : "#ffffff";
}

/** Applies the operator's theme; resolves once a stylesheet it adds has loaded (or failed). */
function applyTheme(cfg: AppConfig): Promise<void> {
  const root = document.documentElement;
  const { primary, accent, mode, customCss } = cfg.theme ?? {};
  if (isColor(primary)) {
    root.style.setProperty("--primary", primary);
    root.style.setProperty("--on-primary", readableOn(primary));
  }
  if (isColor(accent)) root.style.setProperty("--accent", accent);
  // A visitor's own choice wins when the switcher is enabled.
  const own = cfg.ui.themeSwitcher ? storedTheme() : null;
  applyThemeChoice(own ?? (mode === "light" || mode === "dark" ? mode : "system"));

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

export function ConfigProvider({ children }: { children: ReactNode }) {
  const { t } = useI18n();
  const [state, setState] = useState<LoadState>({ status: "loading" });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let cancelled = false;
    api.config().then(
      async (raw) => {
        if (cancelled) return;
        const config = normalizeConfig(raw);
        setTimeouts(config.timeouts);
        await applyTheme(config);
        if (!cancelled) setState({ status: "ready", config });
      },
      (e: unknown) => {
        if (!cancelled) setState({ status: "error", error: e });
      },
    );
    return () => {
      cancelled = true;
    };
  }, [attempt]);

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
