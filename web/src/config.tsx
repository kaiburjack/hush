import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { DEFAULT_POLICY, DEFAULT_UI, api, setTimeouts, type AppConfig } from "./api";
import { detectLang, getLang, setLang } from "./i18n/core";
import { describeError } from "./i18n/errors";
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

function applyTheme(cfg: AppConfig) {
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

  const existing = document.getElementById("hush-custom-css");
  if (customCss && !existing) {
    const link = document.createElement("link");
    link.id = "hush-custom-css";
    link.rel = "stylesheet";
    link.href = customCss;
    document.head.appendChild(link);
  }
}

type LoadState = { status: "loading" } | { status: "error"; error: unknown } | { status: "ready"; config: AppConfig };

export function ConfigProvider({ children }: { children: ReactNode }) {
  const { t } = useI18n();
  const [state, setState] = useState<LoadState>({ status: "loading" });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let cancelled = false;
    api.config().then(
      (raw) => {
        if (cancelled) return;
        const config = normalizeConfig(raw);
        setTimeouts(config.timeouts);
        applyTheme(config);
        setState({ status: "ready", config });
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
          <h1>{t("boot.unreachable")}</h1>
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
