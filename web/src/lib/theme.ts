/**
 * Light/dark choice and the operator's brand colors. Dependency-free: besides the app (config.tsx),
 * the boot script the server inlines into prerendered pages (src/boot/inline.ts) runs this same
 * code before the first paint, so the prerendered view already has the theme the app will apply.
 */
export type ThemeChoice = "system" | "light" | "dark";
export const THEME_KEY = "hush:theme";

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

/**
 * The visitor's saved choice when the theme switcher is enabled, else the operator's mode
 * (theme.mode), else the system's.
 */
export function themeChoice(themeSwitcher: boolean, mode: string | undefined | null): ThemeChoice {
  const own = themeSwitcher ? storedTheme() : null;
  return own ?? (mode === "light" || mode === "dark" ? mode : "system");
}

export function isColor(v: string | undefined | null): v is string {
  return !!v && typeof CSS !== "undefined" && CSS.supports("color", v);
}

/** Picks black or white text for a background color using relative luminance. */
export function readableOn(color: string): string {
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

/** The operator's primary and accent colors (theme.primary_color / accent_color), when valid. */
export function applyColors(primary: string | undefined | null, accent: string | undefined | null) {
  const root = document.documentElement;
  if (isColor(primary)) {
    root.style.setProperty("--primary", primary);
    root.style.setProperty("--on-primary", readableOn(primary));
  }
  if (isColor(accent)) root.style.setProperty("--accent", accent);
}
