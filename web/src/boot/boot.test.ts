// @vitest-environment jsdom
/**
 * The boot script of prerendered pages: theme and language before the first paint, the first view
 * in that language, by the same rules as the app (config.tsx applyTheme, i18n detectLang).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { boot } from "./boot";

function page() {
  document.body.innerHTML =
    '<div id="root"></div><template id="hush-pr-en"><h1>Share</h1></template><template id="hush-pr-de"><h1>Teilen</h1></template>';
}

const root = () => document.getElementById("root")!;

beforeEach(() => {
  page();
  localStorage.clear();
  delete document.documentElement.dataset.theme;
  document.documentElement.removeAttribute("style");
  vi.spyOn(navigator, "languages", "get").mockReturnValue(["en-US"]);
});

afterEach(() => vi.restoreAllMocks());

describe("boot", () => {
  it("draws the view in the browser's language", () => {
    vi.spyOn(navigator, "languages", "get").mockReturnValue(["fr-FR", "de-AT", "en"]);
    boot({});
    expect(document.documentElement.lang).toBe("de");
    expect(root().innerHTML).toBe("<h1>Teilen</h1>");
  });

  it("uses the saved language only with the switcher", () => {
    localStorage.setItem("hush:lang", "de");
    boot({});
    expect(root().textContent).toBe("Share");
    page();
    boot({ langSwitcher: "" });
    expect(root().textContent).toBe("Teilen");
  });

  it("the operator's mode, unless the visitor chose (with the switcher)", () => {
    localStorage.setItem("hush:theme", "light");
    boot({ mode: "dark" });
    expect(document.documentElement.dataset.theme).toBe("dark");
    page();
    boot({ mode: "dark", themeSwitcher: "" });
    expect(document.documentElement.dataset.theme).toBe("light");
    page();
    localStorage.setItem("hush:theme", "system");
    boot({ mode: "dark", themeSwitcher: "" });
    expect(document.documentElement.dataset.theme).toBeUndefined();
  });

  it("applies valid brand colors only", () => {
    vi.stubGlobal("CSS", { supports: (_p: string, v: string) => v.startsWith("#") });
    boot({ primary: "#c2410c", accent: "url(x)" });
    const s = document.documentElement.style;
    expect(s.getPropertyValue("--primary")).toBe("#c2410c");
    expect(s.getPropertyValue("--on-primary")).toMatch(/^#/);
    expect(s.getPropertyValue("--accent")).toBe("");
    vi.unstubAllGlobals();
  });

  it("leaves the page to the app without WebCrypto, or when something is drawn already", () => {
    vi.stubGlobal("crypto", {});
    boot({});
    expect(root().innerHTML).toBe("");
    vi.unstubAllGlobals();
    root().innerHTML = "<p>app</p>";
    boot({});
    expect(root().innerHTML).toBe("<p>app</p>");
  });

  it("offline.html: the view even without WebCrypto (no app runs), and Try again reloads", () => {
    vi.stubGlobal("crypto", {});
    const reload = vi.fn();
    vi.stubGlobal("location", { ...window.location, reload });
    document.body.innerHTML = '<div id="root"></div><template id="hush-pr-en"><h1>Offline</h1><button data-reload="">Try again</button></template>';
    boot({ offline: "" });
    expect(root().querySelector("h1")?.textContent).toBe("Offline");
    root().querySelector("button")!.click();
    expect(reload).toHaveBeenCalledOnce();
    vi.unstubAllGlobals();
  });
});
