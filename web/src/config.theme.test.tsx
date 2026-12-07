// @vitest-environment jsdom
/** Runtime theme for a separately hosted UI: favicon, theme-color and custom CSS from /api/config. */
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetRuntimeConfig } from "./api";
import { ConfigProvider } from "./config";
import { fakeServer, testConfig, type FakeServer } from "./test/server";

let srv: FakeServer;
const API = "https://api.example.com";

beforeEach(() => {
  resetRuntimeConfig();
  document.head.innerHTML = '<link rel="icon" href="/favicon.svg" type="image/svg+xml"><title>Hush</title>';
  srv = fakeServer();
  srv.on("GET /config.json", { apiUrl: API });
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  resetRuntimeConfig();
});

const themed = (theme: object) =>
  testConfig({ appName: "Acme Vault", theme: { mode: "light", primary: "#c2410c", ...theme } as never });

describe("runtime theme", () => {
  it("applies app name, favicon and theme-color from the API's config", async () => {
    srv.on("GET /api/config", themed({ faviconUrl: `${API}/branding/logo.svg?v=1` }));
    render(<ConfigProvider><p>app</p></ConfigProvider>);
    await screen.findByText("app");
    expect(document.title).toBe("Acme Vault");
    const icons = document.querySelectorAll<HTMLLinkElement>('link[rel~="icon"]');
    expect(icons).toHaveLength(1);
    expect(icons[0]!.href).toBe(`${API}/branding/logo.svg?v=1`);
    expect(icons[0]!.hasAttribute("type")).toBe(false);
    expect(document.querySelector<HTMLMetaElement>('meta[name="theme-color"]')!.content).toBe("#c2410c");
    expect(srv.calls.map((c) => c.url)).toContain(`${API}/api/config`);
  });

  it("waits for the operator's stylesheet before the first render (no unstyled flash)", async () => {
    srv.on("GET /api/config", themed({ customCss: `${API}/branding/custom.css?v=2` }));
    render(<ConfigProvider><p>app</p></ConfigProvider>);
    await vi.waitFor(() => expect(document.getElementById("hush-custom-css")).not.toBeNull());
    const link = document.getElementById("hush-custom-css") as HTMLLinkElement;
    expect(link.href).toBe(`${API}/branding/custom.css?v=2`);
    expect(screen.queryByText("app")).toBeNull();
    link.dispatchEvent(new Event("load"));
    expect(await screen.findByText("app")).toBeTruthy();
  });

  it("leaves server-rendered favicon, theme-color and stylesheet alone (embedded UI)", async () => {
    srv.on("GET /config.json", Response.json({}, { status: 404 }));
    document.head.innerHTML +=
      '<link rel="icon" href="/branding/logo.svg?v=1"><link rel="stylesheet" href="/branding/custom.css?v=2"><meta name="theme-color" content="#c2410c">';
    srv.on("GET /api/config", themed({ faviconUrl: "/branding/logo.svg?v=1", customCss: "/branding/custom.css?v=2" }));
    render(<ConfigProvider><p>app</p></ConfigProvider>);
    await screen.findByText("app");
    expect(document.querySelectorAll('link[rel="stylesheet"]')).toHaveLength(1);
    expect(document.getElementById("hush-custom-css")).toBeNull();
    expect(document.querySelectorAll('meta[name="theme-color"]')).toHaveLength(1);
    expect([...document.querySelectorAll<HTMLLinkElement>('link[rel~="icon"]')].map((l) => l.getAttribute("href"))).toEqual([
      "/favicon.svg",
      "/branding/logo.svg?v=1",
    ]);
  });

  it("an invalid apiUrl shows a configuration error, not 'can't reach the server'", async () => {
    srv.on("GET /config.json", { apiUrl: "http://api.example.com" });
    render(<ConfigProvider><p>app</p></ConfigProvider>);
    expect(await screen.findByRole("heading", { name: "This site isn't set up correctly" })).toBeTruthy();
    expect(screen.getByText(/config\.json names no valid API address/)).toBeTruthy();
    expect(srv.calls.some((c) => new URL(c.url, location.href).hostname === "api.example.com")).toBe(false);
  });
});
