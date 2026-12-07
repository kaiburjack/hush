// @vitest-environment jsdom
/**
 * A prerendered page carries its /api/config (internal/server/prerender.go): the app uses it
 * instead of asking, once, and it settles the runtime config (the page's server is the API).
 */
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { api, resetRuntimeConfig } from "./api";
import { apiBase } from "./lib/apiBase";
import { testConfig } from "./test/server";

let urls: string[];

beforeEach(() => {
  resetRuntimeConfig();
  urls = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) => {
      urls.push(String(url));
      if (url === "/config.json") return Response.json({ apiUrl: null });
      return Response.json(testConfig({ appName: "Fetched" }));
    }),
  );
});

afterEach(() => {
  vi.unstubAllGlobals();
  resetRuntimeConfig();
  document.body.innerHTML = "";
});

function embed(text: string, type = "application/json") {
  const s = document.createElement("script");
  s.type = type;
  s.id = "hush-config";
  s.text = text;
  document.body.append(s);
}

it("uses the embedded config without a request, once", async () => {
  embed(JSON.stringify(testConfig({ appName: "Embedded" })));
  expect((await api.config()).appName).toBe("Embedded");
  expect(urls).toEqual([]);
  expect(document.getElementById("hush-config")).toBeNull();
  expect(apiBase(), "same origin").toBeFalsy();
  // Later loads ("Try again") ask the server, without reading /config.json again.
  expect((await api.config()).appName).toBe("Fetched");
  expect(urls).toEqual(["/api/config"]);
});

it("ignores what isn't a JSON data block", async () => {
  embed("{not json");
  expect((await api.config()).appName).toBe("Fetched");
  embed(JSON.stringify(testConfig({ appName: "Embedded" })), "text/plain");
  resetRuntimeConfig();
  expect((await api.config()).appName).toBe("Fetched");
});

it("rejects an embedded config that isn't one", async () => {
  embed(JSON.stringify({ appName: 1 }));
  await expect(api.config()).rejects.toThrow();
});
