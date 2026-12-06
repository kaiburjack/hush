/** Tiny fetch router for component tests: route by "METHOD path" and record calls. */
import { vi } from "vitest";
import { DEFAULT_POLICY, DEFAULT_UI, type AppConfig } from "../api";

export type Handler = (req: { url: string; init: RequestInit; body: unknown; headers: Headers }) => Response | Promise<Response>;

export interface FakeServer {
  calls: { method: string; url: string; headers: Headers; body: unknown }[];
  on(route: string, h: Handler | Response | object): void;
  count(route: string): number;
}

export function fakeServer(): FakeServer {
  const routes = new Map<string, Handler>();
  const calls: FakeServer["calls"] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string, init: RequestInit = {}) => {
      const method = (init.method ?? "GET").toUpperCase();
      const url = String(input);
      const path = url.replace(/^https?:\/\/[^/]+/, "").split("?")[0]!;
      const headers = new Headers(init.headers as HeadersInit);
      const body = typeof init.body === "string" ? JSON.parse(init.body) : init.body;
      calls.push({ method, url, headers, body });
      const h = routes.get(`${method} ${path}`);
      if (!h) return Response.json({ error: `unmocked ${method} ${path}`, code: "not_found" }, { status: 404 });
      return h({ url, init, body, headers });
    }),
  );
  return {
    calls,
    on(route, h) {
      routes.set(route, typeof h === "function" ? (h as Handler) : h instanceof Response ? () => (h as Response).clone() : () => Response.json(h));
    },
    count(route) {
      const [m, p] = route.split(" ");
      return calls.filter((c) => c.method === m && c.url.split("?")[0] === p).length;
    },
  };
}

export function testConfig(over: Partial<AppConfig> = {}): AppConfig {
  return {
    appName: "Hush",
    logoUrl: null,
    theme: { mode: "light" },
    footer: null,
    auth: { enabled: false, loginUrl: "/auth/login", logoutUrl: "/auth/logout", requireForCreate: false },
    limits: {
      maxSecretBytes: 1 << 20,
      maxSecretBytesSignedIn: 1 << 20,
      maxFileBytes: 100 << 20,
      expiries: [3600, 86400, 604800],
      defaultExpiry: 86400,
      maxExpiry: 30 * 86400,
      allowCustomExpiry: true,
    },
    features: { files: true, requests: true, receipts: true, readOnly: false },
    user: null,
    linksUrl: null,
    policy: DEFAULT_POLICY,
    ui: DEFAULT_UI,
    ...over,
  };
}
