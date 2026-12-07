/**
 * examples/static-ui (README "Hosting the UI separately"): the Caddy and nginx examples must
 * keep secret/request IDs out of shared caches (default deny: only Hush's ID-free pages and the
 * hashed assets are cacheable), and send the same CSP as e2e/static-ui.mjs, which the e2e suite
 * runs the built UI under. Neither server is needed: their routing rules are evaluated here.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

const root = resolve(import.meta.dirname, "../../..");
const read = (p: string) => readFileSync(resolve(root, p), "utf8");
const caddy = read("examples/static-ui/Caddyfile");
const nginx = read("examples/static-ui/nginx.conf");
const staticUi = read("web/e2e/static-ui.mjs");

/** The server's own list (internal/server/server.go idFreePages). */
function serverIdFree(): string[] {
  const m = /var idFreePages = map\[string\]bool\{([^}]*)\}/.exec(read("internal/server/server.go"));
  expect(m, "idFreePages not found in server.go").not.toBeNull();
  return [...m![1]!.matchAll(/"([^"]+)":\s*true/g)].map((x) => x[1]!).sort();
}

const PRIVATE = { cc: "private, no-cache", cdn: "no-store", surrogate: "no-store" };

const ID_ROUTES = ["/s/AbCdEfGh123", "/r/AbCdEfGh123", "/inbox/AbCdEfGh123", "/s/x?y=1", "/helpx", "/help/x", "/favicon.svg", "/unknown", "/receipt/abc"];
const ID_FREE = ["/", "/index.html", "/receipt", "/request", "/dashboard", "/receipts", "/help", "/help/", "/?lang=de"];

/** nginx: evaluates the `map $request_uri $hush_cache_control` block like nginx (first regex wins). */
function nginxHeaders(requestUri: string) {
  const block = /map \$request_uri \$hush_cache_control \{([\s\S]*?)\n\}/.exec(nginx)![1]!;
  let cc = "";
  let def = "";
  for (const line of block.split("\n")) {
    const m = /^\s*(\S+)\s+"([^"]*)";/.exec(line);
    if (!m) continue;
    if (m[1] === "default") def = m[2]!;
    else if (!cc && m[1]!.startsWith("~") && new RegExp(m[1]!.slice(1)).test(requestUri)) cc = m[2]!;
  }
  cc ||= def;
  const noStore = /map \$hush_cache_control \$hush_no_store \{\s*"private, no-cache"\s+"no-store";/.test(nginx) && cc === "private, no-cache";
  return { cc, cdn: noStore ? "no-store" : "", surrogate: noStore ? "no-store" : "" };
}

/** Caddy: evaluates the named path matchers and the header directives using them. */
function caddyHeaders(requestUri: string) {
  const path = requestUri.split("?")[0]!;
  const matcher = (name: string) => {
    const m = new RegExp(`@${name} (not )?path ([^\\n]+)`).exec(caddy)!;
    const hit = m[2]!.trim().split(/\s+/).some((p) => (p.endsWith("*") ? path.startsWith(p.slice(0, -1)) : path === p));
    return m[1] ? !hit : hit;
  };
  if (matcher("private")) {
    const block = /header @private \{([\s\S]*?)\}/.exec(caddy)![1]!;
    const get = (h: string) => new RegExp(`${h} "([^"]*)"`).exec(block)?.[1] ?? "";
    return { cc: get("Cache-Control"), cdn: get("CDN-Cache-Control"), surrogate: get("Surrogate-Control") };
  }
  for (const name of ["assets", "config", "idfree"]) {
    if (matcher(name)) return { cc: new RegExp(`header @${name} Cache-Control "([^"]*)"`).exec(caddy)![1]!, cdn: "", surrogate: "" };
  }
  return { cc: "", cdn: "", surrogate: "" };
}

describe.each([
  ["nginx.conf", nginxHeaders],
  ["Caddyfile", caddyHeaders],
])("examples/static-ui/%s", (_, headers) => {
  it.each(ID_ROUTES)("%s (may carry an ID): private, never in a shared cache", (uri) => {
    expect(headers(uri)).toEqual(PRIVATE);
  });
  it.each(ID_FREE)("%s (ID-free): no-cache", (uri) => {
    expect(headers(uri)).toEqual({ cc: "no-cache", cdn: "", surrogate: "" });
  });
  it("hashed assets are immutable, config.json is never stored", () => {
    expect(headers("/assets/index-CwfdxI3u.js").cc).toBe("public, max-age=31536000, immutable");
    expect(headers("/config.json").cc).toBe("no-store");
  });
});

describe("examples/static-ui agree with Hush and the e2e static host", () => {
  it("the ID-free pages are exactly the server's idFreePages", () => {
    const want = serverIdFree();
    const caddyIdFree = /@idfree path ([^\n]+)/.exec(caddy)![1]!.trim().split(/\s+/);
    expect([...new Set(caddyIdFree.map((p) => (p.length > 1 ? p.replace(/\/$/, "") : p)))].sort()).toEqual(want);
    const e2e = /const ID_FREE = new Set\(\[([^\]]*)\]\)/.exec(staticUi)![1]!;
    expect([...e2e.matchAll(/"([^"]+)"/g)].map((x) => x[1]!).sort()).toEqual(want);
    for (const p of want) expect(nginxHeaders(p).cc, p).toBe("no-cache");
  });

  it("both send the CSP the e2e suite runs the UI under", () => {
    const api = "https://api.example.com";
    const csp = (src: string) => /Content-Security-Policy "([^"]+)"/.exec(src)![1]!;
    const e2e = /"Content-Security-Policy":\s*([\s\S]*?),\n\s*"Referrer-Policy"/.exec(staticUi)![1]!
      .replace(/`\s*\+\s*`/g, "")
      .replace(/^`|`$/g, "")
      .replaceAll("${a}", ` ${api}`);
    expect(csp(caddy)).toBe(`${e2e}; upgrade-insecure-requests`);
    expect(csp(nginx)).toBe(csp(caddy));
    for (const h of ["Referrer-Policy", "X-Content-Type-Options", "Cross-Origin-Opener-Policy", "Cross-Origin-Embedder-Policy", "Strict-Transport-Security"]) {
      expect(caddy, h).toContain(h);
      expect(nginx, h).toContain(`add_header ${h}`);
    }
  });
});

// ---- Public immutable caching: flat asset names only, and never for errors ----

type NginxMap = { source: string; entries: [string, string][] };

/** The `map` blocks of an nginx config: source, then [key, value] pairs in file order (unquoted). */
function nginxMaps(conf: string): Map<string, NginxMap> {
  const maps = new Map<string, NginxMap>();
  for (const m of conf.matchAll(/^map\s+("[^"]*"|\S+)\s+\$(\w+)\s*\{([\s\S]*?)\n\}/gm)) {
    const entries: [string, string][] = [];
    for (const line of m[3]!.split("\n")) {
      const e = /^\s*("[^"]*"|\S+)\s+("[^"]*"|\S+);/.exec(line.replace(/\s+#.*$/, ""));
      if (e) entries.push([e[1]!.replace(/^"|"$/g, ""), e[2]!.replace(/^"|"$/g, "")]);
    }
    maps.set(m[2]!, { source: m[1]!.replace(/^"|"$/g, ""), entries });
  }
  return maps;
}

/** Evaluates `$name` like nginx: built-ins from `vars`; maps try exact keys, then regexes in order, then default. */
function nginxVar(conf: string, name: string, vars: Record<string, string>): string {
  const maps = nginxMaps(conf);
  const value = (n: string): string => {
    if (n in vars) return vars[n]!;
    const map = maps.get(n);
    if (!map) throw new Error(`unknown variable $${n}`);
    const interp = (s: string) => s.replace(/\$(\w+)/g, (_, v: string) => value(v));
    const input = interp(map.source);
    const exact = map.entries.find(([k]) => k !== "default" && !k.startsWith("~") && k === input);
    if (exact) return interp(exact[1]);
    for (const [k, v] of map.entries) {
      if (!k.startsWith("~")) continue;
      const re = k.startsWith("~*") ? new RegExp(k.slice(2), "i") : new RegExp(k.slice(1));
      if (re.test(input)) return interp(v);
    }
    const def = map.entries.find(([k]) => k === "default");
    return def ? interp(def[1]) : "";
  };
  return value(name);
}

/** Every `add_header Cache-Control $var [always]` line: its variable, and whether errors get it too. */
function cacheHeaderLines(conf: string): { variable: string; always: boolean }[] {
  return [...conf.matchAll(/^\s*add_header\s+Cache-Control\s+\$(\w+)(\s+always)?;/gm)].map((m) => ({ variable: m[1]!, always: !!m[2] }));
}

const IMMUTABLE = "public, max-age=31536000, immutable";
/** Request URIs (as received) that are not a flat file name directly below the assets directory. */
const notFlat = (dir: string) => [
  `${dir}..%2fs%2fAbCdEfGh123`,
  `${dir}%2e%2e/s/AbCdEfGh123`,
  `${dir}%2E%2E%2Fs%2FAbCdEfGh123`,
  `${dir}../s/AbCdEfGh123`,
  `${dir}./x.js`,
  `${dir}.hidden`,
  `${dir}sub/x.js`,
  `${dir}x.js/..%2f..%2fs%2fAbCdEfGh123`,
  dir,
];

describe("examples/static-ui/nginx.conf: immutable caching", () => {
  const cc = (uri: string, status: string) => nginxVar(nginx, cacheHeaderLines(nginx)[0]!.variable, { request_uri: uri, status });

  it("sends Cache-Control from one status-aware variable", () => {
    expect(cacheHeaderLines(nginx)).toEqual([{ variable: "hush_cache_header", always: true }]);
  });
  it.each(notFlat("/assets/"))("%s is not a public asset", (uri) => {
    expect(nginxVar(nginx, "hush_cache_control", { request_uri: uri })).toBe("private, no-cache");
    expect(cc(uri, "200")).not.toContain("public");
  });
  it("a flat asset name is immutable on 200/304 only; errors are never stored", () => {
    for (const uri of ["/assets/index-CwfdxI3u.js", "/assets/index-CwfdxI3u.js?v=1", "/assets/a.b-c_d.woff2"]) {
      expect(cc(uri, "200"), uri).toBe(IMMUTABLE);
      expect(cc(uri, "304"), uri).toBe(IMMUTABLE);
      for (const status of ["404", "403", "500", "502"]) expect(cc(uri, status), `${uri} ${status}`).toBe("no-store");
    }
  });
});

describe("examples/static-ui/Caddyfile: immutable caching", () => {
  /** Caddy matches the decoded, cleaned path (the one it serves). */
  const served = (uri: string) => {
    const out: string[] = [];
    for (const seg of decodeURIComponent(uri.split("?")[0]!).split("/").slice(1)) {
      if (seg === "..") out.pop();
      else if (seg !== ".") out.push(seg);
    }
    return "/" + out.join("/");
  };

  it.each(notFlat("/assets/").filter((u) => !served(u).startsWith("/assets/")))("%s is served (and cached) as a private page", (uri) => {
    expect(caddyHeaders(served(uri))).toEqual(PRIVATE);
  });
  it("errors override the asset header: a missing asset is never stored", () => {
    const errors = /handle_errors \{([\s\S]*?)\n\t\}/.exec(caddy)?.[1] ?? "";
    expect(errors, "handle_errors block").toMatch(/header Cache-Control "no-store"/);
    expect(errors).toMatch(/header CDN-Cache-Control "no-store"/);
  });
});

describe.each(["nginx.conf", "nginx-dir.conf"])("examples/asset-origin/%s: immutable caching", (file) => {
  const conf = read(`examples/asset-origin/${file}`);
  const cc = (uri: string, status: string) => nginxVar(conf, "asset_cache_control", { request_uri: uri, status });

  it("every Cache-Control header sent with `always` depends on the status", () => {
    const lines = cacheHeaderLines(conf);
    expect(lines.length).toBeGreaterThan(0);
    for (const l of lines.filter((x) => x.always)) {
      for (const status of ["404", "403", "500"]) {
        expect(nginxVar(conf, l.variable, { request_uri: "/hush/assets/index-CwfdxI3u.js", status }), status).not.toContain("immutable");
      }
    }
  });
  it.each(notFlat("/hush/assets/"))("%s is not a public asset", (uri) => {
    for (const status of ["200", "304", "404"]) expect(cc(uri, status), status).toBe("no-store");
  });
  it("a flat asset name is immutable on 200/304 only", () => {
    expect(cc("/hush/assets/index-CwfdxI3u.js", "200")).toBe(IMMUTABLE);
    expect(cc("/hush/assets/index-CwfdxI3u.js?x", "304")).toBe(IMMUTABLE);
    expect(cc("/hush/assets/index-CwfdxI3u.js", "404")).not.toContain("immutable");
    expect(cc("/hush/assets/index-CwfdxI3u.js", "500")).toBe("no-store");
  });
});

// ---- The passphrase word list: data fetched with integrity (DESIGN §2.12, §4.13) ----

/** A word list file name as the build writes it (web/vite.config.ts wordlistAsset: base64url hash). */
const WORDLIST_FILE = "wordlist-1Y7dAb4f-K.txt";

describe("the word list on a static host (examples/static-ui)", () => {
  it("is a same-origin fetch there: connect-src 'self' covers it", () => {
    for (const conf of [caddy, nginx]) expect(/Content-Security-Policy "[^"]*connect-src 'self'[ ;]/.test(conf)).toBe(true);
  });
  it.each([
    ["nginx.conf", nginxHeaders],
    ["Caddyfile", caddyHeaders],
  ])("%s caches it like every hashed asset", (_, headers) => {
    expect(headers(`/assets/${WORDLIST_FILE}`).cc).toBe(IMMUTABLE);
  });
});

describe.each(["nginx.conf", "nginx-dir.conf"])("the word list on an asset origin (examples/asset-origin/%s)", (file) => {
  const conf = read(`examples/asset-origin/${file}`);
  it("is a flat asset name: served, cached immutably, with CORS for the Hush origin", () => {
    expect(nginxVar(conf, "asset_cache_control", { request_uri: `/hush/assets/${WORDLIST_FILE}`, status: "200" })).toBe(IMMUTABLE);
    const location = /location (~ "[^"]+"|\/hush\/assets\/) \{([\s\S]*?)\n {4}\}/.exec(conf)!;
    if (location[1]!.startsWith("~")) expect(new RegExp(location[1]!.slice(3, -1)).test(`/hush/assets/${WORDLIST_FILE}`)).toBe(true);
    expect(location[2]).toMatch(/add_header Access-Control-Allow-Origin \$cors_origin;/);
    expect(nginxVar(conf, "cors_origin", { http_origin: "https://secrets.example.com" })).toBe("https://secrets.example.com");
    expect(nginxVar(conf, "cors_origin", { http_origin: "https://evil.example" })).toBe("");
  });
});

describe("the word list's type on an asset origin", () => {
  it("nginx-dir.conf serves .txt as UTF-8 text/plain (with its .gz sibling via gzip_static)", () => {
    const conf = read("examples/asset-origin/nginx-dir.conf");
    expect(conf).toMatch(/types \{[^}]*text\/plain\s+txt;/);
    expect(conf).toMatch(/charset_types[^;]*text\/plain/);
    expect(conf).toMatch(/gzip_static on;/);
  });
  it("sync.sh uploads .txt as UTF-8 text/plain", () => {
    const sync = read("examples/asset-origin/sync.sh");
    expect(sync).toMatch(/sync --include '\*\.txt' --content-type 'text\/plain; charset=utf-8'/);
    expect(sync).toMatch(/--exclude '\*\.txt'/);
  });
  it("e2e/static-ui.mjs, the e2e suite's asset origin, answers like the examples", () => {
    expect(staticUi).toMatch(/"\.txt": "text\/plain; charset=utf-8"/);
    expect(staticUi).toMatch(/"Access-Control-Allow-Origin": allowed/);
  });
});
