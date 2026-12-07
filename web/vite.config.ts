import { createHash } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { build as viteBuild, createServer, type Plugin } from "vite";
import { defineConfig } from "vitest/config";
import { distBuildId, withBuildMeta } from "./src/lib/buildId.ts";
import { WORDLIST_PATH, servedWordlist } from "./src/lib/wordlistSource.ts";
import { CACHE_PREFIX, type SwBuild } from "./src/sw/worker.ts";

/**
 * Subresource Integrity on the built index.html: `integrity="sha384-…"` on the entry script and
 * on stylesheet / modulepreload links, from the emitted files' bytes. A separately hosted UI's
 * HTML doesn't come from Hush (README "Hosting the UI separately"), so the browser checks every
 * asset against the HTML it was deployed with. Hush's embedded UI serves the same HTML (any
 * integrity it renders is the same sha384 of the same bytes).
 */
function subresourceIntegrity(): Plugin {
  let base = "/";
  return {
    name: "hush-sri",
    apply: "build",
    enforce: "post",
    configResolved(c) {
      base = c.base;
    },
    transformIndexHtml: {
      order: "post",
      handler(html, ctx) {
        const bundle = ctx.bundle;
        if (!bundle) return html;
        // Case-insensitive, as HTML is (Vite writes lower case, a plugin might not).
        return html.replace(/<(?:script|link)\b[^>]*>/gi, (tag) => {
          if (/\sintegrity=/i.test(tag)) return tag;
          if (/^<link/i.test(tag) && !/\srel="(?:stylesheet|modulepreload)"/i.test(tag)) return tag;
          const url = /\s(?:src|href)="([^"]+)"/i.exec(tag)?.[1];
          if (!url?.startsWith(base)) return tag;
          const out = bundle[url.slice(base.length)];
          if (!out) return tag;
          const bytes = out.type === "chunk" ? out.code : out.source;
          const hash = createHash("sha384").update(bytes).digest("base64");
          return tag.replace(/\s*\/?>$/, (end) => ` integrity="sha384-${hash}"${end}`);
        });
      },
    },
  };
}

/**
 * `<meta name="hush-build" content="…">` in the built index.html: the ID of the bundle, computed
 * like the server's X-Hush-Build (src/lib/buildId.ts), from the files as written. Embedded, Hush
 * serves the same value (and fixes a tag that disagrees); hosted separately, it is the page's only
 * baseline for noticing a new server build (src/lib/buildWatch.ts).
 */
function buildIdMeta(): Plugin {
  let outDir = "";
  return {
    name: "hush-build-id",
    apply: "build",
    enforce: "post",
    configResolved(c) {
      outDir = resolve(c.root, c.build.outDir);
    },
    // After every file is on disk (public/ included): the ID covers exactly what dist/assets holds.
    closeBundle: {
      order: "post",
      sequential: true,
      handler() {
        const index = resolve(outDir, "index.html");
        writeFileSync(index, withBuildMeta(readFileSync(index, "utf8"), distBuildId(outDir)));
      },
    },
  };
}

/**
 * The EFF wordlist for passphrases (src/lib/wordlist.ts), from internal/passgen's copy (checked
 * against its pinned SHA-256: a different list fails the build), as served: the CC BY attribution,
 * then one word per line (src/lib/wordlistSource.ts servedWordlist). In a build it is not bundled:
 * it is written as data, `assets/wordlist-<hash>.txt`, and the bundle gets only its file name and
 * SHA-384, so it can be fetched on demand with integrity. `hush -export-assets`, the manifest and
 * the build ID cover it like every other asset. In dev and in tests the same text comes from a
 * virtual module instead.
 */
function wordlistAsset(): Plugin {
  const API = "virtual:hush-wordlist";
  const WORDS = "virtual:hush-wordlist-words";
  let build = false;
  let assetsDir = "assets";
  return {
    name: "hush-wordlist",
    configResolved(c) {
      build = c.command === "build";
      assetsDir = c.build.assetsDir;
    },
    resolveId(id) {
      return id === API || id === WORDS ? "\0" + id : undefined;
    },
    load(id) {
      if (id !== "\0" + API && id !== "\0" + WORDS) return undefined;
      this.addWatchFile(WORDLIST_PATH);
      const text = servedWordlist();
      if (id === "\0" + WORDS) return `export default ${JSON.stringify(text)};\n`;
      // WORDS is a constant without quotes or backslashes: a plain string literal.
      if (!build) return `export const wordlist = { load: () => import("${WORDS}").then((m) => m.default) };\n`;
      const file = `wordlist-${createHash("sha256").update(text).digest("base64url").slice(0, 10)}.txt`;
      this.emitFile({ type: "asset", fileName: `${assetsDir}/${file}`, source: text });
      const integrity = "sha384-" + createHash("sha384").update(text).digest("base64");
      return `export const wordlist = { file: ${JSON.stringify(file)}, integrity: ${JSON.stringify(integrity)} };\n`;
    },
  };
}

/**
 * Preact runs the app (about 10 KB instead of React's ~200 KB): the code keeps React's API and
 * types, and every React import resolves to preact/compat, in the build, the dev server and the
 * unit tests alike. JSX compiles straight to Preact's runtime.
 */
const preactAliases = [
  { find: /^react$/, replacement: "preact/compat" },
  { find: /^react-dom$/, replacement: "preact/compat" },
  { find: /^react-dom\/client$/, replacement: "preact/compat/client" },
  { find: /^react-dom\/test-utils$/, replacement: "preact/test-utils" },
  { find: /^react\/jsx-runtime$/, replacement: "preact/jsx-runtime" },
  { find: /^react\/jsx-dev-runtime$/, replacement: "preact/jsx-dev-runtime" },
];

/** dist/prerender.json: what the server needs to serve prerendered pages (src/prerender/render.tsx). */
const PRERENDER_FILE = "prerender.json";

/**
 * The prerendered first views and their boot script (src/prerender/render.tsx,
 * src/boot/inline.ts), written to dist/prerender.json for the server, which builds each route's
 * page from them at startup. Not part of what a separately hosted UI serves (its index.html stays
 * a plain shell); the server never serves the file itself.
 */
function prerender(): Plugin {
  let root = "";
  let outDir = "";
  return {
    name: "hush-prerender",
    apply: "build",
    enforce: "post",
    configResolved(c) {
      root = c.root;
      outDir = resolve(c.root, c.build.outDir);
    },
    closeBundle: {
      order: "post",
      sequential: true,
      async handler() {
        const script = await classicScript(root, "src/boot/inline.ts");
        const views = await renderViews(root);
        writeFileSync(resolve(outDir, PRERENDER_FILE), JSON.stringify({ ...views, script }) + "\n");
      },
    },
  };
}

/**
 * dist/sw.js, the service worker (src/sw/sw.ts), with this build's cache name (the build ID, as
 * `<meta name="hush-build">` has it) and files: every UI build has a different worker, which
 * browsers install on their next page load. Next to index.html, not in assets/: its URL must stay
 * the same (and it is never immutable); Hush serves it with its own headers.
 */
function serviceWorker(): Plugin {
  let root = "";
  let outDir = "";
  let assetsDir = "assets";
  let base = "/";
  return {
    name: "hush-sw",
    apply: "build",
    enforce: "post",
    configResolved(c) {
      root = c.root;
      outDir = resolve(c.root, c.build.outDir);
      assetsDir = c.build.assetsDir;
      base = c.base;
    },
    closeBundle: {
      order: "post",
      sequential: true,
      async handler() {
        const assets = readdirSync(resolve(outDir, assetsDir))
          .filter((f) => !/\.(gz|br|map)$/.test(f))
          .sort()
          .map((f) => `${base}${assetsDir}/${f}`);
        // The icon of the offline page too (internal/server/pwa.go): it loads without a connection.
        if (readdirSync(outDir).includes("favicon.svg")) assets.push(`${base}favicon.svg`);
        const build: SwBuild = { cache: CACHE_PREFIX + distBuildId(outDir), assets, offline: `${base}offline.html` };
        writeFileSync(resolve(outDir, "sw.js"), (await classicScript(root, "src/sw/sw.ts", { __HUSH_SW__: JSON.stringify(build) })) + "\n");
      },
    },
  };
}

/** `entry` as one self-contained, minified classic script (`define`: constants filled in). */
async function classicScript(root: string, entry: string, define: Record<string, string> = {}): Promise<string> {
  const out = await viteBuild({
    configFile: false,
    root,
    logLevel: "warn",
    define,
    build: {
      write: false,
      minify: true,
      emptyOutDir: false,
      lib: { entry: resolve(root, entry), formats: ["iife"], name: "hush" },
    },
  });
  const chunks = (Array.isArray(out) ? out : [out]).flatMap((o) => ("output" in o ? o.output : [])).filter((o) => o.type === "chunk");
  if (chunks.length !== 1) throw new Error(`${entry}: expected one chunk, got ${chunks.length}`);
  return chunks[0]!.code.trim();
}

/** Runs src/prerender/render.tsx through Vite (TSX, the Preact aliases) in a jsdom window. */
async function renderViews(root: string): Promise<Record<string, unknown>> {
  const { JSDOM } = await import("jsdom");
  const dom = new JSDOM("<!doctype html><html><head></head><body></body></html>", { url: "https://hush.invalid/", pretendToBeVisual: true });
  const restore = installGlobals(dom.window as unknown as Record<string, unknown>);
  const server = await createServer({
    configFile: false,
    root,
    logLevel: "warn",
    appType: "custom",
    server: { middlewareMode: true, hmr: false, ws: false, watch: null },
    optimizeDeps: { noDiscovery: true, include: [] },
    resolve: { alias: preactAliases },
    oxc: { jsx: { runtime: "automatic", importSource: "preact" } },
    plugins: [wordlistAsset()],
  });
  try {
    const mod = (await server.ssrLoadModule("/src/prerender/render.tsx")) as { prerenderAll: () => Record<string, unknown> };
    return mod.prerenderAll();
  } finally {
    await server.close();
    restore();
    dom.window.close();
  }
}

/** The window's globals on globalThis (like Vitest's jsdom environment); returns the undo. */
function installGlobals(win: Record<string, unknown>): () => void {
  const g = globalThis as Record<string, unknown>;
  const keys = new Set(Object.getOwnPropertyNames(win).filter((k) => !k.startsWith("_") && !(k in g)));
  for (const k of ["window", "self", "document", "navigator", "location", "history", "localStorage", "sessionStorage"]) keys.add(k);
  const saved: [string, PropertyDescriptor | undefined][] = [];
  for (const k of keys) {
    const v = win[k];
    saved.push([k, Object.getOwnPropertyDescriptor(g, k)]);
    Object.defineProperty(g, k, {
      value: typeof v === "function" && !/^[A-Z]/.test(k) ? (v as (...a: unknown[]) => unknown).bind(win) : v,
      configurable: true,
      writable: true,
    });
  }
  return () => {
    for (const [k, d] of saved.reverse()) {
      if (d) Object.defineProperty(g, k, d);
      else delete g[k];
    }
  };
}

const backend = process.env.HUSH_BACKEND ?? "http://localhost:1337";
const proxied = ["/api", "/auth", "/branding", "/mock-oidc", "/healthz"];

export default defineConfig({
  plugins: [wordlistAsset(), subresourceIntegrity(), buildIdMeta(), prerender(), serviceWorker()],
  resolve: { alias: preactAliases },
  oxc: { jsx: { runtime: "automatic", importSource: "preact" } },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
    // Strict CSP / Trusted Types (W3): a single entry and no import(), so nothing is preloaded;
    // skip Vite's polyfill (a MutationObserver + fetch shim) and keep the output free of extra
    // sinks. (Not every supported browser has modulepreload: Safari 16.4-16.x and Firefox 114 don't.)
    modulePreload: { polyfill: false },
  },
  server: {
    proxy: Object.fromEntries(proxied.map((p) => [p, { target: backend, changeOrigin: false }])),
  },
  test: {
    // Pure modules run in node; DOM/React tests opt into jsdom with a
    // `// @vitest-environment jsdom` pragma.
    environment: "node",
    include: ["src/**/*.test.{ts,tsx}"],
    setupFiles: ["src/test/setup.ts"],
    testTimeout: 30000,
    restoreMocks: true,
    // Testing Library's ESM build, through Vite: its React imports get the Preact aliases too
    // (its default CommonJS build would require() the real react-dom).
    alias: [
      {
        find: /^@testing-library\/react$/,
        replacement: resolve(import.meta.dirname, "node_modules/@testing-library/react/dist/@testing-library/react.esm.js"),
      },
    ],
    server: { deps: { inline: ["@testing-library/react"] } },
    coverage: {
      provider: "v8",
      include: ["src/**/*.{ts,tsx}"],
      exclude: ["src/**/*.test.{ts,tsx}", "src/main.tsx", "src/test/**"],
      reporter: ["text-summary", "text"],
    },
  },
});
