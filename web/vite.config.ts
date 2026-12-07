import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import type { Plugin } from "vite";
import { defineConfig } from "vitest/config";
import { distBuildId, withBuildMeta } from "./src/lib/buildId.ts";
import { WORDLIST_PATH, servedWordlist } from "./src/lib/wordlistSource.ts";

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
        return html.replace(/<(?:script|link)\b[^>]*>/g, (tag) => {
          if (/\sintegrity=/.test(tag)) return tag;
          if (tag.startsWith("<link") && !/\srel="(?:stylesheet|modulepreload)"/.test(tag)) return tag;
          const url = /\s(?:src|href)="([^"]+)"/.exec(tag)?.[1];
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
      if (!build) return `export const wordlist = { load: () => import(${JSON.stringify(WORDS)}).then((m) => m.default) };\n`;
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

const backend = process.env.HUSH_BACKEND ?? "http://localhost:1337";
const proxied = ["/api", "/auth", "/branding", "/mock-oidc", "/healthz"];

export default defineConfig({
  plugins: [wordlistAsset(), subresourceIntegrity(), buildIdMeta()],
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
