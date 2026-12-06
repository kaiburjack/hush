import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

const backend = process.env.HUSH_BACKEND ?? "http://localhost:1337";
const proxied = ["/api", "/auth", "/branding", "/mock-oidc", "/healthz"];

export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
    // Strict CSP / Trusted Types (W3): every supported browser has native modulepreload, so skip
    // Vite's polyfill (a MutationObserver + fetch shim) and keep the output free of extra sinks.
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
    coverage: {
      provider: "v8",
      include: ["src/**/*.{ts,tsx}"],
      exclude: ["src/**/*.test.{ts,tsx}", "src/main.tsx", "src/test/**"],
      reporter: ["text-summary", "text"],
    },
  },
});
