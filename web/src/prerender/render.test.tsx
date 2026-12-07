// @vitest-environment jsdom
/**
 * The build's prerender (render.tsx): every route in every language, markers the server can
 * evaluate (internal/server/prerender.go), and nothing a strict CSP would refuse. That the app
 * draws the same view over it is checked in real browsers (e2e/prerender.spec.ts).
 */
import { expect, it } from "vitest";
import { FLAGS, ROUTES, TOKENS, prerenderAll } from "./render";

const MARKER = /<!--hush:(if|elif|else|end)((?: !?[A-Za-z]+)*)-->/g;

it("renders every route and language with well-formed markers", () => {
  const out = prerenderAll();
  expect(out.routes.map((r) => r.pattern)).toEqual(ROUTES.map((r) => r.pattern));
  expect(out.routes.at(-1)!.pattern).toBe("*");
  for (const r of out.routes) {
    for (const lang of out.langs) {
      const html = r.views[lang];
      expect(html, `${r.pattern} ${lang}`).toMatch(/^<div class="shell">.*<header class="topbar">.*<main /);
      expect(html).not.toMatch(/\sstyle=|<script|<footer/);
      let open = false;
      for (const [, kind, cond] of html.matchAll(MARKER)) {
        for (const lit of cond!.trim().split(" ").filter(Boolean)) expect(FLAGS).toContain(lit.replace(/^!/, ""));
        if (kind === "if") expect(open, `nested if in ${r.pattern}`).toBe(false);
        else expect(open, `${kind} outside a block in ${r.pattern}`).toBe(true);
        open = kind === "if" || kind === "elif" || kind === "else";
      }
      expect(open, `unclosed block in ${r.pattern}`).toBe(false);
      expect(html.replace(MARKER, "")).not.toMatch(/<!--/);
    }
  }
  const home = out.routes[0]!.views;
  expect(home.en).toContain(TOKENS.appName);
  expect(home.en).toContain(`${TOKENS.loginUrl}?next=${TOKENS.next}"`);
  expect(home.de).toContain('aria-label="Hauptmenü"');
  // The pages whose first view the server can't know: the top bar only.
  for (const p of ["/receipt", "/r/:id", "/inbox/:id"]) {
    expect(out.routes.find((r) => r.pattern === p)!.views.en).toMatch(/<main [^>]*><\/main>/);
  }
});
