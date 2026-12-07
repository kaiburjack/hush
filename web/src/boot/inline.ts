/**
 * The boot script of a prerendered page (src/prerender/render.tsx). The server inlines it (allowed
 * by its hash in the CSP) after the page's `<template id="hush-pr-<lang>">` views, so it runs while
 * the page is parsed, before the first paint:
 *
 * - the theme: the operator's colors and mode and the visitor's saved light/dark choice, from the
 *   script's own data attributes (data-primary, data-accent, data-mode, data-theme-switcher);
 * - the language: the visitor's saved choice (data-lang-switcher) or the browser's;
 * - the first view in that language, cloned into #root.
 *
 * It uses the app's own code for each decision (boot.ts, with src/lib/theme.ts and
 * src/i18n/detect.ts), so the app's first render (main.tsx) draws the same view over it and nothing
 * moves. No sinks: it sets attributes and CSS properties and clones a template (Trusted Types,
 * `trusted-types 'none'`).
 */
import { boot } from "./boot";

boot((document.currentScript as HTMLScriptElement | null)?.dataset ?? {});
