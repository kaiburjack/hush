/**
 * Build-time prerender (vite.config.ts `prerender()`, in Node with a jsdom window): each route's
 * first view (the top bar and the page heading, the page's largest text and so its LCP element)
 * rendered with the real components, for every language. The server completes these templates
 * for its config at startup (internal/server/prerender.go) and puts them in the page, where the
 * boot script (src/boot/inline.ts) shows the visitor's language before the first paint, long
 * before the bundle has loaded. The app's first render then draws the same view over it.
 *
 * What depends on the config is marked for the server:
 *
 * - `<!--hush:if a !b-->…<!--hush:elif c-->…<!--hush:else-->…<!--hush:end-->` (not nested): the
 *   first branch whose flags all hold (FLAGS; `!` negates) is kept, the others dropped;
 * - TOKENS: placeholders for the instance's values, replaced HTML-escaped.
 *
 * The offline page (offline.html, the service worker's answer to a page load without a connection,
 * src/sw/worker.ts) is rendered here too: the top bar without the account area, and the whole
 * OfflinePage below it.
 *
 * Only what the server can know is prerendered: views that depend on the URL fragment or on this
 * browser's storage (a tracking page, an inbox, a request reply form) get the top bar only, and
 * their content appears below it when the app renders, moving nothing. Nothing below the heading
 * is prerendered (forms depend on much more of the config), nor the footer (it starts below the
 * fold, see .main in styles.css).
 */
import { options, render } from "preact";
import { AppRoutes } from "../App";
import { DEFAULT_POLICY, DEFAULT_UI, type AppConfig } from "../api";
import { Layout } from "../components/Layout";
import { OfflinePage } from "../components/ui";
import { StaticConfig } from "../config";
import { LANGS, setLang, type Lang } from "../i18n/core";
import { MemoryRouter, Route, Routes } from "../lib/router";

/** The conditions the server evaluates (internal/server/prerender.go prerenderFlags). */
export const FLAGS = ["readOnly", "requests", "receipts", "helpPage", "auth", "user", "requireForCreate", "logo", "hideAppName"] as const;
type Flag = (typeof FLAGS)[number];
type Flags = Record<Flag, boolean>;

/** Placeholders the server replaces, HTML-escaped. */
export const TOKENS = {
  appName: "hushpr-app-name",
  logoUrl: "/hushpr-logo-url",
  loginUrl: "/hushpr-login-url",
  /** encodeURIComponent of the page's path (the sign-in link's `next`). */
  next: "hushpr-next",
  email: "hushpr-email@hushpr.invalid",
} as const;

/** Every optional part shown: the base render, from which each part is taken. */
const BASE: Flags = {
  readOnly: false,
  requests: true,
  receipts: true,
  helpPage: true,
  auth: true,
  user: true,
  requireForCreate: false,
  logo: true,
  hideAppName: false,
};

/** A view and when it shows: the first alternative whose condition holds ("" always does). */
interface Alt {
  when: string;
  flags: Partial<Flags>;
}

/** Layout.tsx: when each nav link shows, by its target. */
const NAV: Record<string, string> = {
  "/": "!readOnly",
  "/request": "!readOnly requests",
  "/receipts": "!readOnly receipts",
  "/dashboard": "user",
  "/help": "helpPage",
};

/** Layout.tsx: the brand (logo or mark; the name, or only as the link's label). */
const BRAND: Alt[] = [
  { when: "logo hideAppName", flags: { logo: true, hideAppName: true } },
  { when: "logo", flags: { logo: true, hideAppName: false } },
  { when: "hideAppName", flags: { logo: false, hideAppName: true } },
  { when: "", flags: { logo: false, hideAppName: false } },
];

/** Layout.tsx: sign out, or sign in (with accounts only). */
const ACCOUNT: Alt[] = [
  { when: "auth user", flags: { auth: true, user: true } },
  { when: "auth", flags: { auth: true, user: false } },
  { when: "", flags: { auth: false } },
];

interface RouteSpec {
  /** App.tsx's route, as the server matches it ("*": any other path). */
  pattern: string;
  /** A path the route renders at. */
  path: string;
  /** The page's first views (with a heading), or null: only the top bar. */
  views: Alt[] | null;
}

/** App.tsx's routes, and each page's first view by the config (the pages' own conditions). */
export const ROUTES: RouteSpec[] = [
  {
    pattern: "/",
    path: "/",
    views: [
      { when: "readOnly", flags: { readOnly: true } },
      { when: "requireForCreate !user", flags: { requireForCreate: true, user: false } },
      { when: "", flags: {} },
    ],
  },
  { pattern: "/s/:id", path: "/s/hushpr", views: [{ when: "", flags: {} }] },
  // The tracking token is in the URL fragment.
  { pattern: "/receipt", path: "/receipt", views: null },
  {
    pattern: "/request",
    path: "/request",
    views: [
      { when: "readOnly", flags: { readOnly: true } },
      { when: "!requests", flags: { requests: false } },
      { when: "requireForCreate !user", flags: { requireForCreate: true, user: false } },
      { when: "", flags: {} },
    ],
  },
  // The reply form and the inbox depend on the request (fetched) and this browser's keys.
  { pattern: "/r/:id", path: "/r/hushpr", views: null },
  { pattern: "/inbox/:id", path: "/inbox/hushpr", views: null },
  {
    pattern: "/dashboard",
    path: "/dashboard",
    views: [
      { when: "user", flags: { user: true } },
      { when: "", flags: { user: false } },
    ],
  },
  { pattern: "/receipts", path: "/receipts", views: [{ when: "", flags: {} }] },
  {
    pattern: "/help",
    path: "/help",
    views: [
      { when: "helpPage", flags: { helpPage: true } },
      { when: "", flags: { helpPage: false } },
    ],
  },
  { pattern: "*", path: "/hushpr-not-found", views: [{ when: "", flags: {} }] },
];

/** offline.html's routes: the layout around the offline page, whatever the path. */
function OfflineRoutes() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route path="*" element={<OfflinePage />} />
      </Route>
    </Routes>
  );
}

/** What a template is made of: a page's (the app's routes; heading only) or offline.html's. */
interface Shape {
  tree: typeof AppRoutes;
  /** The sign-in/sign-out area (offline it couldn't do anything). */
  account: boolean;
  /** What of the rendered <main> is kept. */
  content: (main: Element) => Node[];
}

const PAGE: Shape = { tree: AppRoutes, account: true, content: (main) => headingOf(main) };
const OFFLINE: Shape = { tree: OfflineRoutes, account: false, content: (main) => [...main.cloneNode(true).childNodes] };
const OFFLINE_ROUTE: RouteSpec = { pattern: "offline", path: "/hushpr-offline", views: [{ when: "", flags: {} }] };

function configFor(f: Flags): AppConfig {
  return {
    appName: TOKENS.appName,
    logoUrl: f.logo ? TOKENS.logoUrl : null,
    theme: {},
    footer: null,
    auth: { enabled: f.auth, loginUrl: TOKENS.loginUrl, logoutUrl: "/auth/logout", requireForCreate: f.auth && f.requireForCreate },
    limits: {
      maxSecretBytes: 1 << 20,
      maxSecretBytesSignedIn: 1 << 20,
      maxFileBytes: 1 << 20,
      expiries: [3600, 86400, 604800],
      defaultExpiry: 86400,
      maxExpiry: 604800,
      allowCustomExpiry: false,
    },
    features: { files: true, requests: f.requests, receipts: f.receipts, readOnly: f.readOnly },
    user: f.auth && f.user ? { email: TOKENS.email, emailVerified: true } : null,
    linksUrl: null,
    policy: DEFAULT_POLICY,
    ui: { ...DEFAULT_UI, helpPage: f.helpPage, hideAppName: f.hideAppName },
  };
}

/** The app at `path`, as its first render draws it (no effects run: nothing is fetched). */
function renderAt(path: string, f: Flags, lang: Lang, Tree: typeof AppRoutes): Element {
  setLang(lang);
  const host = document.createElement("div");
  document.body.append(host);
  render(
    <StaticConfig config={configFor(f)}>
      <MemoryRouter initialEntries={[path]}>
        <Tree />
      </MemoryRouter>
    </StaticConfig>,
    host,
  );
  const out = host.cloneNode(true) as Element;
  render(null, host);
  host.remove();
  return out;
}

function one(root: ParentNode, selector: string): Element {
  const el = root.querySelector(selector);
  if (!el) throw new Error(`prerender: no ${selector}`);
  return el;
}

function checkCondition(when: string) {
  for (const lit of when.split(" ").filter(Boolean)) {
    if (!FLAGS.includes(lit.replace(/^!/, "") as Flag)) throw new Error(`prerender: unknown flag in "${when}"`);
  }
}

/** The branches as `<!--hush:if …-->…<!--hush:end-->` (just the nodes when one always shows). */
function alternatives(branches: { when: string; nodes: Node[] }[]): Node[] {
  if (branches.length === 1 && branches[0]!.when === "") return branches[0]!.nodes;
  const out: Node[] = [];
  branches.forEach((b, i) => {
    checkCondition(b.when);
    if (b.when === "" && i !== branches.length - 1) throw new Error("prerender: an unconditional branch must come last");
    const head = i === 0 ? `hush:if ${b.when}` : b.when === "" ? "hush:else" : `hush:elif ${b.when}`;
    out.push(document.createComment(head), ...b.nodes);
  });
  out.push(document.createComment("hush:end"));
  return out;
}

/** The page's content up to and including its heading (whatever follows it is dropped). */
function headingOf(main: Element): Node[] {
  const copy = main.cloneNode(true) as Element;
  let node: Element | null = one(copy, ".page-header");
  while (node && node !== copy) {
    while (node.nextSibling) node.nextSibling.remove();
    node = node.parentElement;
  }
  return [...copy.childNodes];
}

/** One route's first view in one language, with the server's markers. */
function template(route: RouteSpec, lang: Lang, shape: Shape = PAGE): string {
  const base = renderAt(route.path, BASE, lang, shape.tree);
  const shell = one(base, ".shell");
  const top = one(shell, "header.topbar");
  const alt = (alts: Alt[], pick: (view: Element) => Node[]) =>
    alts.map((a) => ({ when: a.when, nodes: pick(renderAt(route.path, { ...BASE, ...a.flags }, lang, shape.tree)) }));

  one(top, ".brand").replaceWith(...alternatives(alt(BRAND, (v) => [one(v, ".topbar > .brand")])));
  const nav = one(top, "nav");
  nav.removeAttribute("data-fade"); // set by the app for its width (Layout.tsx useNavStrip)
  for (const a of [...nav.children]) {
    const when = NAV[a.getAttribute("href") ?? ""];
    if (when === undefined) throw new Error(`prerender: no condition for the nav link to ${a.getAttribute("href")}`);
    a.replaceWith(...alternatives([{ when, nodes: [a] }]));
  }
  if (shape.account) {
    one(top, ".account").replaceWith(
      ...alternatives(alt(ACCOUNT, (v) => [...v.querySelectorAll(".topbar > .account")])),
    );
  } else {
    for (const el of top.querySelectorAll(".account")) el.remove();
  }

  const main = one(shell, "main");
  main.replaceChildren(
    ...(route.views ? alternatives(alt(route.views, (v) => shape.content(one(v, "main")))) : []),
  );
  while (main.nextSibling) main.nextSibling.remove(); // the footer and the update notice

  for (const el of base.querySelectorAll("*")) {
    // Inline style attributes would need 'unsafe-inline' (the app sets styles through the CSSOM).
    if (el.hasAttribute("style")) throw new Error(`prerender: <${el.localName}> has a style attribute`);
    if (/^(script|style|form|input|select|textarea|iframe)$/.test(el.localName)) {
      throw new Error(`prerender: unexpected <${el.localName}>`);
    }
  }
  // The sign-in link returns to the page it was used on: the path is the server's to fill in.
  return base.innerHTML.replaceAll(new RegExp(`(${escapeRe(TOKENS.loginUrl)}\\?next=)[^"]*`, "g"), `$1${TOKENS.next}`);
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export interface Prerendered {
  /** Format version (internal/server/prerender.go). */
  v: 1;
  flags: readonly string[];
  tokens: typeof TOKENS;
  langs: readonly Lang[];
  routes: { pattern: string; views: Record<Lang, string> }[];
  /** offline.html's view (no sign-in link: the next token never appears). */
  offline: Record<Lang, string>;
}

export function prerenderAll(): Prerendered {
  // Effects never run here (they would fetch): only what the first render draws counts.
  options.requestAnimationFrame = () => undefined;
  const routes = ROUTES.map((r) => ({
    pattern: r.pattern,
    views: Object.fromEntries(LANGS.map((l) => [l, template(r, l)])) as Record<Lang, string>,
  }));
  const offline = Object.fromEntries(LANGS.map((l) => [l, template(OFFLINE_ROUTE, l, OFFLINE)])) as Record<Lang, string>;
  return { v: 1, flags: FLAGS, tokens: TOKENS, langs: LANGS, routes, offline };
}
