/**
 * A minimal client-side router with the part of react-router's API the app uses: BrowserRouter /
 * MemoryRouter, Routes with nested layout routes, Route (index, `:param` segments, `*`), Link,
 * NavLink, Outlet, useLocation and useParams. Smaller than react-router by ~35 KB, which the first
 * load of every page pays for.
 *
 * Semantics follow react-router where the app relies on them: literal segments match
 * case-insensitively, a trailing slash is ignored, params are URI-decoded, a link to the current
 * location replaces the history entry instead of adding one, and modified clicks (new tab/window),
 * non-left clicks and links with a target are left to the browser.
 */
import {
  Children,
  createContext,
  isValidElement,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type AnchorHTMLAttributes,
  type MouseEvent,
  type ReactElement,
  type ReactNode,
} from "react";

export interface Location {
  pathname: string;
  search: string;
  hash: string;
  key: string;
}

interface Navigator {
  location: Location;
  navigate(to: string, opts?: { replace?: boolean }): void;
}

const RouterContext = createContext<Navigator | null>(null);
const RouteContext = createContext<{ params: Record<string, string>; outlet: ReactNode }>({ params: {}, outlet: null });

let keySeq = 0;
const nextKey = () => (++keySeq).toString(36);

/** Splits "/a?b#c" (or a relative "a") into a location (relative paths resolve against "/"). */
function parsePath(to: string, key = nextKey()): Location {
  let rest = to;
  let hash = "";
  let search = "";
  const h = rest.indexOf("#");
  if (h >= 0) [rest, hash] = [rest.slice(0, h), rest.slice(h)];
  const q = rest.indexOf("?");
  if (q >= 0) [rest, search] = [rest.slice(0, q), rest.slice(q)];
  const pathname = rest.startsWith("/") ? rest : "/" + rest;
  return { pathname, search: search === "?" ? "" : search, hash: hash === "#" ? "" : hash, key };
}

const href = (l: { pathname: string; search: string; hash: string }) => l.pathname + l.search + l.hash;

function useRouter(): Navigator {
  const r = useContext(RouterContext);
  if (!r) throw new Error("router hook used outside a router");
  return r;
}

/** The browser's location, kept in step with back/forward. */
export function BrowserRouter({ children }: { children?: ReactNode }) {
  const read = () => parsePath(window.location.pathname + window.location.search + window.location.hash, (history.state as { key?: string } | null)?.key ?? "default");
  const [location, setLocation] = useState<Location>(read);
  useEffect(() => {
    const onPop = () => setLocation(read());
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);
  const navigate = useCallback((to: string, { replace = false }: { replace?: boolean } = {}) => {
    const next = parsePath(to);
    // Keep whatever else is in history.state (other code may store there).
    const state = { ...((history.state as object | null) ?? {}), key: next.key };
    if (replace) history.replaceState(state, "", href(next));
    else history.pushState(state, "", href(next));
    setLocation(next);
  }, []);
  const value = useMemo(() => ({ location, navigate }), [location, navigate]);
  return <RouterContext.Provider value={value}>{children}</RouterContext.Provider>;
}

/** An in-memory location (tests): starts at the last of `initialEntries`. */
export function MemoryRouter({ children, initialEntries = ["/"] }: { children?: ReactNode; initialEntries?: string[] }) {
  const [location, setLocation] = useState<Location>(() => parsePath(initialEntries[initialEntries.length - 1] ?? "/", "default"));
  const navigate = useCallback((to: string) => setLocation(parsePath(to)), []);
  const value = useMemo(() => ({ location, navigate }), [location, navigate]);
  return <RouterContext.Provider value={value}>{children}</RouterContext.Provider>;
}

export interface RouteProps {
  path?: string;
  index?: boolean;
  element?: ReactNode;
  children?: ReactNode;
}

/** Declares a route; only meaningful as a child of <Routes> (or of another <Route>). */
export function Route(_: RouteProps): ReactElement | null {
  return null;
}

const segments = (p: string) => p.split("/").filter(Boolean);

/**
 * Matches `pattern` against the start of `parts` (all of them when `end`): the number of segments
 * consumed and the params, or null.
 */
function matchSegments(pattern: string, parts: string[], end: boolean): { used: number; params: Record<string, string> } | null {
  const pat = segments(pattern);
  const params: Record<string, string> = {};
  for (let i = 0; i < pat.length; i++) {
    const p = pat[i]!;
    if (p === "*") {
      params["*"] = parts.slice(i).map(safeDecode).join("/");
      return { used: parts.length, params };
    }
    const part = parts[i];
    if (part === undefined) return null;
    if (p.startsWith(":")) params[p.slice(1)] = safeDecode(part);
    else if (p.toLowerCase() !== part.toLowerCase()) return null;
  }
  if (end && pat.length !== parts.length) return null;
  return { used: pat.length, params };
}

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

type Matched = { element: ReactNode; params: Record<string, string>; child: Matched | null };

/** Depth-first: the first route (in order) whose path, with a matching child for nested ones, fits. */
function matchRoutes(children: ReactNode, parts: string[], params: Record<string, string>): Matched | null {
  for (const child of Children.toArray(children)) {
    if (!isValidElement<RouteProps>(child)) continue;
    const { path, index, element, children: nested } = child.props;
    const hasNested = Children.toArray(nested).length > 0;
    if (index) {
      if (parts.length === 0) return { element, params, child: null };
      continue;
    }
    if (path === undefined) {
      // A layout route: matches when one of its children does.
      const inner = matchRoutes(nested, parts, params);
      if (inner) return { element, params: inner.params, child: inner };
      continue;
    }
    const m = matchSegments(path, parts, !hasNested);
    if (!m) continue;
    const merged = { ...params, ...m.params };
    if (!hasNested) return { element, params: merged, child: null };
    const inner = matchRoutes(nested, parts.slice(m.used), merged);
    if (inner) return { element, params: inner.params, child: inner };
  }
  return null;
}

function renderMatch(m: Matched | null): ReactNode {
  if (!m) return null;
  const outlet = renderMatch(m.child);
  const params = deepestParams(m);
  return <RouteContext.Provider value={{ params, outlet }}>{m.element ?? outlet}</RouteContext.Provider>;
}

function deepestParams(m: Matched): Record<string, string> {
  return m.child ? deepestParams(m.child) : m.params;
}

/** Renders the element of the first matching route (and its layout routes around it). */
export function Routes({ children }: { children?: ReactNode }) {
  const { location } = useRouter();
  const matched = matchRoutes(children, segments(location.pathname), {});
  return <>{renderMatch(matched)}</>;
}

/** Where a layout route renders its matching child route. */
export function Outlet() {
  return <>{useContext(RouteContext).outlet}</>;
}

export function useLocation(): Location {
  return useRouter().location;
}

export function useParams<T extends Record<string, string | undefined> = Record<string, string | undefined>>(): T {
  return useContext(RouteContext).params as T;
}

type LinkProps = Omit<AnchorHTMLAttributes<HTMLAnchorElement>, "href"> & { to: string; replace?: boolean };

function useLinkClick(to: string, replace: boolean | undefined, target: string | undefined, onClick?: (e: MouseEvent<HTMLAnchorElement>) => void) {
  const { location, navigate } = useRouter();
  return (e: MouseEvent<HTMLAnchorElement>) => {
    onClick?.(e);
    if (e.defaultPrevented || e.button !== 0 || (target && target !== "_self") || e.metaKey || e.altKey || e.ctrlKey || e.shiftKey) return;
    e.preventDefault();
    const dest = parsePath(to);
    navigate(to, { replace: replace ?? href(dest) === href(location) });
  };
}

/** An <a> that navigates inside the app on a plain click. */
export function Link({ to, replace, onClick, target, children, ...rest }: LinkProps) {
  const handle = useLinkClick(to, replace, target, onClick);
  return (
    <a {...rest} href={href(parsePath(to))} target={target} onClick={handle}>
      {children}
    </a>
  );
}

/**
 * A Link that knows whether it points at the current page: class "active" and aria-current="page"
 * when the location is `to` or below it (exactly `to` with `end`).
 */
export function NavLink({ to, end, className, ...rest }: LinkProps & { end?: boolean }) {
  const { location } = useRouter();
  const target = segments(parsePath(to).pathname);
  const here = segments(location.pathname);
  const active = matchSegments(target.join("/"), here, !!end || target.length === 0) !== null;
  const cls = [className, active ? "active" : null].filter(Boolean).join(" ") || undefined;
  return <Link {...rest} to={to} className={cls} aria-current={active ? "page" : undefined} />;
}
