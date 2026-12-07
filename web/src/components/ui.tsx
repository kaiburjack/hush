import { Component, useEffect, useId, useLayoutEffect, useRef, useState, type ErrorInfo, type ReactNode } from "react";
import { Link, useLocation } from "../lib/router";
import { ApiError, type ErrorCode } from "../api";
import { useConfig } from "../config";
import { translate, type MsgKey } from "../i18n/core";
import { describeError, isTransient, type ErrorOverrides } from "../i18n/errors";
import { useI18n } from "../i18n/react";
import { cryptoSupport } from "../lib/cryptoSupport";
import { formatBytes } from "../lib/format";

export function Notice({
  tone = "info",
  title,
  children,
  role,
}: {
  tone?: "info" | "warn" | "error" | "success";
  title?: string;
  children?: ReactNode;
  role?: "alert" | "status";
}) {
  return (
    <div className={`notice notice-${tone}`} role={role ?? (tone === "error" ? "alert" : undefined)}>
      {title && <p className="notice-title">{title}</p>}
      {children && <div className="notice-body">{children}</div>}
    </div>
  );
}

async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  }
}

/**
 * A label that can change (e.g. "Copy" → "Copied", "Send" → "Sending…") without changing the
 * element's size: every variant occupies the same grid cell and only the current one is visible,
 * so the button never resizes and nothing around it shifts.
 */
export function StableLabel({ current, variants }: { current: string; variants: string[] }) {
  const all = variants.includes(current) ? variants : [current, ...variants];
  return (
    <span className="stable-label">
      {all.map((v) => (
        <span key={v} aria-hidden={v !== current} className={v === current ? undefined : "is-off"}>
          {v}
        </span>
      ))}
    </span>
  );
}

/**
 * A message line whose space is reserved before any message arrives (e.g. "wrong password" after
 * a slow server round trip): the slot is always rendered and sized to the longest of `reserve`
 * (one grid cell, like StableLabel), so a message appearing late moves nothing.
 *
 * The message is inserted as a fresh role="alert" element; `attempt` re-keys it, so the same
 * message after another failed try is inserted again and screen readers announce it again.
 */
export function ReservedMessage({
  message,
  reserve,
  attempt = 0,
  className = "field-error",
}: {
  message: string | null;
  reserve: string[];
  attempt?: number;
  className?: string;
}) {
  return (
    <div className={`reserved-message ${className}`}>
      {/* The reserved text is drawn by CSS (attr()), so it is never found as page text. */}
      {reserve.map((r) => (
        <p key={`reserve:${r}`} className="is-off" aria-hidden="true" data-text={r} />
      ))}
      {message && (
        <p key={`message:${attempt}`} role="alert">
          {message}
        </p>
      )}
    </div>
  );
}

/**
 * Focuses the returned element once, when it mounts. For a view that replaces the one the user
 * just acted in (a link that is ready, a revealed secret): without it focus falls to <body> and
 * screen readers say nothing. Give the target tabIndex={-1} (a heading names the new view).
 */
export function useFocusOnMount<T extends HTMLElement>(enabled = true) {
  const ref = useRef<T>(null);
  // A layout effect: focus moves before the next paint, never leaving a frame on <body>.
  useLayoutEffect(() => {
    if (enabled) ref.current?.focus();
    // Only on mount: later renders must not pull focus back.
  }, []);
  return ref;
}

export function CopyButton({ text, label, className = "btn" }: { text: string; label?: string; className?: string }) {
  const { t } = useI18n();
  label ??= t("ui.copy");
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  return (
    <>
      <button
        type="button"
        className={className}
        onClick={async () => {
          setState((await copyText(text)) ? "copied" : "failed");
          window.clearTimeout(timer.current);
          timer.current = window.setTimeout(() => setState("idle"), 2000);
        }}
      >
        <StableLabel
          current={state === "copied" ? t("ui.copied") : state === "failed" ? t("ui.copyFailed") : label}
          variants={[label, t("ui.copied"), t("ui.copyFailed")]}
        />
      </button>
      <span className="visually-hidden" aria-live="polite">
        {state === "copied" ? t("ui.copiedAnnounce") : state === "failed" ? t("ui.copyFailedAnnounce") : ""}
      </span>
    </>
  );
}

export function CopyField({ label, value, hint, copyLabel }: { label: string; value: string; hint?: ReactNode; copyLabel?: string }) {
  const id = useId();
  return (
    <div className="copy-field">
      <label htmlFor={id} className="field-label">
        {label}
      </label>
      <div className="copy-row">
        <input id={id} className="mono-input" readOnly value={value} onFocus={(e) => e.currentTarget.select()} spellCheck={false} />
        <CopyButton text={value} label={copyLabel} className="btn btn-primary" />
      </div>
      {hint && <p className="field-hint">{hint}</p>}
    </div>
  );
}

export function ProgressBar({
  label,
  labels,
  done,
  total,
  onCancel,
  cancelling = false,
}: {
  label: string;
  /** Every label this bar can show: the label area keeps the size of the largest, so a change moves nothing. */
  labels?: string[];
  done: number;
  total: number;
  /** Shows a Cancel button (uploads and downloads). Its space is part of the bar, so nothing moves. */
  onCancel?: () => void;
  cancelling?: boolean;
}) {
  const { t } = useI18n();
  const pct = total > 0 ? Math.min(100, Math.round((done / total) * 100)) : 0;
  return (
    <div className="progress">
      <div className="progress-head">
        <span className="progress-label">{labels ? <StableLabel current={label} variants={labels} /> : label}</span>
        <span className="tabular">{t("ui.progressOf", { done: formatBytes(done), total: formatBytes(total) })}</span>
      </div>
      <div className="progress-row">
        <div className="progress-track" role="progressbar" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={pct}>
          <div className="progress-fill" style={{ width: `${pct}%` }} />
        </div>
        {onCancel && (
          <button type="button" className="btn btn-small btn-quiet progress-cancel" onClick={onCancel} disabled={cancelling}>
            <StableLabel current={cancelling ? t("ui.cancelling") : t("ui.cancel")} variants={[t("ui.cancel"), t("ui.cancelling")]} />
          </button>
        )}
      </div>
    </div>
  );
}

export type SignInWhat = "create" | "request" | "dashboard";
const SIGN_IN_WHAT: Record<SignInWhat, MsgKey> = {
  create: "ui.signInWhatCreate",
  request: "ui.signInWhatRequest",
  dashboard: "ui.signInWhatDashboard",
};

/** The sign-in panel's texts (also laid out, hidden, by ErrorSlot to reserve its space). */
function useSignInTexts(what: SignInWhat) {
  const cfg = useConfig();
  const { t } = useI18n();
  const action = t(SIGN_IN_WHAT[what] as "ui.signInWhatCreate");
  return { title: t("ui.signInTitle", { what: action }), body: t("ui.signInBody", { what: action, app: cfg.appName }), button: t("ui.signIn") };
}

export function SignInPrompt({ what = "create" }: { what?: SignInWhat }) {
  const cfg = useConfig();
  const loc = useLocation();
  const { t } = useI18n();
  const href = `${cfg.auth.loginUrl}?next=${encodeURIComponent(loc.pathname + loc.search)}`;
  const action = t(SIGN_IN_WHAT[what] as "ui.signInWhatCreate");
  return (
    <div className="panel signin">
      <h2>{t("ui.signInTitle", { what: action })}</h2>
      <p>{t("ui.signInBody", { what: action, app: cfg.appName })}</p>
      <a className="btn btn-primary" href={href}>
        {t("ui.signIn")}
      </a>
    </div>
  );
}

export function ReadOnlyNotice() {
  const { t } = useI18n();
  return (
    <Notice tone="info" title={t("ui.readOnlyTitle")}>
      {t("ui.readOnlyBody")}
    </Notice>
  );
}

/** Seconds left until `until` (ms timestamp), ticking once a second. */
function useCountdown(until: number | null): number {
  const left = () => (until === null ? 0 : Math.max(0, Math.ceil((until - Date.now()) / 1000)));
  const [n, setN] = useState(left);
  useEffect(() => {
    setN(left());
    if (until === null) return;
    const id = window.setInterval(() => {
      const v = left();
      setN(v);
      if (v <= 0) window.clearInterval(id);
    }, 1000);
    return () => window.clearInterval(id);
  }, [until]);
  return n;
}

/**
 * "Try again in 12 s." counting down to "You can try again now.". Both texts share one grid cell
 * and the number has a fixed width, so the countdown never changes the notice's size.
 */
export function RetryCountdown({ seconds }: { seconds: number }) {
  const { t } = useI18n();
  const [until] = useState(() => Date.now() + seconds * 1000);
  const left = useCountdown(until);
  const widest = "9".repeat(String(seconds).length);
  const wait = (n: string) => t("ui.retryIn", { seconds: n });
  return (
    <span className="stable-label countdown">
      <span aria-hidden="true" className="is-off">
        {wait(widest)}
      </span>
      <span className={left > 0 ? undefined : "is-off"} aria-hidden={left <= 0}>
        {wait(String(left))}
      </span>
      <span className={left > 0 ? "is-off" : undefined} aria-hidden={left > 0}>
        {t("ui.retryNow")}
      </span>
    </span>
  );
}

/**
 * Renders an error from the API or crypto layer in the current language, including a sign-in CTA
 * for 401s, a countdown for 429 Retry-After, and a retry button for transient failures when the
 * caller says retrying is safe (`onRetry`).
 */
export function ErrorNotice({
  error,
  what,
  overrides,
  onRetry,
  retryLabel,
  retryOn = [],
}: {
  error: unknown;
  what?: SignInWhat;
  overrides?: ErrorOverrides;
  onRetry?: () => void;
  retryLabel?: string;
  /** More codes for which `onRetry` is offered (beyond the transient ones), where repeating is safe here. */
  retryOn?: ErrorCode[];
}) {
  const { t, lang } = useI18n();
  if (error instanceof ApiError && error.code === "unauthorized" && !overrides?.unauthorized) return <SignInPrompt what={what} />;
  const wait = error instanceof ApiError && error.retryAfter != null && error.retryAfter > 0 ? error.retryAfter : null;
  const limited = wait !== null && (error as ApiError).code === "rate_limited" && !overrides?.rate_limited;
  // A 503 with Retry-After (draining, storage outage): the message plus the wait.
  const later = wait !== null && (error as ApiError).code === "unavailable" && !overrides?.unavailable;
  return (
    <div className="error-block">
      <Notice tone="error" title={limited ? t("err.rateLimitedTitle") : t("ui.errorTitle")}>
        {limited ? (
          <RetryCountdown seconds={wait} />
        ) : later ? (
          <>
            {describeError(error, overrides, lang)} <RetryCountdown seconds={wait} />
          </>
        ) : (
          describeError(error, overrides, lang)
        )}
      </Notice>
      {onRetry && (isTransient(error) || (error instanceof ApiError && retryOn.includes(error.code))) && (
        <div className="form-actions">
          <button type="button" className="btn" onClick={onRetry}>
            {retryLabel ?? t("ui.tryAgain")}
          </button>
        </div>
      )}
    </div>
  );
}

/**
 * Page title and lede. `focus`: the page replaced the view the user acted in (a result after a
 * submit): its heading takes focus on mount, so keyboard and screen reader users land on it.
 */
/**
 * Where an action's error appears when the answer can come long after the click (below the
 * action buttons). While `active` (from the click until the next try), the slot keeps the space
 * of an error notice with `longest` (see longestErrorMessage) and, with `retryLabel`, a retry
 * button, so the real error landing late moves nothing below it, not even the footer. The
 * reserve is hidden, inert and drawn by CSS from data attributes (never found as page text).
 */
export function ErrorSlot({
  active,
  longest,
  retryLabel,
  signIn,
  children,
}: {
  active: boolean;
  longest: string;
  retryLabel?: string;
  /**
   * The action can answer 401, which ErrorNotice shows as the (taller) sign-in panel for this
   * `what`: its space is reserved too, so a late 401 moves nothing either.
   */
  signIn?: SignInWhat;
  /** The error itself (or nothing yet). */
  children: ReactNode;
}) {
  const { t } = useI18n();
  const signInTexts = useSignInTexts(signIn ?? "create");
  if (!active) return children;
  const titles = [t("ui.errorTitle"), t("err.rateLimitedTitle")];
  return (
    <div className="swap-slot">
      <div className="swap-layer">{children}</div>
      <div className="swap-layer is-off" aria-hidden="true" inert>
        <div className="error-block">
          <div className="notice">
            <p className="notice-title" data-reserve={titles[0]!.length >= titles[1]!.length ? titles[0] : titles[1]} />
            <div className="notice-body" data-reserve={longest} />
          </div>
          {retryLabel && (
            <div className="form-actions">
              <span className="btn" data-reserve={retryLabel} />
            </div>
          )}
        </div>
      </div>
      {signIn && (
        <div className="swap-layer is-off" aria-hidden="true" inert>
          <div className="panel signin">
            <h2 data-reserve={signInTexts.title} />
            <p data-reserve={signInTexts.body} />
            <span className="btn btn-primary" data-reserve={signInTexts.button} />
          </div>
        </div>
      )}
    </div>
  );
}

export function PageHeader({ title, children, focus = false }: { title: string; children?: ReactNode; focus?: boolean }) {
  const heading = useFocusOnMount<HTMLHeadingElement>(focus);
  return (
    <header className="page-header">
      <h1 ref={heading} tabIndex={focus ? -1 : undefined}>
        {title}
      </h1>
      {children && <p className="lede">{children}</p>}
    </header>
  );
}

const STATUS_KEYS: Record<string, MsgKey> = {
  pending: "status.pending",
  viewed: "status.viewed",
  burned: "status.burned",
  expired: "status.expired",
  revoked: "status.revoked",
  open: "status.open",
  fulfilling: "status.fulfilling",
  fulfilled: "status.fulfilled",
  cancelled: "status.cancelled",
  gone: "status.gone",
  unknown: "status.unknown",
};

/** Human label for a receipt or request status in the current language. */
export function statusLabel(status: string): string {
  const key = STATUS_KEYS[status];
  return key ? translate(key as "status.pending") : status;
}

/**
 * Status badge. With `stableWith`, the pill reserves the width of the widest of those statuses
 * (and "Checking…"), so a status arriving or changing later never moves anything.
 */
export function StatusPill({ status, stableWith }: { status: string | null; stableWith?: string[] }) {
  const { t } = useI18n();
  const label = status === null ? t("ui.checking") : statusLabel(status);
  return (
    <span className={`pill pill-${status ?? "checking"}`}>
      {stableWith ? <StableLabel current={label} variants={[t("ui.checking"), ...stableWith.map(statusLabel)]} /> : label}
    </span>
  );
}

export function Spinner({ label }: { label: string }) {
  return (
    <div className="loading" role="status">
      <span className="spinner" aria-hidden="true" />
      <span>{label}</span>
    </div>
  );
}

/**
 * Renders its children only when this browser can encrypt and decrypt here (H4); otherwise a
 * dedicated explanation, before anything is fetched, opened or sent.
 */
export function NeedsCrypto({ children }: { children: ReactNode }) {
  const { t } = useI18n();
  const support = cryptoSupport();
  if (support === "ok") return children;
  const insecure = support === "insecure";
  return (
    <div className="page">
      <PageHeader title={insecure ? t("crypto.insecureTitle") : t("crypto.missingTitle")} />
      <Notice tone="error">{insecure ? t("crypto.insecureBody") : t("crypto.missingBody")}</Notice>
    </div>
  );
}

export function NotFoundPage() {
  const { t } = useI18n();
  return (
    <div className="page">
      <PageHeader title={t("ui.notFoundTitle")}>{t("ui.notFoundBody")}</PageHeader>
      <Link className="btn" to="/">
        {t("ui.createSecret")}
      </Link>
    </div>
  );
}

/**
 * The page the service worker shows when a page can't load for want of a connection
 * (src/sw/worker.ts): offline.html, prerendered at build time and completed by Hush. No bundle
 * runs there; the boot script makes "Try again" reload the page, keeping the URL's fragment (a
 * link to the same URL would drop it, and with it a secret's key).
 */
export function OfflinePage() {
  const { t } = useI18n();
  const cfg = useConfig();
  return (
    <div className="page">
      <PageHeader title={t("ui.offlineTitle")}>{t("ui.offlineBody", { app: cfg.appName })}</PageHeader>
      <button type="button" className="btn btn-primary" data-reload="">
        {t("ui.tryAgain")}
      </button>
    </div>
  );
}

/** Inline two-step confirmation for destructive row actions. */
/**
 * Focus management for a "button → confirm / keep" swap: the confirm button receives focus when
 * it appears, and focus returns to the trigger when the user backs out, so keyboard and screen
 * reader users never land on <body>.
 */
export function useConfirmSwap() {
  const [confirming, setConfirming] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const confirm = useRef<HTMLButtonElement>(null);
  const returnFocus = useRef(false);
  const quiet = useRef(false);
  // A layout effect: focus moves before the next paint, never leaving a frame on <body>.
  useLayoutEffect(() => {
    if (confirming) {
      if (!quiet.current) confirm.current?.focus();
      quiet.current = false;
    } else if (returnFocus.current) {
      returnFocus.current = false;
      trigger.current?.focus();
    }
  }, [confirming]);
  return {
    confirming,
    triggerRef: trigger,
    confirmRef: confirm,
    open: () => setConfirming(true),
    /** Shows the question without moving focus (the user is busy elsewhere, e.g. typing). */
    ask: () => {
      if (confirming) return; // already asking (and focused, if the user opened it)
      quiet.current = true;
      setConfirming(true);
    },
    /** Back out; focus goes back to the trigger (if it is still rendered). */
    close: () => {
      returnFocus.current = true;
      setConfirming(false);
    },
  };
}

/** Inline two-step confirmation for destructive row actions. */
export function RowConfirm({ label, confirmLabel, onConfirm }: { label: string; confirmLabel: string; onConfirm: () => Promise<void> | void }) {
  const { t } = useI18n();
  const swap = useConfirmSwap();
  const [busy, setBusy] = useState(false);
  if (!swap.confirming) {
    return (
      <button ref={swap.triggerRef} type="button" className="btn btn-small btn-danger-quiet" onClick={swap.open}>
        {label}
      </button>
    );
  }
  return (
    <span className="row-confirm" role="group" aria-label={t("ui.confirm", { action: confirmLabel })}>
      <button
        ref={swap.confirmRef}
        type="button"
        className="btn btn-small btn-danger"
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          try {
            await onConfirm();
          } finally {
            setBusy(false);
            swap.close();
          }
        }}
      >
        {confirmLabel}
      </button>
      <button type="button" className="btn btn-small btn-quiet" onClick={swap.close}>
        {t("ui.keep")}
      </button>
    </span>
  );
}

/** Catches render errors anywhere below it and offers a way back instead of a blank page. */
export class ErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state: { error: Error | null } = { error: null };
  static getDerivedStateFromError(error: Error) {
    return { error };
  }
  componentDidCatch(error: Error, info: ErrorInfo) {
    console.warn("UI error", error, info.componentStack);
  }
  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="page">
        <PageHeader title={translate("ui.crashTitle")}>{translate("ui.crashBody")}</PageHeader>
        <div className="form-actions">
          <button type="button" className="btn btn-primary" onClick={() => window.location.reload()}>
            {translate("ui.reload")}
          </button>
          <a className="btn" href="/">
            {translate("ui.startPage")}
          </a>
        </div>
      </div>
    );
  }
}
