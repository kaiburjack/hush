import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState, type FormEvent, type Ref } from "react";
import { flushSync } from "react-dom";
import { Link, useLocation } from "../lib/router";
import { ApiError, api, type SecretStatus } from "../api";
import { useConfig } from "../config";
import type { Bytes } from "../crypto/encoding";
import { DecryptError, type FilePayload, type Payload, type SecretKeys } from "../crypto/envelope";
import { UiError, describeError, type ErrorOverrides } from "../i18n/errors";
import { useI18n, type I18n } from "../i18n/react";
import { useHoldReload } from "../lib/buildWatch";
import { heldSecrets, pendingOpens } from "../lib/heldSecrets";
import { formatBytes, formatDateTime, formatRelative } from "../lib/format";
import { keyFromPaste } from "../lib/fragment";
import { signOut } from "../lib/signOut";
import { safeFileName } from "../lib/validate";
import { decryptSecret, downloadAndDecryptFile, fetchSecret, saveBlob, type FetchedSecret } from "../lib/secrets";
import { PasswordField } from "./fields";
import { CopyButton, ErrorNotice, Notice, ProgressBar, ReservedMessage, Spinner, StableLabel } from "./ui";

/** Why opening needs an identity first (DESIGN §4.5). */
type Gate = "signin" | "recipient" | "not_recipient";
export type Subject = "secret" | "reply";

/**
 * What is known before opening. With policy.prefetchSecret off ("blind"), the status endpoint
 * answers 404 for everything, so nothing is known until the ciphertext is fetched.
 */
type Known = SecretStatus & { blind?: boolean };

type State =
  | { s: "loading" }
  | { s: "gone" }
  | { s: "uploading"; status: Known }
  /** `retry` is set only when repeating the failed action is safe. */
  | { s: "error"; error: unknown; title: "load" | "open"; retry: (() => void) | null }
  | { s: "ready"; status: Known }
  | { s: "opening"; status: Known }
  | { s: "gated"; status: Known; gate: Gate }
  /** `resumed`: fetched while the user was on another page, and shown again on coming back. */
  | { s: "locked"; status: Known; fetched: FetchedSecret; problem: string | null; busy: boolean; resumed?: boolean }
  | { s: "text"; payload: Payload & { type: "text" } }
  /** A request reply without a valid MAC (§1.4): opened (so gone from the server) but never shown. */
  | { s: "unverified" }
  | {
      s: "file";
      payload: FilePayload;
      fetched: FetchedSecret;
      keys: SecretKeys;
      done: number;
      blob: Blob | null;
      error: unknown;
      /** Bytes received in the failed attempt; 0 means the server sent nothing, so a retry can work. */
      failedAt: number;
      attempts: number;
    };

function describeDecryptError(t: I18n["t"], e: unknown, hasPassword: boolean, keyFromLink: boolean): string {
  if (e instanceof DecryptError && e.reason === "wrong_key") {
    if (hasPassword && keyFromLink) return t("open.wrongPassword");
    if (hasPassword) return t("open.wrongKeyOrPassword");
  }
  return describeError(e);
}

/**
 * The key and password were already proven correct by the metadata envelope, so an
 * authentication failure while streaming the file means the download itself was cut short
 * or altered, not that the key is wrong.
 */
function describeFileError(t: I18n["t"], e: unknown, canRetry: boolean, oneTime: boolean): string {
  const what =
    e instanceof DecryptError && (e.reason === "wrong_key" || e.reason === "malformed")
      ? t("open.fileIncomplete")
      : describeError(e, { timeout: "err.downloadStalled", network: "err.downloadInterrupted", outcome_unknown: "err.outcomeUnknownDownload" });
  if (canRetry) return `${what} ${t("open.fileRetryHint")}`;
  if (oneTime) return `${what} ${t("open.fileOneTimeGone")}`;
  return `${what} ${t("open.fileReopen")}`;
}

/**
 * The longest message describeFileError gives for what can go wrong with a download (a broken
 * stream, a stall, a dropped connection, the server's answers to GET …/file): its space is
 * reserved while downloading, so the failure moves nothing.
 */
function longestFileError(t: I18n["t"], oneTime: boolean): string {
  const longest = (xs: string[]) => xs.reduce((a, b) => (b.length > a.length ? b : a), "");
  const what = longest([
    t("open.fileIncomplete"),
    t("err.downloadStalled"),
    t("err.downloadInterrupted"),
    ...DOWNLOAD_FAILURES.map((k) => describeError(new UiError(k))),
  ]);
  const hint = longest([t("open.fileRetryHint"), oneTime ? t("open.fileOneTimeGone") : t("open.fileReopen")]);
  return `${what} ${hint}`;
}
const DOWNLOAD_FAILURES = [
  "err.notFound",
  "err.unauthorized",
  "err.forbidden",
  "err.rateLimited",
  "err.internal",
  "err.unavailable",
  "err.cancelled",
  "err.tooSlow",
  "err.outcomeUnknownDownload",
] as const;

/** A network failure or timeout on open leaves the outcome open: say so. */
const OPEN_OVERRIDES: ErrorOverrides = { timeout: "open.openTimeout", network: "open.openTimeout", outcome_unknown: "err.outcomeUnknownOpen" };
/** Open failures that are safe to repeat by hand (never automatically). */
const canRetryOpen = (e: unknown) =>
  e instanceof ApiError && ["timeout", "network", "unavailable", "rate_limited", "internal"].includes(e.code);

export function SecretOpener({
  secretId,
  linkKey: linkKeyProp,
  subject = "secret",
  onOpened,
  onKeySpent,
  verifyReply,
}: {
  secretId: string;
  /** Key from the link fragment (or derived for request responses). Null = ask the recipient. */
  linkKey: Bytes | null;
  subject?: Subject;
  /** Called once the server has handed out the ciphertext (and counted the view / burned it). */
  onOpened?: () => void;
  /**
   * Called when the link's key can no longer open anything: a one-time secret was handed out
   * (from then on it lives in this tab's memory only), or the server says the secret is gone.
   */
  onKeySpent?: () => void;
  /**
   * A request reply: checks the decrypted payload's MAC (§1.4 "Reply authorisation") and throws
   * when it is not valid. Nothing of a reply that fails is shown or saved.
   */
  verifyReply?: (payload: Payload) => Promise<void>;
}) {
  const cfg = useConfig();
  const { t } = useI18n();
  const blind = cfg.prefetchSecret === false;
  const [state, setState] = useState<State>(() => {
    // Fetched after the user left this page: offer it again (nothing is fetched twice).
    const held = heldSecrets.get(secretId);
    if (held) return { s: "locked", status: held.status, fetched: held.fetched, problem: null, busy: false, resumed: true };
    // Still being opened by the page the user left: wait for that answer (see the mount effect).
    if (pendingOpens.has(secretId)) return { s: "loading" };
    return blind ? { s: "ready", status: blindStatus(secretId) } : { s: "loading" };
  });
  /** The link key held with a resumed secret (its stored copy is gone once a one-time secret is out). */
  const [heldKey, setHeldKey] = useState<Bytes | null>(() => heldSecrets.get(secretId)?.linkKey ?? null);
  const linkKey = linkKeyProp ?? heldKey;
  const linkKeyRef = useRef(linkKey);
  linkKeyRef.current = linkKey;
  const [password, setPassword] = useState("");
  const [keyInput, setKeyInput] = useState("");
  const [showText, setShowText] = useState(true);
  const keyId = useId();
  /** Guards against double submits while PBKDF2 / the network is busy. */
  const inFlight = useRef(false);
  const download = useRef<AbortController | null>(null);
  const [cancelling, setCancelling] = useState(false);
  /** Failed unlock attempts: re-keys the error so a repeated identical message is announced again. */
  const [attempt, setAttempt] = useState(0);
  const passwordInput = useRef<HTMLInputElement>(null);
  const keyInputRef = useRef<HTMLInputElement>(null);
  /**
   * Set when the user acts (Reveal, Retry, Check again, unlocked by code): the view that results
   * takes focus (its heading, or the field to correct), instead of focus falling to <body>. Holds
   * the view the user acted in, and the focus goes to the next other view that settles ("" once a
   * loading view came in between: then whichever view settles, even one like the last). The view
   * matters because the effects of the view acted in may still be pending when the action runs
   * (Preact runs them after the next paint): they must not take the focus meant for the next one.
   */
  const focusNextView = useRef<string | null>(null);
  const viewFocus = useRef<HTMLElement | null>(null);
  // Only ever set: when one view replaces another, the old target's detach (null) may come after
  // the new one attached. A detached target is skipped when focusing (isConnected).
  const focusTarget = useCallback((el: HTMLElement | null) => {
    if (el) viewFocus.current = el;
  }, []);
  /**
   * Leaving the page hides what was revealed (pagehide, so a page restored from the back/forward
   * cache never shows it): the plaintext leaves the DOM and "Show … again" takes its place, in the
   * same space. Null while shown; else the height the hidden content took (kept as a spacer).
   * Showing it again uses what this tab already holds: no request, nothing burned.
   */
  const [concealed, setConcealed] = useState<number | null>(null);
  const revealedBody = useRef<HTMLDivElement>(null);
  const showAgain = useRef<HTMLButtonElement>(null);
  const revealedKind = state.s === "text" || state.s === "file" ? state.s : null;
  // A reload would lose what was handed out (a one-time secret is burned once fetched) or typed.
  useHoldReload(state.s === "opening" || state.s === "locked" || revealedKind !== null || password !== "" || keyInput !== "");
  // A layout effect: armed in the same commit that puts the plaintext in the DOM, never after.
  useLayoutEffect(() => {
    if (!revealedKind) return;
    const onHide = () => {
      const height = revealedBody.current?.getBoundingClientRect().height ?? 0;
      // Synchronously: the page is frozen (and its snapshot taken) right after this event.
      flushSync(() => setConcealed((prev) => prev ?? height));
    };
    const onShow = (e: PageTransitionEvent) => {
      if (e.persisted) showAgain.current?.focus();
    };
    window.addEventListener("pagehide", onHide);
    window.addEventListener("pageshow", onShow);
    return () => {
      window.removeEventListener("pagehide", onHide);
      window.removeEventListener("pageshow", onShow);
    };
  }, [revealedKind]);
  const showConcealed = () => {
    focusNextView.current = view;
    setConcealed(null);
  };
  /** Stands in for the hidden content: a spacer of its height, with "Show … again" over it. */
  const concealedLayers = (height: number | null) => (
    <>
      {height !== null && <div className="swap-layer" style={{ height }} aria-hidden="true" />}
      <div className={height !== null ? "swap-layer concealed" : "swap-layer concealed is-off"} inert={height === null} aria-hidden={height === null ? true : undefined}>
        <p className="field-hint">{t("open.hiddenOnLeave")}</p>
        <button type="button" ref={height !== null ? showAgain : undefined} className="btn btn-primary" onClick={showConcealed}>
          {t(`open.showAgain.${subject}`)}
        </button>
      </div>
    </>
  );

  const live = useRef(true);
  const onKeySpentRef = useRef(onKeySpent);
  onKeySpentRef.current = onKeySpent;
  const current = useRef(state);
  current.current = state;
  useEffect(() => {
    live.current = true;
    return () => {
      live.current = false;
      download.current?.abort();
      // A fetched secret not yet revealed stays available for coming back (see heldSecrets).
      const st = current.current;
      if (st.s === "locked") heldSecrets.set(secretId, { status: st.status, fetched: st.fetched, linkKey: linkKeyRef.current });
    };
  }, [secretId]);
  /** Keeps what the server handed out after the page was left (see heldSecrets). */
  const hold = (status: Known, fetched: FetchedSecret) => heldSecrets.set(secretId, { status, fetched, linkKey: linkKeyRef.current });
  // Revealed (or downloading): no longer held.
  useEffect(() => {
    if (state.s === "text" || state.s === "file") heldSecrets.delete(secretId);
  }, [state.s, secretId]);
  const set = useCallback((s: State | ((prev: State) => State)) => {
    if (live.current) setState(s);
  }, []);

  const gateFor = useCallback(
    (status: SecretStatus): Gate | null => {
      if (cfg.user) return null;
      if (status.restricted) return "recipient";
      if (status.requireAuth || cfg.auth.requireForAll) return "signin";
      return null;
    },
    [cfg.user, cfg.auth.requireForAll],
  );

  const loadStatus = useCallback(() => {
    if (blind) {
      set({ s: "ready", status: blindStatus(secretId) });
      return;
    }
    set({ s: "loading" });
    api.secretStatus(secretId).then(
      (status) => {
        const gate = gateFor(status);
        set(gate ? { s: "gated", status, gate } : status.ready ? { s: "ready", status } : { s: "uploading", status });
      },
      (e: unknown) => {
        if (e instanceof ApiError && e.code === "not_found") {
          if (!e.uncoded) onKeySpentRef.current?.();
          set({ s: "gone" });
        } else if (e instanceof ApiError && e.code === "unauthorized" && cfg.auth.enabled) {
          // require_for_all: even the status needs a session.
          set({ s: "gated", gate: "signin", status: placeholderStatus(secretId) });
        } else set({ s: "error", error: e, title: "load", retry: loadStatus });
      },
    );
  }, [secretId, gateFor, set, cfg.auth.enabled, blind]);

  // Blind mode starts at "ready" without asking the server anything; a held secret (fetched after
  // the user had left) needs no status either.
  const resumedAtMount = useRef(state.s === "locked");
  /** An open started on the page the user left and still unanswered: its outcome comes first. */
  const [awaiting, setAwaiting] = useState(() => !resumedAtMount.current && pendingOpens.has(secretId));
  useEffect(() => {
    if (!awaiting) return;
    let stop = false;
    const done = () => {
      if (stop) return;
      const held = heldSecrets.get(secretId);
      if (held) {
        resumedAtMount.current = true;
        setHeldKey(held.linkKey ?? null);
        setState({ s: "locked", status: held.status, fetched: held.fetched, problem: null, busy: false, resumed: true });
      } else if (blind) setState({ s: "ready", status: blindStatus(secretId) });
      setAwaiting(false);
    };
    void (pendingOpens.get(secretId) ?? Promise.resolve()).then(done, done);
    return () => {
      stop = true;
    };
  }, [awaiting, secretId, blind]);
  useEffect(() => {
    if (!blind && !awaiting && !resumedAtMount.current) loadStatus();
  }, [loadStatus, blind, awaiting]);

  const key = linkKey ?? keyFromPaste(keyInput);
  const keyInvalid = !linkKey && keyInput.trim() !== "" && !key;

  const runDownload = async (fetched: FetchedSecret, payload: FilePayload, keys: SecretKeys, attempts = 1) => {
    set({ s: "file", payload, fetched, keys, done: 0, blob: null, error: null, failedAt: 0, attempts });
    const ac = new AbortController();
    download.current = ac;
    setCancelling(false);
    let received = 0;
    try {
      const blob = await downloadAndDecryptFile(
        fetched,
        payload,
        keys,
        (done) => {
          received = done;
          set((prev) => (prev.s === "file" ? { ...prev, done } : prev));
        },
        { signal: ac.signal },
      );
      // Never save on another page (the download is aborted when this one goes away).
      if (!live.current) return;
      set((prev) => (prev.s === "file" ? { ...prev, blob, done: fetched.fileSize } : prev));
      saveBlob(blob, payload.name);
    } catch (e) {
      set((prev) => (prev.s === "file" ? { ...prev, error: e, failedAt: received } : prev));
    } finally {
      if (download.current === ac) download.current = null;
      setCancelling(false);
    }
  };

  const tryDecrypt = async (status: Known, fetched: FetchedSecret) => {
    if (!key) {
      set({ s: "locked", status, fetched, problem: t("open.enterKey"), busy: false });
      return;
    }
    try {
      const { payload, keys } = await decryptSecret(fetched, key, password);
      if (verifyReply) {
        try {
          await verifyReply(payload);
        } catch {
          // Forged or altered: drop it (nothing to keep for coming back) and say so.
          if (live.current) set({ s: "unverified" });
          return;
        }
      }
      if (!live.current) {
        // Left meanwhile: show and download nothing; keep it for coming back.
        hold(status, fetched);
        return;
      }
      if (payload.type === "text") set({ s: "text", payload });
      else await runDownload(fetched, payload, keys);
    } catch (e) {
      if (!live.current) {
        hold(status, fetched);
        return;
      }
      // Blind mode learns that a password is needed only now (its field is there from the start,
      // optional): say so in the reserved message line.
      const passwordMissing = e instanceof DecryptError && e.reason === "password_required";
      setAttempt((n) => n + 1);
      set({
        s: "locked",
        status,
        fetched,
        busy: false,
        problem: passwordMissing ? t("open.passwordNeeded") : describeDecryptError(t, e, status.passwordProtected || fetched.envelope[1] === 1, !!linkKey),
      });
    }
  };

  const open = async (status: Known) => {
    // Left meanwhile (e.g. an emailed code verified after the page went away): never fetch, which
    // would burn a one-time secret for nobody.
    if (!live.current) return;
    set({ s: "opening", status });
    let settle!: () => void;
    const pending = new Promise<void>((r) => (settle = r));
    pendingOpens.set(secretId, pending);
    try {
      const fetched = await fetchSecret(secretId);
      onOpened?.();
      // Out of the server's hands: the stored copy of the link's key has no more use.
      if (fetched.oneTime) onKeySpentRef.current?.();
      // Blind: what the status would have said is only known now.
      const known: Known = status.blind
        ? { ...status, oneTime: fetched.oneTime, hasFile: fetched.downloadUrl !== null, fileSize: fetched.fileSize, passwordProtected: fetched.envelope[1] === 1 }
        : status;
      if (!live.current) {
        // The user left while it was being opened: it is already handed out (a one-time secret is
        // burned), so don't lose it, but don't decrypt, download or save it on another page either.
        hold(known, fetched);
        return;
      }
      await tryDecrypt(known, fetched);
    } catch (err) {
      if (err instanceof ApiError && err.code === "not_found") {
        if (!err.uncoded) onKeySpentRef.current?.();
        set({ s: "gone" });
      } else if (err instanceof ApiError && err.code === "not_ready") set({ s: "uploading", status });
      else if (err instanceof ApiError && err.code === "not_recipient") set({ s: "gated", status, gate: "not_recipient" });
      else if (err instanceof ApiError && (err.code === "recipient_required" || err.code === "unauthorized"))
        set({ s: "gated", status, gate: err.code === "recipient_required" ? "recipient" : "signin" });
      else set({ s: "error", error: err, title: "open", retry: canRetryOpen(err) ? () => set({ s: "ready", status }) : null });
    } finally {
      if (pendingOpens.get(secretId) === pending) pendingOpens.delete(secretId);
      settle();
    }
  };

  const reveal = async (e: FormEvent) => {
    e.preventDefault();
    if (inFlight.current) return;
    inFlight.current = true;
    focusNextView.current = view;
    try {
      if (state.s === "locked") {
        if (state.busy) return;
        set({ ...state, busy: true });
        await tryDecrypt(state.status, state.fetched);
        return;
      }
      if (state.s === "ready") await open(state.status);
    } finally {
      inFlight.current = false;
    }
  };

  // Which view is on screen; a new value after a user action moves focus (see focusNextView).
  const view =
    (state.s === "file" ? `file:${state.attempts}` : state.s === "locked" ? `locked:${attempt}` : state.s) +
    (concealed !== null ? ":concealed" : "");
  // A layout effect: focus moves before the next paint, never leaving a frame on <body>.
  useLayoutEffect(() => {
    const from = focusNextView.current;
    if (from === null) return;
    if (state.s === "loading" || state.s === "opening") {
      focusNextView.current = "";
      return;
    }
    if (from === view || (state.s === "locked" && state.busy)) return;
    focusNextView.current = null;
    if (state.s === "locked") {
      // Wrong password or key: the alert says why; focus goes to the field to correct, unless the
      // user is still in a field (pressed Enter there). A disabled button has lost focus anyway.
      const active = document.activeElement;
      if (active instanceof HTMLInputElement && !active.disabled) return;
      const field = passwordInput.current ?? keyInputRef.current;
      field?.focus();
      field?.select();
      return;
    }
    if (viewFocus.current?.isConnected) viewFocus.current.focus();
    // `view` covers every change that matters; `state` itself changes with each progress tick.
  }, [view]);

  switch (state.s) {
    case "loading":
      return <Spinner label={t(`open.lookingUp.${subject}`)} />;

    case "gone":
      return (
        <div className="panel">
          <h2 ref={focusTarget} tabIndex={-1}>
            {t(`open.goneTitle.${subject}`)}
          </h2>
          <p>{t("open.goneBody")}</p>
          <Link className="btn" to="/">
            {t("open.shareOwn")}
          </Link>
        </div>
      );

    case "unverified":
      return (
        <div className="stack focus-target" ref={focusTarget} tabIndex={-1}>
          <Notice tone="error" title={t("open.unverifiedTitle")}>
            {t("open.unverifiedBody")}
          </Notice>
        </div>
      );

    case "error":
      return (
        <div className="stack focus-target" ref={focusTarget} tabIndex={-1}>
          {state.title === "open" ? (
            <Notice tone="error" title={t("open.openError")}>
              {describeError(state.error, OPEN_OVERRIDES)}
            </Notice>
          ) : (
            <ErrorNotice error={state.error} />
          )}
          {state.retry && (
            <div className="form-actions">
              <button
                className="btn"
                onClick={() => {
                  focusNextView.current = view;
                  state.retry?.();
                }}
              >
                {t("open.tryAgain")}
              </button>
            </div>
          )}
        </div>
      );

    case "gated":
      return (
        <GatePanel
          gate={state.gate}
          secretId={secretId}
          subject={subject}
          headingRef={focusTarget}
          onUnlocked={() => {
            focusNextView.current = view;
            return open(state.status);
          }}
        />
      );

    case "uploading":
      return (
        <div className="panel">
          <h2 ref={focusTarget} tabIndex={-1}>
            {t("open.uploadingTitle")}
          </h2>
          <p>{t("open.uploadingBody")}</p>
          <button
            className="btn"
            onClick={() => {
              focusNextView.current = view;
              loadStatus();
            }}
          >
            {t("open.checkAgain")}
          </button>
        </div>
      );

    case "ready":
    case "opening":
    case "locked": {
      const { status } = state;
      const busy = state.s === "opening" || (state.s === "locked" && state.busy);
      const fetched = state.s === "locked" ? state.fetched : null;
      const needsPassword = status.passwordProtected || (fetched ? fetched.envelope[1] === 1 : false);
      const revealLabel = status.hasFile ? t("open.revealAndDownload") : t(`open.reveal.${subject}`);
      const resumed = state.s === "locked" && !!state.resumed;
      const idleLabel = fetched && !resumed ? t("open.tryAgain") : revealLabel;
      const busyLabel = fetched ? t("open.checking") : t("open.opening");
      const oneTime = status.oneTime || !!fetched?.oneTime;
      const heldInTab = <Notice tone="warn">{t("open.heldInTab")}</Notice>;
      // Where a typo can make unlocking fail, the error line's space is reserved from the start
      // (sized to the message this context would show), so a slow "wrong password" moves nothing.
      // Blind mode can't know whether a password is needed, so it reserves for both answers.
      const canFail = needsPassword || !linkKey || !!status.blind;
      const problem = state.s === "locked" ? state.problem : null;
      const wrong = new DecryptError("wrong_key");
      // Blind: the same set before and after fetching (whatever it turns out to need), so the
      // reserved line keeps its height.
      const reserve = !canFail
        ? []
        : status.blind
          ? [describeDecryptError(t, wrong, false, !!linkKey), describeDecryptError(t, wrong, true, !!linkKey), t("open.passwordNeeded")]
          : [describeDecryptError(t, wrong, needsPassword, !!linkKey)];
      return (
        <form className="panel sealed" onSubmit={reveal} aria-busy={busy}>
          <div className="sealed-head">
            <h2 ref={focusTarget} tabIndex={-1}>
              {status.hasFile && !status.blind ? t("open.waitingFile") : t(`open.waiting.${subject}`)}
            </h2>
            {!status.blind && (
              <dl className="facts">
                {status.hasFile && (
                  <div>
                    <dt>{t("open.size")}</dt>
                    <dd>{formatBytes(status.fileSize)}</dd>
                  </div>
                )}
                <div>
                  <dt>{t("open.expires")}</dt>
                  <dd title={formatDateTime(status.expiresAt)}>{formatRelative(status.expiresAt)}</dd>
                </div>
                <div>
                  <dt>{t("open.views")}</dt>
                  <dd>{status.oneTime ? t("open.oneTimeOnly") : t("open.untilExpiry")}</dd>
                </div>
                {(status.restricted || status.requireAuth) && (
                  <div>
                    <dt>{t("open.access")}</dt>
                    <dd>{status.restricted ? t("open.onlyRecipient") : t("open.signedInOnly")}</dd>
                  </div>
                )}
              </dl>
            )}
          </div>

          {status.blind ? (
            /* Nothing is known before fetching: the generic warning turns into "held in this tab"
               once a one-time secret is out, in one cell sized to the larger. */
            <div className="swap-slot">
              <div className={fetched?.oneTime ? "swap-layer is-off" : "swap-layer"} aria-hidden={fetched?.oneTime ? true : undefined}>
                <Notice tone="warn">{t("open.blindWarning")}</Notice>
              </div>
              <div className={fetched?.oneTime ? "swap-layer" : "swap-layer is-off"} aria-hidden={fetched?.oneTime ? undefined : true}>
                {heldInTab}
              </div>
            </div>
          ) : (
            oneTime && (
              /* "Opens only once" turns into "held in this tab" once fetched: one cell sized to the larger. */
              <div className="swap-slot">
                <div className={fetched ? "swap-layer is-off" : "swap-layer"} aria-hidden={fetched ? true : undefined}>
                  <Notice tone="warn">{t("open.onceWarning")}</Notice>
                </div>
                <div className={fetched ? "swap-layer" : "swap-layer is-off"} aria-hidden={fetched ? undefined : true}>
                  {heldInTab}
                </div>
              </div>
            )
          )}

          {!linkKey && (
            <div className="field">
              <label className="field-label" htmlFor={keyId}>
                {t("open.keyLabel")}
              </label>
              <input
                id={keyId}
                ref={keyInputRef}
                className="mono-input"
                value={keyInput}
                onChange={(e) => setKeyInput(e.target.value)}
                placeholder={t("open.keyPlaceholder")}
                autoComplete="off"
                autoCapitalize="off"
                autoCorrect="off"
                spellCheck={false}
                aria-invalid={keyInvalid}
              />
              <p className="field-error field-error-slot" aria-live="polite">
                {keyInvalid ? t("open.keyInvalid") : ""}
              </p>
            </div>
          )}

          {/* Blind mode learns whether a password is needed only after fetching, so its (optional)
              field is there from the start: the answer arriving late moves nothing. */}
          {(needsPassword || status.blind) && (
            <PasswordField
              label={t("open.password")}
              value={password}
              onChange={setPassword}
              autoComplete="off"
              hint={status.blind ? t("open.passwordHintBlind") : t("open.passwordHint")}
              autoFocus={!!linkKey && needsPassword}
              inputRef={passwordInput}
            />
          )}

          {(canFail || problem) && <ReservedMessage message={problem} reserve={[...new Set(reserve)]} attempt={attempt} />}

          <button
            type="submit"
            className="btn btn-primary btn-large"
            disabled={busy || !key || (needsPassword && password === "")}
          >
            <StableLabel
              current={busy ? busyLabel : idleLabel}
              variants={[revealLabel, t("open.opening"), t("open.tryAgain"), t("open.checking")]}
            />
          </button>
        </form>
      );
    }

    case "text":
      return (
        <div className="panel revealed">
          <div className="revealed-head">
            <h2 ref={focusTarget} tabIndex={-1}>
              {t(`open.here.${subject}`)}
            </h2>
            {/* Kept in place (invisible) while hidden, so the heading doesn't move. */}
            <div className={concealed !== null ? "revealed-actions is-off" : "revealed-actions"} inert={concealed !== null}>
              <button type="button" className="btn btn-quiet" onClick={() => setShowText((v) => !v)} aria-pressed={!showText}>
                <StableLabel current={showText ? t("open.hide") : t("open.show")} variants={[t("open.hide"), t("open.show")]} />
              </button>
              <CopyButton text={state.payload.text} className="btn btn-primary" />
            </div>
          </div>
          <div className="swap-slot">
            {concealed === null && (
              <div className="swap-layer" ref={revealedBody}>
                <pre className={`secret-reveal${showText ? "" : " is-masked"}`} tabIndex={0} aria-label={t("open.content")}>
                  {state.payload.text}
                </pre>
              </div>
            )}
            {concealedLayers(concealed)}
          </div>
          <p className="field-hint">{t("open.onlyCopy")}</p>
        </div>
      );

    case "file": {
      const { payload, fetched, keys, done, blob, error, failedAt, attempts } = state;
      // Multi-view tokens stay valid; the server restores a one-time claim only when it sent
      // nothing (a storage hiccup), so retry is offered then. A 404 after a retry is final.
      const gone = error instanceof ApiError && error.code === "not_found" && attempts > 1;
      const canRetry = error != null && !gone && (!fetched.oneTime || failedAt === 0);
      const title = blob ? t("open.fileReady") : error != null ? t("open.fileFailed") : t("open.fileDecrypting");
      const downloading = !blob && error == null;
      return (
        <div className="panel revealed">
          <h2 ref={focusTarget} tabIndex={-1}>
            <StableLabel current={title} variants={[t("open.fileDecrypting"), t("open.fileReady"), t("open.fileFailed")]} />
          </h2>
          {/* The file's name and the sender's note are part of the secret: hidden like a text. */}
          <div className="swap-slot">
            {concealed === null && (
              <div className="swap-layer" ref={revealedBody}>
                <div className="file-chosen">
                  <span className="file-name">{safeFileName(payload.name)}</span>
                  <span className="field-hint">{formatBytes(payload.size)}</span>
                </div>
                {payload.text && (
                  <div className="file-note">
                    <span className="field-label">{t("open.noteFromSender")}</span>
                    <pre className="secret-reveal">{payload.text}</pre>
                  </div>
                )}
              </div>
            )}
            {concealedLayers(concealed)}
          </div>
          {/* Progress, failure and "saved" share one cell sized to the largest (the longest failure
              is laid out, hidden, from the start), so the outcome arriving late moves nothing. */}
          <div className="swap-slot">
            <div className={downloading ? "swap-layer" : "swap-layer is-off"} inert={!downloading} aria-hidden={downloading ? undefined : true}>
              <ProgressBar
                label={t("open.downloading")}
                done={done}
                total={fetched.fileSize}
                cancelling={cancelling}
                onCancel={() => {
                  setCancelling(true);
                  download.current?.abort();
                }}
              />
            </div>
            {error != null && (
              <div className="swap-layer">
                <Notice tone="error" title={t("open.fileErrorTitle")}>
                  {describeFileError(t, error, canRetry, fetched.oneTime)}
                </Notice>
                {canRetry && (
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => {
                      focusNextView.current = view;
                      void runDownload(fetched, payload, keys, attempts + 1);
                    }}
                  >
                    {t("open.retryDownload")}
                  </button>
                )}
              </div>
            )}
            {/* Always there (hidden, unstyled by tone): the cell keeps this size whatever the outcome. */}
            <div className="swap-layer is-off" aria-hidden="true" inert>
              <div className="notice">
                <p className="notice-title" data-reserve={t("open.fileErrorTitle")} />
                <div className="notice-body" data-reserve={longestFileError(t, fetched.oneTime)} />
              </div>
              <span className="btn btn-primary" data-reserve={t("open.retryDownload")} />
            </div>
            {blob && (
              <div className="swap-layer">
                <button type="button" className="btn btn-primary" onClick={() => saveBlob(blob, payload.name)}>
                  {t("open.saveAgain")}
                </button>
              </div>
            )}
          </div>
        </div>
      );
    }
  }
}

/** Status stand-in when prefetchSecret is off: nothing is known before opening. */
function blindStatus(id: string): Known {
  return { id, oneTime: true, hasFile: false, fileSize: 0, passwordProtected: false, expiresAt: "", ready: true, blind: true };
}

function placeholderStatus(id: string): SecretStatus {
  return { id, oneTime: true, hasFile: false, fileSize: 0, passwordProtected: false, expiresAt: "", ready: true };
}

/** Sign-in / wrong-account / emailed-code screens for restricted and sign-in-only secrets. */
function GatePanel({
  gate,
  secretId,
  subject,
  onUnlocked,
  headingRef,
}: {
  gate: Gate;
  secretId: string;
  subject: Subject;
  onUnlocked: () => void;
  /** Takes focus when this gate appears after the user acted (see SecretOpener). */
  headingRef: Ref<HTMLHeadingElement>;
}) {
  const cfg = useConfig();
  const { t, tr } = useI18n();
  const loc = useLocation();
  const [signingOut, setSigningOut] = useState(false);
  // The key fragment survives the round trip through the identity provider via the per-tab copy.
  const signIn = `${cfg.auth.loginUrl}?next=${encodeURIComponent(loc.pathname)}`;

  if (gate === "not_recipient") {
    return (
      <div className="panel">
        <h2 ref={headingRef} tabIndex={-1}>
          {t(`open.forSomeoneElse.${subject}`)}
        </h2>
        <p>
          {tr("open.notRecipientBody", {
            email: <strong className="break-anywhere">{cfg.user?.email ?? t("open.anotherAccount")}</strong>,
          })}
        </p>
        <div className="form-actions">
          <button
            type="button"
            className="btn btn-primary"
            disabled={signingOut}
            onClick={async () => {
              setSigningOut(true);
              // Back to this page with another account: its stored key must survive the sign-out.
              // "/" (no identity provider page to visit): load this page again.
              const next = await signOut(cfg.auth.logoutUrl, window.location.pathname);
              if (next === "/") window.location.reload();
              else window.location.assign(next);
            }}
          >
            {t("open.signOutSwitch")}
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="panel signin">
      <h2 ref={headingRef} tabIndex={-1}>
        {gate === "recipient" ? t(`open.forPerson.${subject}`) : t(`open.signInTo.${subject}`)}
      </h2>
      <p>{gate === "recipient" ? t("open.recipientBody") : t("open.signInBody", { app: cfg.appName })}</p>
      <div className="form-actions">
        <a className="btn btn-primary" href={signIn}>
          {t("open.signIn")}
        </a>
      </div>
      {gate === "recipient" && cfg.features.emailCodes && <EmailCodeFlow secretId={secretId} onVerified={onUnlocked} />}
    </div>
  );
}

const CODE_RE = /^\d{6}$/;
const CODE_OVERRIDES: ErrorOverrides = {
  invalid_code: "open.codeWrong",
  forbidden: "open.codeWrong",
  unauthorized: "err.unauthorized",
  outcome_unknown: "open.codeOutcomeUnknown",
};

/** Recipients outside the organization prove their address with a mailed code (§4.5). */
function EmailCodeFlow({ secretId, onVerified }: { secretId: string; onVerified: () => void }) {
  const { t, tr } = useI18n();
  const emailId = useId();
  const codeId = useId();
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [step, setStep] = useState<"email" | "code">("email");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useHoldReload(email !== "" || code !== "");

  const send = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.requestCode(secretId, email.trim());
      setStep("code");
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const verify = async (e: FormEvent) => {
    e.preventDefault();
    if (busy || !CODE_RE.test(code)) return;
    setBusy(true);
    setError(null);
    try {
      await api.verifyCode(secretId, email.trim(), code);
      onVerified();
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  };

  return (
    <details className="code-flow">
      <summary>{t("open.codeSummary")}</summary>
      {step === "email" ? (
        // Keyed: the two steps never share elements. Reusing the code field as the email field left
        // Preact's removal of maxLength={6} behind as maxLength=0, and nothing could be typed.
        <form key="email" className="stack" onSubmit={send}>
          <div className="field">
            <label className="field-label" htmlFor={emailId}>
              {t("open.yourEmail")}
            </label>
            <input
              id={emailId}
              type="email"
              inputMode="email"
              autoComplete="email"
              autoCapitalize="off"
              spellCheck={false}
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>
          <div className="form-actions">
            <button type="submit" className="btn" disabled={busy || !email.includes("@")}>
              <StableLabel current={busy ? t("open.sending") : t("open.emailMe")} variants={[t("open.emailMe"), t("open.sending")]} />
            </button>
          </div>
          {error != null && <ErrorNotice error={error} overrides={CODE_OVERRIDES} />}
        </form>
      ) : (
        <form key="code" className="stack" onSubmit={verify}>
          <Notice tone="info" role="status">
            {tr("open.codeSent", { email: <span className="break-anywhere">{email.trim()}</span> })}
          </Notice>
          <div className="field">
            <label className="field-label" htmlFor={codeId}>
              {t("open.codeLabel")}
            </label>
            <input
              id={codeId}
              className="code-input"
              inputMode="numeric"
              autoComplete="one-time-code"
              pattern="[0-9]{6}"
              maxLength={6}
              required
              value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
            />
          </div>
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" disabled={busy || !CODE_RE.test(code)}>
              <StableLabel current={busy ? t("open.checking") : t("open.openWithCode")} variants={[t("open.openWithCode"), t("open.checking")]} />
            </button>
            <button
              type="button"
              className="btn btn-quiet"
              onClick={() => {
                setStep("email");
                setCode("");
                setError(null);
              }}
            >
              {t("open.otherAddress")}
            </button>
          </div>
          {error != null && <ErrorNotice error={error} overrides={CODE_OVERRIDES} />}
        </form>
      )}
    </details>
  );
}
