import { useCallback, useEffect, useId, useRef, useState, type FormEvent } from "react";
import { Link, useLocation } from "react-router";
import { ApiError, api, type SecretStatus } from "../api";
import { useConfig } from "../config";
import type { Bytes } from "../crypto/encoding";
import { DecryptError, type FilePayload, type Payload, type SecretKeys } from "../crypto/envelope";
import { describeError, type ErrorOverrides } from "../i18n/errors";
import { useI18n, type I18n } from "../i18n/react";
import { formatBytes, formatDateTime, formatRelative } from "../lib/format";
import { keyFromPaste } from "../lib/fragment";
import { signOut } from "../lib/signOut";
import { safeFileName } from "../lib/validate";
import { decryptSecret, downloadAndDecryptFile, fetchSecret, saveBlob, type FetchedSecret } from "../lib/secrets";
import { PasswordField } from "./fields";
import { CopyButton, ErrorNotice, Notice, ProgressBar, Spinner, StableLabel } from "./ui";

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
  | { s: "locked"; status: Known; fetched: FetchedSecret; problem: string | null; busy: boolean }
  | { s: "text"; payload: Payload & { type: "text" } }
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
      : describeError(e, { timeout: "err.downloadStalled", network: "err.downloadInterrupted" });
  if (canRetry) return `${what} ${t("open.fileRetryHint")}`;
  if (oneTime) return `${what} ${t("open.fileOneTimeGone")}`;
  return `${what} ${t("open.fileReopen")}`;
}

/** A network failure or timeout on open leaves the outcome open: say so. */
const OPEN_OVERRIDES: ErrorOverrides = { timeout: "open.openTimeout", network: "open.openTimeout" };
/** Open failures that are safe to repeat by hand (never automatically). */
const canRetryOpen = (e: unknown) =>
  e instanceof ApiError && ["timeout", "network", "unavailable", "rate_limited", "internal"].includes(e.code);

export function SecretOpener({
  secretId,
  linkKey,
  subject = "secret",
  onOpened,
}: {
  secretId: string;
  /** Key from the link fragment (or derived for request responses). Null = ask the recipient. */
  linkKey: Bytes | null;
  subject?: Subject;
  /** Called once the server has handed out the ciphertext (and counted the view / burned it). */
  onOpened?: () => void;
}) {
  const cfg = useConfig();
  const { t } = useI18n();
  const blind = cfg.prefetchSecret === false;
  const [state, setState] = useState<State>(() => (blind ? { s: "ready", status: blindStatus(secretId) } : { s: "loading" }));
  const [password, setPassword] = useState("");
  const [keyInput, setKeyInput] = useState("");
  const [showText, setShowText] = useState(true);
  const keyId = useId();
  /** Guards against double submits while PBKDF2 / the network is busy. */
  const inFlight = useRef(false);
  const download = useRef<AbortController | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const live = useRef(true);
  useEffect(() => {
    live.current = true;
    return () => {
      live.current = false;
      download.current?.abort();
    };
  }, []);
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
        if (e instanceof ApiError && e.code === "not_found") set({ s: "gone" });
        else if (e instanceof ApiError && e.code === "unauthorized" && cfg.auth.enabled) {
          // require_for_all: even the status needs a session.
          set({ s: "gated", gate: "signin", status: placeholderStatus(secretId) });
        } else set({ s: "error", error: e, title: "load", retry: loadStatus });
      },
    );
  }, [secretId, gateFor, set, cfg.auth.enabled, blind]);

  // Blind mode starts at "ready" without asking the server anything.
  useEffect(() => {
    if (!blind) loadStatus();
  }, [loadStatus, blind]);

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
      if (payload.type === "text") set({ s: "text", payload });
      else await runDownload(fetched, payload, keys);
    } catch (e) {
      // Blind mode learns that a password is needed only now: the field appearing is the prompt.
      const firstPrompt = e instanceof DecryptError && e.reason === "password_required" && password === "";
      set({
        s: "locked",
        status,
        fetched,
        busy: false,
        problem: firstPrompt ? null : describeDecryptError(t, e, status.passwordProtected || fetched.envelope[1] === 1, !!linkKey),
      });
    }
  };

  const open = async (status: Known) => {
    set({ s: "opening", status });
    try {
      const fetched = await fetchSecret(secretId);
      onOpened?.();
      // Blind: what the status would have said is only known now.
      const known: Known = status.blind
        ? { ...status, oneTime: fetched.oneTime, hasFile: fetched.downloadUrl !== null, fileSize: fetched.fileSize, passwordProtected: fetched.envelope[1] === 1 }
        : status;
      await tryDecrypt(known, fetched);
    } catch (err) {
      if (err instanceof ApiError && err.code === "not_found") set({ s: "gone" });
      else if (err instanceof ApiError && err.code === "not_ready") set({ s: "uploading", status });
      else if (err instanceof ApiError && err.code === "not_recipient") set({ s: "gated", status, gate: "not_recipient" });
      else if (err instanceof ApiError && (err.code === "recipient_required" || err.code === "unauthorized"))
        set({ s: "gated", status, gate: err.code === "recipient_required" ? "recipient" : "signin" });
      else set({ s: "error", error: err, title: "open", retry: canRetryOpen(err) ? () => set({ s: "ready", status }) : null });
    }
  };

  const reveal = async (e: FormEvent) => {
    e.preventDefault();
    if (inFlight.current) return;
    inFlight.current = true;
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

  switch (state.s) {
    case "loading":
      return <Spinner label={t(`open.lookingUp.${subject}`)} />;

    case "gone":
      return (
        <div className="panel">
          <h2>{t(`open.goneTitle.${subject}`)}</h2>
          <p>{t("open.goneBody")}</p>
          <Link className="btn" to="/">
            {t("open.shareOwn")}
          </Link>
        </div>
      );

    case "error":
      return (
        <div className="stack">
          {state.title === "open" ? (
            <Notice tone="error" title={t("open.openError")}>
              {describeError(state.error, OPEN_OVERRIDES)}
            </Notice>
          ) : (
            <ErrorNotice error={state.error} />
          )}
          {state.retry && (
            <div className="form-actions">
              <button className="btn" onClick={state.retry}>
                {t("open.tryAgain")}
              </button>
            </div>
          )}
        </div>
      );

    case "gated":
      return <GatePanel gate={state.gate} secretId={secretId} subject={subject} onUnlocked={() => open(state.status)} />;

    case "uploading":
      return (
        <div className="panel">
          <h2>{t("open.uploadingTitle")}</h2>
          <p>{t("open.uploadingBody")}</p>
          <button className="btn" onClick={loadStatus}>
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
      const idleLabel = fetched ? t("open.tryAgain") : status.hasFile ? t("open.revealAndDownload") : t(`open.reveal.${subject}`);
      const busyLabel = fetched ? t("open.checking") : t("open.opening");
      const heldInTab = fetched && fetched.oneTime && <Notice tone="warn">{t("open.heldInTab")}</Notice>;
      return (
        <form className="panel sealed" onSubmit={reveal} aria-busy={busy}>
          <div className="sealed-head">
            <h2>{status.hasFile && !status.blind ? t("open.waitingFile") : t(`open.waiting.${subject}`)}</h2>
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
            <Notice tone="warn">{t("open.blindWarning")}</Notice>
          ) : (
            <>
              {status.oneTime && !fetched && <Notice tone="warn">{t("open.onceWarning")}</Notice>}
              {heldInTab}
            </>
          )}

          {!linkKey && (
            <div className="field">
              <label className="field-label" htmlFor={keyId}>
                {t("open.keyLabel")}
              </label>
              <input
                id={keyId}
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

          {/* Blind mode learns about the password only after fetching: everything new goes below
              what is already on screen, so nothing that was visible moves. */}
          {status.blind && heldInTab}

          {needsPassword && (
            <PasswordField
              label={t("open.password")}
              value={password}
              onChange={setPassword}
              autoComplete="off"
              hint={t("open.passwordHint")}
              autoFocus={!!linkKey}
            />
          )}

          {state.s === "locked" && state.problem && (
            <p className="field-error" role="alert">
              {state.problem}
            </p>
          )}

          <button
            key={status.blind && fetched ? "unlock" : "reveal"}
            type="submit"
            className="btn btn-primary btn-large"
            disabled={busy || !key || (needsPassword && password === "")}
          >
            <StableLabel current={busy ? busyLabel : idleLabel} variants={[idleLabel, busyLabel]} />
          </button>
        </form>
      );
    }

    case "text":
      return (
        <div className="panel revealed">
          <div className="revealed-head">
            <h2>{t(`open.here.${subject}`)}</h2>
            <div className="revealed-actions">
              <button type="button" className="btn btn-quiet" onClick={() => setShowText((v) => !v)} aria-pressed={!showText}>
                <StableLabel current={showText ? t("open.hide") : t("open.show")} variants={[t("open.hide"), t("open.show")]} />
              </button>
              <CopyButton text={state.payload.text} className="btn btn-primary" />
            </div>
          </div>
          <pre className={`secret-reveal${showText ? "" : " is-masked"}`} tabIndex={0} aria-label={t("open.content")}>
            {state.payload.text}
          </pre>
          <p className="field-hint">{t("open.onlyCopy")}</p>
        </div>
      );

    case "file": {
      const { payload, fetched, keys, done, blob, error, failedAt, attempts } = state;
      // Multi-view tokens stay valid; the server restores a one-time claim only when it sent
      // nothing (a storage hiccup), so retry is offered then. A 404 after a retry is final.
      const gone = error instanceof ApiError && error.code === "not_found" && attempts > 1;
      const canRetry = error != null && !gone && (!fetched.oneTime || failedAt === 0);
      return (
        <div className="panel revealed">
          <h2>{blob ? t("open.fileReady") : error != null ? t("open.fileFailed") : t("open.fileDecrypting")}</h2>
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
          {!blob && !error && (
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
          )}
          {error != null && (
            <Notice tone="error" title={t("open.fileErrorTitle")}>
              {describeFileError(t, error, canRetry, fetched.oneTime)}
            </Notice>
          )}
          {canRetry && (
            <button type="button" className="btn btn-primary" onClick={() => runDownload(fetched, payload, keys, attempts + 1)}>
              {t("open.retryDownload")}
            </button>
          )}
          {blob && (
            <button type="button" className="btn btn-primary" onClick={() => saveBlob(blob, payload.name)}>
              {t("open.saveAgain")}
            </button>
          )}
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
function GatePanel({ gate, secretId, subject, onUnlocked }: { gate: Gate; secretId: string; subject: Subject; onUnlocked: () => void }) {
  const cfg = useConfig();
  const { t, tr } = useI18n();
  const loc = useLocation();
  const [signingOut, setSigningOut] = useState(false);
  // The key fragment survives the round trip through the identity provider via the per-tab copy.
  const signIn = `${cfg.auth.loginUrl}?next=${encodeURIComponent(loc.pathname)}`;

  if (gate === "not_recipient") {
    return (
      <div className="panel">
        <h2>{t(`open.forSomeoneElse.${subject}`)}</h2>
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
              const next = await signOut(cfg.auth.logoutUrl);
              window.location.assign(next === "/" ? loc.pathname : next);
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
      <h2>{gate === "recipient" ? t(`open.forPerson.${subject}`) : t(`open.signInTo.${subject}`)}</h2>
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
const CODE_OVERRIDES: ErrorOverrides = { invalid_code: "open.codeWrong", forbidden: "open.codeWrong", unauthorized: "err.unauthorized" };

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
        <form className="stack" onSubmit={send}>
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
        <form className="stack" onSubmit={verify}>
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
