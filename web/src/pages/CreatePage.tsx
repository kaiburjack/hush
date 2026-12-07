import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { Link } from "../lib/router";
import { api, type CreateSecretRequest, type CreateSecretResponse } from "../api";
import { PasswordField, ExpiryField, SecretInput, Toggle } from "../components/fields";
import { useGeneratorOptions } from "../components/generator";
import {
  ErrorNotice,
  ErrorSlot,
  CopyField,
  Notice,
  PageHeader,
  ProgressBar,
  ReadOnlyNotice,
  SignInPrompt,
  StableLabel,
  NeedsCrypto,
} from "../components/ui";
import { useConfig } from "../config";
import { UPLOAD_OVERRIDES, UiError, longestErrorMessage, longestUploadError, type ErrorOverrides } from "../i18n/errors";
import { useI18n } from "../i18n/react";
import { isValidEmail } from "../lib/email";
import { createLimit, signInLimit } from "../lib/limits";
import { b64uEncode, type Bytes } from "../crypto/encoding";
import { generateLinkKey } from "../crypto/envelope";
import { formatBytes, formatDateTime, formatDuration } from "../lib/format";
import { saveReceipt } from "../lib/receiptStore";
import { toTopBeforeSwap } from "../lib/scroll";
import { useHoldReload } from "../lib/buildWatch";
import {
  linkBase,
  sealSecret,
  secretLink,
  uploadSealedFile,
  type Phase,
  type SealedSecret,
  type SecretContent,
} from "../lib/secrets";

interface Result {
  id: string;
  key: string;
  expiresAt: string;
  receiptToken: string | null;
  separateKey: boolean;
  password: boolean;
  oneTime: boolean;
  expiresIn: number;
  recipient: string | null;
  requireAuth: boolean;
  notify: boolean;
  /** false: the tracking link couldn't be stored in this browser (storage full or disabled). */
  receiptSaved: boolean;
}

/** A secret that exists on the server but whose file upload hasn't succeeded yet. */
interface PendingUpload {
  res: CreateSecretResponse;
  sealed: SealedSecret;
  linkKey: Bytes;
  result: Result;
}

/**
 * Deletes a file secret whose upload never finished, so it doesn't linger as "pending": with its
 * upload token (works without read receipts), else (servers without that endpoint) its receipt.
 */
async function deleteUnfinished(p: PendingUpload): Promise<void> {
  await deleteCreated(p.res, false);
}

/**
 * Deletes a secret whose link was never shown (the page was left while it was being created):
 * with its upload token (file secrets), else its receipt token, else, signed in, as its owner.
 * Best effort: a text secret without either just expires, unreadable without the key.
 */
async function deleteCreated(res: CreateSecretResponse, signedIn: boolean): Promise<void> {
  const ok = (p: Promise<void>) => p.then(() => true, () => false);
  if (res.uploadToken && (await ok(api.deletePendingSecret(res.id, res.uploadToken)))) return;
  if (res.receiptToken && (await ok(api.revokeReceipt(res.receiptToken)))) return;
  if (signedIn) await ok(api.revokeMySecret(res.id));
}

/** Creating a link: an unconfirmed outcome means a link that was never shown (so, create it again). */
const CREATE_OVERRIDES: ErrorOverrides = { outcome_unknown: "create.outcomeUnknown" };

const MAX_NOTIFY_LABEL = 100;


/** Encrypts or decrypts: nothing happens on a page without WebCrypto (H4). */
export function CreatePage() {
  return (
    <NeedsCrypto>
      <CreatePageBody />
    </NeedsCrypto>
  );
}

function CreatePageBody() {
  const cfg = useConfig();
  const { t, lang } = useI18n();
  const { policy, features } = cfg;
  const recipientId = useId();
  const notifyLabelId = useId();
  const [content, setContent] = useState<SecretContent | null>(null);
  const [expiresIn, setExpiresIn] = useState(policy.forceExpiry ?? cfg.limits.defaultExpiry);
  const [oneTime, setOneTime] = useState(policy.forceOneTime || policy.defaultOneTime);
  const [usePassword, setUsePassword] = useState(false);
  const [password, setPassword] = useState("");
  const [separateKey, setSeparateKey] = useState(policy.disableOneClickLink);
  const [receipt, setReceipt] = useState(policy.defaultReadReceipt);
  const [requireAuth, setRequireAuth] = useState(false);
  const [recipient, setRecipient] = useState("");
  const [notify, setNotify] = useState(false);
  const [notifyLabel, setNotifyLabel] = useState("");
  /** Password generator options (shared by the secret text and the link password; remembered). */
  const generatorState = useGeneratorOptions();
  const generator = cfg.ui.passwordGenerator ? generatorState : undefined;
  const [progress, setProgress] = useState<{ phase: Phase; done: number; total: number } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<Result | null>(null);
  const [formKey, setFormKey] = useState(0);
  const pending = useRef<PendingUpload | null>(null);
  const [hasPending, setHasPending] = useState(false);
  /** Cancels the running upload (the user's Cancel button, or leaving the page). */
  const upload = useRef<AbortController | null>(null);
  const [cancelling, setCancelling] = useState(false);
  /** False once the page is left: running work stops at its next step and starts nothing new. */
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
      upload.current?.abort();
      // Leaving the page with an unfinished upload abandons its secret (no link was shown).
      if (pending.current) void deleteUnfinished(pending.current);
    };
  }, []);
  // Typed input, encryption or an upload in progress, or a new link only this page knows.
  useHoldReload(busy || hasPending || result !== null || content !== null || password !== "" || recipient !== "" || notifyLabel !== "");

  if (cfg.features.readOnly) {
    return (
      <div className="page">
        <PageHeader title={t("create.readOnlyTitle")}>{t("create.readOnlyLede")}</PageHeader>
        <ReadOnlyNotice />
      </div>
    );
  }
  if (cfg.auth.enabled && cfg.auth.requireForCreate && !cfg.user) {
    return (
      <div className="page">
        <PageHeader title={t("create.title")}>{t("create.signInLede")}</PageHeader>
        <SignInPrompt />
      </div>
    );
  }

  if (result) {
    return (
      <CreatedView
        result={result}
        onAnother={() => {
          setResult(null);
          setContent(null);
          setPassword("");
          setRecipient("");
          setNotifyLabel("");
          setFormKey((k) => k + 1);
        }}
      />
    );
  }

  const canRestrict = !!features.restrictedRecipients && !!cfg.user;
  const canNotify = !!features.notifications && !!cfg.user?.emailVerified;
  const restrictTo = canRestrict ? recipient.trim() : "";
  const recipientInvalid = restrictTo !== "" && !isValidEmail(restrictTo);
  const wantNotify = canNotify && notify;
  // Notifications ride on a receipt (§4.6); restriction needs one so a mismatch can be revoked.
  const wantReceipt = features.receipts && (receipt || wantNotify || restrictTo !== "");
  const forceSeparate = policy.disableOneClickLink;
  const allowPassword = !policy.forceGeneratedKey;

  const progressFn = (phase: Phase, done: number, total: number) => setProgress({ phase, done, total });

  /**
   * Uploads (or re-uploads) the file of a pending secret and finishes on success. A retry sends
   * the same ciphertext with the same token; "already uploaded" (an earlier attempt's answer was
   * lost) counts as success, and "still in progress" is waited out (uploadSealedFile).
   */
  const finishUpload = async (p: PendingUpload) => {
    const ac = new AbortController();
    upload.current = ac;
    setCancelling(false);
    try {
      await uploadSealedFile(p.res.id, p.res.uploadToken, p.sealed, progressFn, { signal: ac.signal });
    } finally {
      if (upload.current === ac) upload.current = null;
    }
    // Left meanwhile: the unmount already deleted the secret; store nothing for it.
    if (!alive.current) return;
    pending.current = null;
    setHasPending(false);
    await finish(p.result);
  };

  const finish = async (r: Result) => {
    if (!alive.current) return;
    let receiptSaved = true;
    if (r.receiptToken) {
      receiptSaved = saveReceipt({
        v: 1,
        secretId: r.id,
        token: r.receiptToken,
        createdAt: new Date().toISOString(),
        expiresAt: r.expiresAt,
        oneTime: r.oneTime,
        hasFile: content?.kind === "file",
      });
    }
    // The result can arrive long after the click: swap it in at the top, shifting nothing.
    await toTopBeforeSwap();
    setResult({ ...r, receiptSaved });
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!content || busy || recipientInvalid) return;
    setBusy(true);
    setError(null);
    try {
      const linkKey = generateLinkKey();
      const sealed = await sealSecret(content, linkKey, allowPassword && usePassword ? password : undefined, progressFn);
      // Left while encrypting: nothing was sent, and nothing will be.
      if (!alive.current) return;
      if (sealed.envelopeBytes > createLimit(cfg)) {
        const size = formatBytes(sealed.envelopeBytes);
        const max = formatBytes(createLimit(cfg));
        const signedIn = signInLimit(cfg);
        throw signedIn === null
          ? new UiError("create.tooBig", { size, max })
          : new UiError("create.tooBigSignIn", { size, max, signedIn: formatBytes(signedIn) });
      }
      const body: CreateSecretRequest = {
        ciphertext: sealed.ciphertext,
        expiresIn,
        oneTime: policy.forceOneTime || oneTime,
        passwordProtected: sealed.passwordProtected,
        hasFile: sealed.file !== null,
        fileSize: sealed.fileSize,
      };
      if (features.receipts) body.receipt = wantReceipt;
      if (restrictTo) body.recipient = restrictTo;
      else if (requireAuth && cfg.auth.enabled) body.requireAuth = true;
      if (wantNotify) {
        body.notify = true;
        if (notifyLabel.trim()) body.notifyLabel = notifyLabel.trim().slice(0, MAX_NOTIFY_LABEL);
      }
      const res = await api.createSecret(body);
      if (!alive.current) {
        // Left while it was being created: nobody saw the link, so delete the secret again (no
        // upload, no receipt stored).
        void deleteCreated(res, !!cfg.user);
        return;
      }
      if (restrictTo && !res.restricted) {
        // Never hand out a link the server didn't actually restrict (§4.4).
        if (res.receiptToken) await api.revokeReceipt(res.receiptToken).catch(() => undefined);
        // No receipt (receipts off): a file secret can still be deleted with its upload token.
        else if (res.uploadToken) await api.deletePendingSecret(res.id, res.uploadToken).catch(() => undefined);
        throw new UiError("create.notRestricted");
      }
      const r: Result = {
        id: res.id,
        key: b64uEncode(linkKey),
        expiresAt: res.expiresAt,
        receiptToken: features.receipts ? res.receiptToken : null,
        separateKey: forceSeparate || separateKey,
        password: sealed.passwordProtected,
        oneTime: body.oneTime,
        expiresIn,
        recipient: restrictTo || null,
        requireAuth: !!body.requireAuth,
        notify: wantNotify,
        receiptSaved: true,
      };
      if (sealed.file) {
        const p: PendingUpload = { res, sealed, linkKey, result: r };
        pending.current = p;
        setHasPending(true);
        await finishUpload(p);
      } else {
        await finish(r);
      }
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
      setProgress(null);
    }
  };

  const retryUpload = async () => {
    const p = pending.current;
    if (!p || busy) return;
    setBusy(true);
    setError(null);
    try {
      await finishUpload(p);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
      setProgress(null);
    }
  };

  const discardPending = async () => {
    const p = pending.current;
    pending.current = null;
    setHasPending(false);
    setError(null);
    // Delete the half-created secret so it doesn't linger as "pending".
    if (p) await deleteUnfinished(p);
  };

  const big = "999.9 KB";
  const longestCreateError = longestErrorMessage(lang, [
    t("create.tooBigSignIn", { size: big, max: big, signedIn: big }),
    t("create.notRestricted"),
    t("create.outcomeUnknown"),
    t("err.uploadStalled"),
    t("err.outcomeUnknownUpload"),
  ]);
  const passwordMissing = allowPassword && usePassword && password.length === 0;
  const submitLabel = busy ? (hasPending ? t("create.submitUploading") : t("create.submitEncrypting")) : t("create.submit");

  const failed = hasPending && !busy;
  // Sending a file: from the click until success, or until the user starts over / edits.
  const fileFlow = content?.kind === "file" && (busy || hasPending || error != null);
  const phaseLabels = { encrypting: t("create.encrypting"), uploading: t("create.uploadingFile"), waiting: t("ui.uploadWaiting") };
  const progressBar = progress && (
    <ProgressBar
      label={phaseLabels[progress.phase]}
      labels={Object.values(phaseLabels)}
      done={progress.done}
      total={progress.total}
      cancelling={cancelling}
      onCancel={
        progress.phase !== "encrypting"
          ? () => {
              setCancelling(true);
              upload.current?.abort();
            }
          : undefined
      }
    />
  );
  const pendingRow = (
    <div className="form-actions" key="pending">
      <Notice tone="warn" title={t("create.uploadUnfinished")}>
        {t("create.uploadUnfinishedBody")}
      </Notice>
      <button type="button" className="btn btn-primary btn-large" onClick={retryUpload}>
        {t("create.retryUpload")}
      </button>
      <button type="button" className="btn btn-quiet" onClick={discardPending}>
        {t("create.startOver")}
      </button>
    </div>
  );
  const submitRow = (
    <div className="form-actions" key="submit">
      <button type="submit" className="btn btn-primary btn-large" disabled={!content || busy || passwordMissing || recipientInvalid}>
        <StableLabel current={submitLabel} variants={[t("create.submit"), t("create.submitEncrypting"), t("create.submitUploading")]} />
      </button>
    </div>
  );

  return (
    <div className="page">
      <PageHeader title={t("create.title")}>{t("create.lede")}</PageHeader>

      <form className="compose" onSubmit={submit} key={formKey}>
        <SecretInput
          value={content}
          onChange={setContent}
          allowFiles={cfg.features.files}
          disabled={busy || hasPending}
          maxEnvelopeBytes={createLimit(cfg)}
          signInMaxBytes={signInLimit(cfg)}
          generator={generator}
        />

        <fieldset className="options" disabled={busy || hasPending}>
          <legend className="visually-hidden">{t("create.settings")}</legend>
          <ExpiryField label={t("create.deleteAfter")} value={expiresIn} onChange={setExpiresIn} />
          <Toggle
            label={t("create.oneTime")}
            hint={policy.forceOneTime ? t("create.oneTimeForced") : oneTime ? t("create.oneTimeOn") : t("create.oneTimeOff")}
            checked={policy.forceOneTime || oneTime}
            onChange={setOneTime}
            disabled={policy.forceOneTime}
          />
          {allowPassword && (
            <Toggle
              label={t("create.usePassword")}
              hint={t("create.usePasswordHint")}
              checked={usePassword}
              onChange={setUsePassword}
            />
          )}
          {allowPassword && usePassword && (
            <PasswordField
              label={t("create.password")}
              value={password}
              onChange={setPassword}
              hint={t("create.passwordHint")}
              autoFocus
              generator={generator}
            />
          )}
          {!forceSeparate && (
            <Toggle
              label={t("create.separateKey")}
              hint={t("create.separateKeyHint")}
              checked={separateKey}
              onChange={setSeparateKey}
            />
          )}
          {features.receipts && (
            <Toggle
              label={t("create.receipt")}
              hint={wantNotify || restrictTo ? t("create.receiptAuto") : t("create.receiptHint")}
              checked={wantReceipt}
              onChange={setReceipt}
              disabled={wantNotify || restrictTo !== ""}
            />
          )}
          {canRestrict && (
            <div className="field">
              <label className="field-label" htmlFor={recipientId}>
                {t("create.recipient")} <span className="optional">{t("create.optional")}</span>
              </label>
              <input
                id={recipientId}
                type="email"
                inputMode="email"
                autoComplete="off"
                autoCapitalize="off"
                spellCheck={false}
                placeholder="name@example.com"
                value={recipient}
                onChange={(e) => setRecipient(e.target.value)}
                aria-invalid={recipientInvalid}
                aria-describedby={`${recipientId}-hint`}
              />
              <p className="field-hint" id={`${recipientId}-hint`}>
                {recipientInvalid ? t("create.recipientInvalid") : t("create.recipientHint")}
              </p>
            </div>
          )}
          {cfg.auth.enabled && !restrictTo && (
            <Toggle
              label={t("create.requireAuth")}
              hint={t("create.requireAuthHint", { app: cfg.appName })}
              checked={requireAuth}
              onChange={setRequireAuth}
            />
          )}
          {canNotify && (
            <>
              <Toggle
                label={t("create.notify")}
                hint={t("create.notifyHint", { email: cfg.user?.email ?? "" })}
                checked={notify}
                onChange={setNotify}
              />
              {notify && (
                <div className="field">
                  <label className="field-label" htmlFor={notifyLabelId}>
                    {t("create.notifyLabel")} <span className="optional">{t("create.notifyLabelOptional")}</span>
                  </label>
                  <input
                    id={notifyLabelId}
                    type="text"
                    maxLength={MAX_NOTIFY_LABEL}
                    value={notifyLabel}
                    onChange={(e) => setNotifyLabel(e.target.value)}
                    placeholder={t("create.notifyLabelPlaceholder")}
                  />
                </div>
              )}
            </>
          )}
        </fieldset>

        {fileFlow ? (
          /*
           * A file transfer can end in the "upload didn't finish" actions plus an error, long after
           * the click. Both states share one grid cell sized to the larger, so that late outcome
           * moves nothing (not even the footer below); the inactive one is hidden and inert.
           */
          <div className="swap-slot">
            <div className={failed ? "swap-layer is-off" : "swap-layer"} inert={failed} aria-hidden={failed || undefined}>
              {progressBar}
              {submitRow}
              {error != null && !hasPending && <ErrorNotice error={error} overrides={CREATE_OVERRIDES} />}
            </div>
            <div className={failed ? "swap-layer" : "swap-layer is-off"} inert={!failed} aria-hidden={!failed || undefined}>
              {pendingRow}
              <ErrorNotice
                error={failed && error != null ? error : longestUploadError(lang)}
                overrides={UPLOAD_OVERRIDES}
              />
            </div>
          </div>
        ) : (
          <>
            {progressBar}
            {failed ? pendingRow : submitRow}
            {/* Below the actions, in space held from the click on: an error arriving late moves nothing. */}
            <ErrorSlot active={busy || error != null} longest={longestCreateError} signIn={cfg.auth.enabled ? "create" : undefined}>
              {error != null && <ErrorNotice error={error} overrides={hasPending ? UPLOAD_OVERRIDES : CREATE_OVERRIDES} />}
            </ErrorSlot>
          </>
        )}
      </form>
    </div>
  );
}

function CreatedView({ result, onAnother }: { result: Result; onAnother: () => void }) {
  const cfg = useConfig();
  const { t, tr } = useI18n();
  const link = secretLink(result.id, result.separateKey ? null : result.key, linkBase(cfg.linksUrl));
  const receiptPath = result.receiptToken ? `/receipt#${result.receiptToken}` : null;

  return (
    <div className="page">
      <PageHeader key="ready" title={t("create.readyTitle")} focus>
        {result.oneTime
          ? t("create.readyOneTime", { duration: formatDuration(result.expiresIn) })
          : t("create.readyMulti", { date: formatDateTime(result.expiresAt) })}
      </PageHeader>

      <section className="slip" aria-label={t("create.shareThese")}>
        <CopyField
          label={result.separateKey ? t("create.link") : t("create.secretLink")}
          value={link}
          copyLabel={t("create.copyLink")}
          hint={result.separateKey ? t("create.linkAlone") : undefined}
        />
        {result.separateKey && (
          <>
            <div className="tear" aria-hidden="true" />
            <CopyField
              label={t("create.key")}
              value={result.key}
              copyLabel={t("create.copyKey")}
              hint={t("create.keyHint")}
            />
          </>
        )}
        {result.password && (
          <p className="slip-note">{t("create.rememberPassword")}</p>
        )}
        {result.recipient && (
          <p className="slip-note">{tr("create.onlyRecipient", { email: <strong className="break-anywhere">{result.recipient}</strong> })}</p>
        )}
        {result.requireAuth && <p className="slip-note">{t("create.mustSignIn")}</p>}
        {result.notify && <p className="slip-note">{t("create.willEmail", { email: cfg.user?.email ?? "" })}</p>}
      </section>

      {/* Part of this view's first render, so it moves nothing; the link itself is unaffected. */}
      {receiptPath && !result.receiptSaved && <Notice tone="warn">{t("create.receiptNotSaved")}</Notice>}

      {receiptPath && (
        <section className="receipt-callout">
          <h2>{t("create.knowWhen")}</h2>
          <p>{tr("create.trackingBody", { receipts: <Link to="/receipts">{t("create.receiptsLink")}</Link> })}</p>
          <CopyField label={t("create.trackingLink")} value={`${window.location.origin}${receiptPath}`} />
          <Link className="text-link" to={receiptPath}>
            {t("create.openTracking")}
          </Link>
        </section>
      )}
      {cfg.user && (
        <p className="field-hint">{tr("create.dashboardHint", { dashboard: <Link to="/dashboard">{t("create.dashboardLink")}</Link> })}</p>
      )}

      <div className="form-actions">
        <button type="button" className="btn" onClick={onAnother}>
          {t("create.another")}
        </button>
      </div>
    </div>
  );
}
