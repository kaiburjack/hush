import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { useParams } from "../lib/router";
import { ApiError, api, isGatewayFailure, type PublicRequest } from "../api";
import { SecretInput } from "../components/fields";
import { ErrorNotice, ErrorSlot, Notice, PageHeader, ProgressBar, Spinner, StableLabel, NeedsCrypto } from "../components/ui";
import { useConfig } from "../config";
import { DELETE_OVERRIDES, UPLOAD_OVERRIDES, UiError, longestErrorMessage, longestUploadError } from "../i18n/errors";
import { useI18n } from "../i18n/react";
import { b64uDecode, b64uEncode } from "../crypto/encoding";
import {
  decodeRespondFragment,
  deriveReplyToken,
  fingerprintsMatch,
  openRequestTexts,
  parseRequestPublicKey,
  publicKeyFingerprint,
} from "../crypto/request";
import { forgetFragment, useSecretFragment } from "../lib/fragment";
import { formatBytes, formatRelative } from "../lib/format";
import { replyFormLimit, replyLimit, signInLimit } from "../lib/limits";
import { toTopBeforeSwap } from "../lib/scroll";
import { sealReply, uploadSealedFile, type Phase, type SealedSecret, type SecretContent } from "../lib/secrets";
import { useHoldReload } from "../lib/buildWatch";

/**
 * An encrypted reply kept for a manual retry. Requests are one-shot, so a retry must send the
 * very same ciphertext and key material: a fresh encryption would be a different reply.
 */
interface SealedReply {
  content: SecretContent;
  sealed: SealedSecret;
  responseKeyMaterial: Uint8Array;
}

/** A failure of the reply POST that leaves open whether the server stored the reply. */
const unclearOutcome = (err: unknown) =>
  (err instanceof ApiError && (err.code === "timeout" || err.code === "network" || err.code === "outcome_unknown")) ||
  isGatewayFailure(err);

const validFragment = (raw: string) => decodeRespondFragment(raw) !== null;
/** A link from before the post-quantum upgrade (32 hex fingerprint chars, §1.4 v1). */
const legacyFragment = (raw: string) => /^[0-9a-f]{32}(\.|$)/.test(raw);

/** Encrypts or decrypts: nothing happens on a page without WebCrypto (H4). */
export function RespondPage() {
  return (
    <NeedsCrypto>
      <RespondPageBody />
    </NeedsCrypto>
  );
}

function RespondPageBody() {
  const { id = "" } = useParams();
  const cfg = useConfig();
  const { t, lang } = useI18n();
  const [req, setReq] = useState<PublicRequest | null>(null);
  const [loadError, setLoadError] = useState<unknown>(null);
  const [content, setContent] = useState<SecretContent | null>(null);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<{ phase: Phase; done: number; total: number } | null>(null);
  const [error, setError] = useState<unknown>(null);
  /** What failed: sending the reply, its file upload, or withdrawing it ("Start over"). */
  const [errorFrom, setErrorFrom] = useState<"send" | "upload" | "startOver">("send");
  const [sent, setSent] = useState(false);
  const fragment = useSecretFragment(validFragment);
  /** The reply exists on the server but its file upload failed: retry only the upload. */
  const pending = useRef<{ secretId: string; uploadToken: string | null; sealed: SealedSecret } | null>(null);
  const [hasPending, setHasPending] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const link = useMemo(() => decodeRespondFragment(fragment), [fragment]);
  /**
   * What the link alone says is wrong, before anything is fetched: "missing" = no usable
   * fingerprint; "outdated" = a pre-v2 link; "nokey" = no label key, so no reply token either
   * (the server would answer as for an unknown request, §1.4).
   */
  const linkProblem: "missing" | "outdated" | "nokey" | null = !link
    ? legacyFragment(fragment)
      ? "outdated"
      : "missing"
    : !link.labelKey
      ? "nokey"
      : null;
  /** The reply token from the link's label key (X-Reply-Token), once derived. */
  const [replyToken, setReplyToken] = useState<string | null>(null);
  /**
   * null while checking; "mismatch" = the key doesn't match the link's fingerprint;
   * "undecryptable" = the label or note doesn't open with the link's key (text swapped or added
   * by the server). Only "ok" shows the form.
   */
  const [verified, setVerified] = useState<"ok" | "mismatch" | "undecryptable" | null>(null);
  /** Decrypted label; null when it can't be shown. */
  const [label, setLabel] = useState<string | null>(null);
  const reply = useRef<SealedReply | null>(null);
  /**
   * An earlier send ended without a clear answer, so it may have arrived; kept whatever is typed or
   * picked afterwards (another text, the other tab), until a send gets a clear answer. `file`: every
   * such send carried a file.
   */
  const [maybeArrived, setMaybeArrived] = useState<{ file: boolean } | null>(null);
  const upload = useRef<AbortController | null>(null);
  const [cancelling, setCancelling] = useState(false);
  /** False once the page is left: running work stops at its next step and starts nothing new. */
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
      upload.current?.abort();
      // Leaving with an unfinished file upload withdraws the reply, so the request reopens.
      const p = pending.current;
      if (p?.uploadToken) void api.deletePendingSecret(p.secretId, p.uploadToken).catch(() => undefined);
    };
  }, []);
  const [note, setNote] = useState<string>("");
  // The reply being typed, encrypted or uploaded.
  useHoldReload(busy || hasPending || (content !== null && !sent));

  /** Reads the request with the reply token from the link (the server knows the request only so). */
  const load = useCallback(
    (live: () => boolean) => {
      const lk = link?.labelKey;
      if (!lk) return;
      deriveReplyToken(lk)
        .then((tok) => {
          if (live()) setReplyToken(tok);
          return api.getRequest(id, tok);
        })
        .then(
          (r) => live() && setReq(r),
          (e: unknown) => live() && setLoadError(e),
        );
    },
    [id, link],
  );
  useEffect(() => {
    let live = true;
    load(() => live);
    return () => {
      live = false;
    };
  }, [load]);

  // Done (answered, closed for good, or unknown to the server): the stored copy of the link's
  // fingerprint and label key has no more use. A reply whose file is still uploading may still be
  // withdrawn and the request reopen, so "fulfilling" keeps it.
  const path = window.location.pathname;
  const done =
    sent ||
    (req !== null && req.id === id && (req.status === "fulfilled" || req.status === "cancelled" || req.status === "expired")) ||
    (loadError instanceof ApiError && loadError.code === "not_found" && !loadError.uncoded);
  useEffect(() => {
    if (done) forgetFragment(path);
  }, [done, path]);

  // Pin the requester's public key: the server-supplied key must match the fingerprint in the link.
  useEffect(() => {
    if (!req || !link?.labelKey) return;
    let live = true;
    (async () => {
      // The route id is what the link names: a server answering for another request is tampering.
      let ok = req.id === id;
      if (ok) try {
        const pub = b64uDecode(req.publicKey);
        // The full 256-bit fingerprint pins both halves (P-256 and ML-KEM) of the hybrid key.
        ok = fingerprintsMatch(await publicKeyFingerprint(pub), link.fingerprint);
        if (ok) parseRequestPublicKey(pub); // throws on anything but a v2 hybrid key
      } catch {
        ok = false;
      }
      if (!ok) {
        if (live) setVerified("mismatch");
        return;
      }
      // Decrypt label and note before showing the form, so nothing reflows afterwards.
      const lk = link.labelKey!;
      // Both texts must open with the key from the link, each as the field it is sent as, and the
      // note must be there exactly when the label says so: a label or note the server replaced,
      // swapped, dropped or added fails here and no form is shown.
      let texts: { label: string; note: string };
      try {
        texts = await openRequestTexts(req.label, req.note, lk);
      } catch {
        if (live) setVerified("undecryptable");
        return;
      }
      if (!live) return;
      setLabel(texts.label);
      setNote(texts.note);
      setVerified("ok");
    })();
    return () => {
      live = false;
    };
  }, [req, link, id]);

  const from = req?.requestedBy ?? t("respond.fromUnknown");

  const progressFn = (phase: Phase, done: number, total: number) => setProgress({ phase, done, total });

  const runUpload = async (p: { secretId: string; uploadToken: string | null; sealed: SealedSecret }) => {
    const ac = new AbortController();
    upload.current = ac;
    setCancelling(false);
    try {
      await uploadSealedFile(p.secretId, p.uploadToken, p.sealed, progressFn, { signal: ac.signal });
    } finally {
      if (upload.current === ac) upload.current = null;
    }
  };

  const retryUpload = async () => {
    const p = pending.current;
    if (!p || busy) return;
    setBusy(true);
    setError(null);
    try {
      await runUpload(p);
      pending.current = null;
      await toTopBeforeSwap();
      setHasPending(false);
      setSent(true);
    } catch (err) {
      setErrorFrom("upload");
      setError(err);
    } finally {
      setBusy(false);
      setProgress(null);
    }
  };

  /**
   * Withdraws a reply whose file upload didn't finish (DELETE with its upload token): the server
   * deletes it and reopens the request, so something else can be sent. Not on Cancel: Retry needs it.
   */
  const startOver = async () => {
    const p = pending.current;
    if (!p || busy) return;
    setBusy(true);
    setError(null);
    try {
      if (p.uploadToken) await api.deletePendingSecret(p.secretId, p.uploadToken);
      pending.current = null;
      reply.current = null;
      setHasPending(false);
    } catch (err) {
      // Still reserved for this reply: keep Retry available and say why starting over failed.
      setErrorFrom("startOver");
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const lk = link?.labelKey;
    if (!req || !content || verified !== "ok" || busy || pending.current || !replyToken || !lk) return;
    const sentFrom = window.location.pathname;
    setBusy(true);
    setError(null);
    try {
      // Reuse the reply encrypted for an earlier, failed attempt with the same content.
      let r = reply.current?.content === content ? reply.current : null;
      if (!r) {
        // To the route id's key, with the MAC under the link's label key that the requester checks.
        const { sealed, responseKeyMaterial } = await sealReply(content, id, b64uDecode(req.publicKey), lk, progressFn);
        // Left while encrypting: nothing was sent, and nothing will be.
        if (!alive.current) return;
        if (sealed.envelopeBytes > replyLimit(cfg)) {
          throw new UiError("respond.tooBig", { size: formatBytes(sealed.envelopeBytes), max: formatBytes(replyLimit(cfg)) });
        }
        r = { content, sealed, responseKeyMaterial };
        reply.current = r;
      }
      const { sealed } = r;
      let res: { secretId: string; uploadToken: string | null };
      try {
        res = await api.respondToRequest(id, replyToken, {
          ciphertext: sealed.ciphertext,
          ephemeralPublicKey: b64uEncode(r.responseKeyMaterial),
          hasFile: sealed.file !== null,
          fileSize: sealed.fileSize,
          // The key version of the fetch that supplied the public key we encrypted to.
          ...(typeof req.keyVersion === "number" ? { keyVersion: req.keyVersion } : {}),
        });
      } catch (err) {
        // No clear answer (a timeout, a connection lost, a proxy's 502/504, or the server's own
        // outcome_unknown): the reply may have been stored anyway. Say so, whatever the cause.
        if (unclearOutcome(err)) {
          const file = sealed.file !== null;
          setMaybeArrived((prev) => ({ file: file && (prev?.file ?? true) }));
          if (err instanceof ApiError && err.code !== "outcome_unknown") {
            throw new ApiError(err.status, "outcome_unknown", err.message, err.retryAfter, err.uncoded);
          }
        }
        throw err;
      }
      reply.current = null;
      // A clear answer: this send arrived, so none before it did (the request takes only one).
      setMaybeArrived(null);
      if (!alive.current) {
        // Left while the reply was being sent: a text reply is delivered (the user sent it), but a
        // file can no longer be uploaded from here, so withdraw it and the request reopens.
        if (sealed.file && res.uploadToken) void api.deletePendingSecret(res.secretId, res.uploadToken).catch(() => undefined);
        else if (!sealed.file) forgetFragment(sentFrom);
        return;
      }
      if (sealed.file) {
        pending.current = { secretId: res.secretId, uploadToken: res.uploadToken, sealed };
        setHasPending(true);
        await runUpload(pending.current);
        pending.current = null;
      }
      // "Sent" can arrive long after the click: swap it in at the top, shifting nothing.
      await toTopBeforeSwap();
      setHasPending(false);
      setSent(true);
    } catch (err) {
      setErrorFrom(pending.current ? "upload" : "send");
      setError(err);
    } finally {
      setBusy(false);
      setProgress(null);
    }
  };

  if (linkProblem === "missing" || linkProblem === "outdated") {
    const outdated = linkProblem === "outdated";
    return (
      <div className="page">
        <PageHeader title={t("respond.title")} />
        <Notice tone="error" title={outdated ? t("respond.outdatedTitle") : t("respond.missingTitle")}>
          {outdated ? t("respond.outdatedBody") : t("respond.missingBody")}
        </Notice>
      </div>
    );
  }

  if (linkProblem === "nokey") {
    return (
      <div className="page">
        <PageHeader title={t("respond.title")} />
        <Notice tone="error" title={t("respond.incompleteTitle")}>
          {t("respond.labelNoKey")} {t("respond.incompleteBody")}
        </Notice>
      </div>
    );
  }

  if (loadError) {
    return (
      <div className="page">
        <PageHeader title={t("respond.title")} />
        {loadError instanceof ApiError && loadError.code === "not_found" ? (
          <Notice tone="info" title={t("respond.notFoundTitle")}>
            {t("respond.notFoundBody")}
          </Notice>
        ) : (
          <ErrorNotice
            error={loadError}
            onRetry={() => {
              setLoadError(null);
              load(() => true);
            }}
          />
        )}
      </div>
    );
  }
  if (!req) {
    return (
      <div className="page">
        <Spinner label={t("respond.loading")} />
      </div>
    );
  }

  if (sent) {
    return (
      <div className="page">
        <PageHeader key="sent" title={t("respond.sentTitle")} focus>{t("respond.sentBody", { from })}</PageHeader>
      </div>
    );
  }

  const closed: Record<string, string> = {
    fulfilling: t("respond.closedFulfilling"),
    fulfilled: t("respond.closedFulfilled"),
    cancelled: t("respond.closedCancelled"),
    expired: t("respond.closedExpired"),
  };

  const header = (
    <PageHeader title={req.requestedBy ? t("respond.askedBy", { email: req.requestedBy }) : t("respond.asked")}>
      {t("respond.lede", { from })}
    </PageHeader>
  );

  if (req.status !== "open") {
    return (
      <div className="page">
        {header}
        <Notice tone="info" title={t("respond.closedTitle")}>
          {closed[req.status]}
        </Notice>
      </div>
    );
  }

  if (verified === null) {
    return (
      <div className="page">
        <Spinner label={t("respond.checking")} />
      </div>
    );
  }

  if (verified === "undecryptable") {
    return (
      <div className="page">
        <PageHeader title={t("respond.title")} />
        <Notice tone="error" title={t("respond.incompleteTitle")}>
          {t("respond.labelBroken")} {t("respond.incompleteBody")}
        </Notice>
      </div>
    );
  }

  if (verified === "mismatch") {
    return (
      <div className="page">
        <PageHeader title={t("respond.title")} />
        <Notice tone="error" title={t("respond.tamperedTitle")}>
          {t("respond.tamperedBody")}
        </Notice>
      </div>
    );
  }

  const signInMax = signInLimit(cfg);
  const phaseLabels = { encrypting: t("respond.encrypting"), uploading: t("respond.uploadingFile"), waiting: t("ui.uploadWaiting") };
  const uncertain = maybeArrived !== null;
  const uncertainFile = maybeArrived?.file ?? false;
  const failed = hasPending && !busy;
  // Sending a file: from the click until it is sent, or until the user picks something else.
  const fileFlow = content?.kind === "file" && (busy || hasPending || error != null);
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
      <Notice tone="warn" title={t("respond.uploadUnfinished")}>
        {t("respond.uploadUnfinishedBody")}
      </Notice>
      <button type="button" className="btn btn-primary btn-large" onClick={retryUpload}>
        {t("respond.retryUpload")}
      </button>
      <button type="button" className="btn btn-quiet" onClick={startOver}>
        {t("respond.startOver")}
      </button>
    </div>
  );
  const submitRow = (
    <div className="form-actions" key="submit">
      <button type="submit" className="btn btn-primary btn-large" disabled={!content || busy}>
        <StableLabel
          current={busy ? (hasPending ? t("respond.sendUploading") : t("respond.sendEncrypting")) : t("respond.send")}
          variants={[t("respond.send"), t("respond.sendEncrypting"), t("respond.sendUploading")]}
        />
      </button>
      <span className="field-hint">{t("respond.closes", { when: formatRelative(req.expiresAt) })}</span>
    </div>
  );
  const big = "999.9 KB";
  const longestReplyError = longestErrorMessage(lang, [
    t("respond.tooBig", { size: big, max: big }),
    t("respond.alreadyAnswered"),
    t("respond.alreadyAnsweredMaybeYours"),
    t("respond.alreadyAnsweredMaybeYoursFile"),
    t("respond.outcomeUnknown"),
    t("err.outcomeUnknownDelete"),
    t("err.keyChanged"),
  ]);
  const errorNotice = (err: unknown) => (
    <ErrorNotice
      error={err}
      overrides={
        errorFrom === "send"
          ? {
              // A 409 after an attempt without a clear answer: most likely that attempt arrived.
              conflict: uncertainFile
                ? "respond.alreadyAnsweredMaybeYoursFile"
                : uncertain
                  ? "respond.alreadyAnsweredMaybeYours"
                  : "respond.alreadyAnswered",
              key_changed: "err.keyChanged",
              outcome_unknown: "respond.outcomeUnknown",
            }
          : // Only uploads time out "without progress"; withdrawing a reply is a deletion.
            errorFrom === "upload"
            ? UPLOAD_OVERRIDES
            : DELETE_OVERRIDES
      }
      onRetry={hasPending ? undefined : () => formRef.current?.requestSubmit()}
      // Sending again reuses the same encrypted reply: if the first one arrived, the answer is a 409.
      retryOn={["outcome_unknown"]}
      retryLabel={t("respond.retrySend")}
    />
  );

  return (
    <div className="page">
      {header}

      {!req.requestedBy && (
        <Notice tone="warn" title={t("respond.anonTitle")}>
          {t("respond.anonBody")}
        </Notice>
      )}

      <blockquote className="request-label">
        <p>
          {label === null ? t("respond.decrypting") : label || t("respond.noMessage")}
        </p>
        {note && <p className="request-note">{note}</p>}
      </blockquote>

      <form className="compose" onSubmit={submit} ref={formRef}>
        <SecretInput
          value={content}
          onChange={setContent}
          allowFiles={cfg.features.files}
          disabled={busy || hasPending}
          // Room is kept for the reply's MAC, which sealing adds (§1.4).
          maxEnvelopeBytes={replyFormLimit(replyLimit(cfg))}
          signInMaxBytes={signInMax === null ? null : replyFormLimit(signInMax)}
        />
        {fileFlow ? (
          /*
           * A file reply can end in the "upload didn't finish" actions plus an error, long after
           * the click. Both states share one grid cell sized to the larger (like the create page),
           * so that late outcome moves nothing; the inactive one is hidden and inert.
           */
          <div className="swap-slot">
            <div className={failed ? "swap-layer is-off" : "swap-layer"} inert={failed} aria-hidden={failed || undefined}>
              {progressBar}
              {submitRow}
              {error != null && !hasPending && errorNotice(error)}
            </div>
            <div className={failed ? "swap-layer" : "swap-layer is-off"} inert={!failed} aria-hidden={!failed || undefined}>
              {pendingRow}
              {errorNotice(failed && error != null ? error : longestUploadError(lang))}
            </div>
          </div>
        ) : (
          <>
            {progressBar}
            {failed ? pendingRow : submitRow}
            {/* Below the actions, in space held from the click on, so an error arriving late moves
                nothing. Sending again reuses the same encrypted reply (never a second, different one). */}
            <ErrorSlot active={busy || error != null} longest={longestReplyError} retryLabel={t("respond.retrySend")}>
              {error != null && errorNotice(error)}
            </ErrorSlot>
          </>
        )}
      </form>
    </div>
  );
}
