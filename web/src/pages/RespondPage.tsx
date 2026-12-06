import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { useParams } from "react-router";
import { ApiError, api, isGatewayFailure, type PublicRequest } from "../api";
import { SecretInput } from "../components/fields";
import { ErrorNotice, Notice, PageHeader, ProgressBar, Spinner, StableLabel, NeedsCrypto } from "../components/ui";
import { useConfig } from "../config";
import { UPLOAD_OVERRIDES, UiError, longestUploadError } from "../i18n/errors";
import { useI18n } from "../i18n/react";
import { b64uDecode, b64uEncode } from "../crypto/encoding";
import {
  createResponseKey,
  decodeRespondFragment,
  fingerprintsMatch,
  openLabel,
  parseRequestPublicKey,
  publicKeyFingerprint,
} from "../crypto/request";
import { useSecretFragment } from "../lib/fragment";
import { formatBytes, formatRelative } from "../lib/format";
import { replyLimit } from "../lib/limits";
import { toTopBeforeSwap } from "../lib/scroll";
import { sealSecret, uploadSealedFile, type Phase, type SealedSecret, type SecretContent } from "../lib/secrets";

/**
 * An encrypted reply kept for a manual retry. Requests are one-shot, so a retry must send the
 * very same ciphertext and key material: a fresh encryption would be a different reply.
 */
interface SealedReply {
  content: SecretContent;
  sealed: SealedSecret;
  responseKeyMaterial: Uint8Array;
  /** An earlier POST failed without a clear answer, so it may have arrived. */
  uncertain: boolean;
}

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
  const [sent, setSent] = useState(false);
  const fragment = useSecretFragment(validFragment);
  /** The reply exists on the server but its file upload failed: retry only the upload. */
  const pending = useRef<{ secretId: string; uploadToken: string | null; sealed: SealedSecret } | null>(null);
  const [hasPending, setHasPending] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const link = useMemo(() => decodeRespondFragment(fragment), [fragment]);
  /** null while checking; "missing" = no usable fingerprint in the link; "outdated" = a pre-v2 link. */
  /**
   * null while checking; "missing" = no usable fingerprint; "outdated" = a pre-v2 link; "nokey" =
   * the link lacks the label key; "undecryptable" = the label or note doesn't open with it
   * (incomplete link, or text swapped or added by the server). Only "ok" shows the form.
   */
  const [verified, setVerified] = useState<"ok" | "mismatch" | "missing" | "outdated" | "nokey" | "undecryptable" | null>(null);
  /** Decrypted label; null when it can't be shown. */
  const [label, setLabel] = useState<string | null>(null);
  const reply = useRef<SealedReply | null>(null);
  const upload = useRef<AbortController | null>(null);
  const [cancelling, setCancelling] = useState(false);
  useEffect(() => () => upload.current?.abort(), []);
  const [note, setNote] = useState<string>("");

  useEffect(() => {
    let live = true;
    api.getRequest(id).then(
      (r) => live && setReq(r),
      (e: unknown) => live && setLoadError(e),
    );
    return () => {
      live = false;
    };
  }, [id]);

  // Pin the requester's public key: the server-supplied key must match the fingerprint in the link.
  useEffect(() => {
    if (!req) return;
    if (!link) {
      setVerified(legacyFragment(fragment) ? "outdated" : "missing");
      return;
    }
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
      // Every request link carries the label key; without it nothing the server says can be trusted.
      const lk = link.labelKey;
      if (!lk) {
        if (live) setVerified("nokey");
        return;
      }
      // Both texts must open with the key from the link: a label or note the server swapped in,
      // or added to a label-less request, fails here and no form is shown.
      const open = async (ct: string | undefined) => (ct ? openLabel(ct, lk) : "");
      let texts: [string, string];
      try {
        texts = await Promise.all([open(req.label), open(req.note)]);
      } catch {
        if (live) setVerified("undecryptable");
        return;
      }
      if (!live) return;
      setLabel(texts[0]);
      setNote(texts[1]);
      setVerified("ok");
    })();
    return () => {
      live = false;
    };
  }, [req, link, fragment, id]);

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
      setError(err);
    } finally {
      setBusy(false);
      setProgress(null);
    }
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!req || !content || verified !== "ok" || busy || pending.current) return;
    setBusy(true);
    setError(null);
    try {
      // Reuse the reply encrypted for an earlier, failed attempt with the same content.
      let r = reply.current?.content === content ? reply.current : null;
      if (!r) {
        // HKDF info binds the reply to the request named by the link (the route id).
        const { linkKey, responseKeyMaterial } = await createResponseKey(id, b64uDecode(req.publicKey));
        const sealed = await sealSecret(content, linkKey, undefined, progressFn);
        if (sealed.envelopeBytes > replyLimit(cfg)) {
          throw new UiError("respond.tooBig", { size: formatBytes(sealed.envelopeBytes), max: formatBytes(replyLimit(cfg)) });
        }
        r = { content, sealed, responseKeyMaterial, uncertain: false };
        reply.current = r;
      }
      const { sealed } = r;
      let res: { secretId: string; uploadToken: string | null };
      try {
        res = await api.respondToRequest(id, {
          ciphertext: sealed.ciphertext,
          ephemeralPublicKey: b64uEncode(r.responseKeyMaterial),
          hasFile: sealed.file !== null,
          fileSize: sealed.fileSize,
          // The key version of the fetch that supplied the public key we encrypted to.
          ...(typeof req.keyVersion === "number" ? { keyVersion: req.keyVersion } : {}),
        });
      } catch (err) {
        // No clear answer (including a proxy's 502/504): the reply may have been stored anyway.
        if ((err instanceof ApiError && (err.code === "timeout" || err.code === "network")) || isGatewayFailure(err)) r.uncertain = true;
        throw err;
      }
      reply.current = null;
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
      setError(err);
    } finally {
      setBusy(false);
      setProgress(null);
    }
  };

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
              api.getRequest(id).then(setReq, setLoadError);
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
        <PageHeader title={t("respond.sentTitle")}>{t("respond.sentBody", { from })}</PageHeader>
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

  if (verified === "missing") {
    return (
      <div className="page">
        <PageHeader title={t("respond.title")} />
        <Notice tone="error" title={t("respond.missingTitle")}>
          {t("respond.missingBody")}
        </Notice>
      </div>
    );
  }

  if (verified === "outdated") {
    return (
      <div className="page">
        <PageHeader title={t("respond.title")} />
        <Notice tone="error" title={t("respond.outdatedTitle")}>
          {t("respond.outdatedBody")}
        </Notice>
      </div>
    );
  }

  if (verified === "nokey" || verified === "undecryptable") {
    return (
      <div className="page">
        <PageHeader title={t("respond.title")} />
        <Notice tone="error" title={t("respond.incompleteTitle")}>
          {t(verified === "nokey" ? "respond.labelNoKey" : "respond.labelBroken")} {t("respond.incompleteBody")}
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

  const phaseLabels = { encrypting: t("respond.encrypting"), uploading: t("respond.uploadingFile"), waiting: t("ui.uploadWaiting") };
  const uncertain = reply.current?.uncertain ?? false;
  const uncertainFile = uncertain && reply.current?.sealed.file != null;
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
  const errorNotice = (err: unknown) => (
    <ErrorNotice
      error={err}
      overrides={{
        conflict: uncertainFile
          ? "respond.alreadyAnsweredMaybeYoursFile"
          : uncertain
            ? "respond.alreadyAnsweredMaybeYours"
            : "respond.alreadyAnswered",
        key_changed: "err.keyChanged",
        // Only uploads time out "without progress"; the reply POST keeps the generic text.
        ...(hasPending ? UPLOAD_OVERRIDES : {}),
      }}
      onRetry={hasPending ? undefined : () => formRef.current?.requestSubmit()}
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
          maxEnvelopeBytes={replyLimit(cfg)}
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
            {/* Below the actions, so an error arriving late moves nothing on screen. Sending again
                reuses the same encrypted reply (never a second, different one). */}
            {error != null && errorNotice(error)}
          </>
        )}
      </form>
    </div>
  );
}
