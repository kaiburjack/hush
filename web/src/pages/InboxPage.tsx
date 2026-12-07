import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useParams } from "../lib/router";
import { api, type RequestResponseInfo } from "../api";
import { SecretOpener } from "../components/SecretOpener";
import { RequestImport } from "../components/requests";
import { ErrorNotice, Notice, PageHeader, Spinner, StableLabel, StatusPill, useConfirmSwap, NeedsCrypto } from "../components/ui";
import { DELETE_OVERRIDES } from "../i18n/errors";
import { b64uDecode, type Bytes } from "../crypto/encoding";
import { useI18n } from "../i18n/react";
import { parseResponseKeyMaterial, recoverResponseKey, verifyReplyMac } from "../crypto/request";
import type { Payload } from "../crypto/envelope";
import { formatDateTime } from "../lib/format";
import { isGoneAnswer as isGone, setStatus, waitingForReply } from "../lib/requestStatus";
import { REQUESTS_CHANGED, hasLegacyRequest, loadRequest, updateRequest, type StoredRequest } from "../lib/requestStore";

/** Same keys and token: nothing that matters to this page changed (e.g. only "collected" was set). */
const sameKeys = (a: StoredRequest | null, b: StoredRequest | null) =>
  a === b ||
  (a !== null &&
    b !== null &&
    a.id === b.id &&
    a.privateKey === b.privateKey &&
    a.pqSeed === b.pqSeed &&
    a.publicKey === b.publicKey &&
    a.manageToken === b.manageToken);

const POLL_MS = 15_000;

/** Encrypts or decrypts: nothing happens on a page without WebCrypto (H4). */
export function InboxPage() {
  return (
    <NeedsCrypto>
      <InboxPageBody />
    </NeedsCrypto>
  );
}

function InboxPageBody() {
  const { id = "" } = useParams();
  const { t, tr } = useI18n();
  // The private key lives only in this browser's localStorage (DESIGN §1.4), never in the URL.
  const [creds, setCreds] = useState(() => loadRequest(id));
  const [info, setInfo] = useState<RequestResponseInfo | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [linkKey, setLinkKey] = useState<Bytes | null>(null);
  /** The reply's key material that linkKey was recovered from (its MAC covers it). */
  const [material, setMaterial] = useState<Bytes | null>(null);
  /** "broken": the server's reply key material is malformed; "stored": our key can't use it. */
  const [keyError, setKeyError] = useState<"broken" | "stored" | null>(null);
  // Read the stored keys again when they may have changed: another request ID, an import or a key
  // replacement in this tab or another one. New keys start the reply key over. A record removed
  // meanwhile (forgotten in another tab) keeps this page as it is: nothing on screen is destroyed.
  const credsNow = useRef(creds);
  credsNow.current = creds;
  useEffect(() => {
    const reload = () => {
      const cur = credsNow.current;
      const next = loadRequest(id);
      if ((next === null && cur?.id === id) || sameKeys(cur, next)) return;
      credsNow.current = next;
      setCreds(next);
      setKeyError(null);
      setLinkKey(null);
    };
    reload();
    window.addEventListener(REQUESTS_CHANGED, reload);
    window.addEventListener("storage", reload);
    return () => {
      window.removeEventListener(REQUESTS_CHANGED, reload);
      window.removeEventListener("storage", reload);
    };
  }, [id]);
  const cancelSwap = useConfirmSwap();
  const [cancelling, setCancelling] = useState(false);

  const refresh = useCallback(() => {
    if (!creds) return;
    api.requestResponse(id, creds.manageToken).then(
      (r) => {
        setError(null);
        setInfo(r);
        setStatus(id, r.status);
      },
      (e: unknown) => {
        setError(e);
        if (isGone(e)) {
          // Terminal: stop polling (the interval depends on info.status).
          setInfo(null);
          setStatus(id, "gone");
        }
      },
    );
  }, [id, creds]);

  useEffect(refresh, [refresh]);

  // Poll while waiting for a reply or its file (never after the request is gone).
  const gone = isGone(error);
  useEffect(() => {
    if (!waitingForReply(info?.status) || gone) return;
    const t = window.setInterval(refresh, POLL_MS);
    return () => window.clearInterval(t);
  }, [info?.status, gone, refresh]);

  useEffect(() => {
    if (!creds || !info?.ephemeralPublicKey || linkKey) return;
    // Nothing from the server may crash the page (L12): a malformed key gets its own message.
    let material: Bytes;
    try {
      material = b64uDecode(info.ephemeralPublicKey);
      parseResponseKeyMaterial(material);
    } catch {
      setKeyError("broken");
      return;
    }
    let live = true;
    (async () => recoverResponseKey(id, b64uDecode(creds.privateKey), b64uDecode(creds.pqSeed), material))().then(
      (k) => {
        if (!live) return;
        setMaterial(material);
        setLinkKey(k);
      },
      () => live && setKeyError("stored"),
    );
    return () => {
      live = false;
    };
  }, [id, creds, info?.ephemeralPublicKey, linkKey]);

  if (!creds && hasLegacyRequest(id)) {
    return (
      <div className="page">
        <PageHeader title={t("inbox.legacyTitle")}>{t("inbox.legacyBody")}</PageHeader>
      </div>
    );
  }

  if (!creds) {
    return (
      <div className="page">
        <PageHeader title={t("inbox.missingTitle")}>{t("inbox.missingBody")}</PageHeader>
        <RequestImport expectedId={id} onImported={setCreds} />
      </div>
    );
  }

  const cancel = async () => {
    if (cancelling) return;
    setCancelling(true);
    try {
      await api.cancelRequest(id, creds.manageToken);
      updateRequest(id, { cancelled: true });
      cancelSwap.close();
      refresh();
    } catch (e) {
      setError(e);
    } finally {
      setCancelling(false);
    }
  };

  // A spinner is showing: the status, or the reply's key, is still on its way.
  const loading =
    !gone &&
    error == null &&
    (!info || (info.status === "fulfilled" && !!info.secretId && !keyError && !(linkKey && material)));

  return (
    <div className="page">
      <PageHeader title={t("inbox.title")}>
        {creds.label ? tr("inbox.ledeLabel", { label: creds.label }) : null}
        {t("inbox.lede")}
      </PageHeader>

      {gone ? (
        <Notice tone="info" title={t("inbox.goneTitle")}>
          {t("inbox.goneBody")}
        </Notice>
      ) : error != null ? (
        // Re-reading the status is a GET: safe to retry by hand.
        // Only the revoke can end without a clear outcome (reads never do).
        // A 404/403 reaching here came without the server's own code (a proxy's answer, see
        // isGone): it says nothing about the request, so checking again is offered too.
        <ErrorNotice error={error} onRetry={refresh} overrides={DELETE_OVERRIDES} retryOn={["not_found", "forbidden"]} />
      ) : !info ? (
        <Spinner label={t("inbox.checking")} />
      ) : info.status === "open" ? (
        <div className="panel">
          <div className="panel-head">
            <h2>{t("inbox.noReply")}</h2>
            <StatusPill status="open" />
          </div>
          <p>{t("inbox.autoCheck")}</p>
          <div className="form-actions">
            <button type="button" className="btn" onClick={refresh}>
              {t("inbox.checkNow")}
            </button>
            {cancelSwap.confirming ? (
              <div className="confirm" role="group" aria-label={t("inbox.confirmCancel")}>
                <span>{t("inbox.cancelQuestion")}</span>
                <button ref={cancelSwap.confirmRef} type="button" className="btn btn-danger" onClick={cancel} disabled={cancelling}>
                  <StableLabel
                    current={cancelling ? t("inbox.cancelling") : t("inbox.cancelRequest")}
                    variants={[t("inbox.cancelRequest"), t("inbox.cancelling")]}
                  />
                </button>
                <button type="button" className="btn btn-quiet" onClick={cancelSwap.close}>
                  {t("inbox.keepIt")}
                </button>
              </div>
            ) : (
              <button ref={cancelSwap.triggerRef} type="button" className="btn btn-danger-quiet" onClick={cancelSwap.open}>
                {t("inbox.cancelRequest")}
              </button>
            )}
          </div>
        </div>
      ) : info.status === "fulfilling" ? (
        // A reply arrived, but its file is still uploading: opening it now would answer not_ready.
        <div className="panel">
          <div className="panel-head">
            <h2>{t("inbox.uploadingTitle")}</h2>
            <StatusPill status="fulfilling" />
          </div>
          <p>{t("inbox.uploadingBody")}</p>
          <div className="form-actions">
            <button type="button" className="btn" onClick={refresh}>
              {t("inbox.checkNow")}
            </button>
          </div>
        </div>
      ) : info.status === "fulfilled" && info.secretId ? (
        <>
          {info.fulfilledAt && <p className="field-hint">{t("inbox.replied", { date: formatDateTime(info.fulfilledAt) })}</p>}
          {keyError ? (
            <Notice tone="error">{keyError === "broken" ? t("inbox.keyBroken") : t("inbox.keyError")}</Notice>
          ) : linkKey && material ? (
            <SecretOpener
              secretId={info.secretId}
              linkKey={linkKey}
              subject="reply"
              onOpened={() => updateRequest(id, { collected: true })}
              // Only someone holding the whole link can have made the reply (§1.4): its MAC is
              // under a key from the link's label key, over this request and its key material.
              verifyReply={(payload: Payload) =>
                verifyReplyMac(b64uDecode(creds.labelKey), id, material, payload.replyMac)
              }
            />
          ) : (
            <Spinner label={t("inbox.preparingKey")} />
          )}
        </>
      ) : (
        <Notice tone="info" title={info.status === "cancelled" ? t("inbox.cancelledTitle") : t("inbox.expiredTitle")}>
          {info.status === "cancelled" ? t("inbox.cancelledBody") : t("inbox.expiredBody")}
        </Notice>
      )}

      {/* Only once the status is shown: below a spinner, it would move down when the answer
          (or the key) replaces the spinner. Appearing below moves nothing. */}
      {!loading && (
        <p>
          <Link className="text-link" to="/request">
            {t("inbox.newRequest")}
          </Link>
        </p>
      )}
    </div>
  );
}
