import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router";
import { ApiError, api, type RequestResponseInfo } from "../api";
import { SecretOpener } from "../components/SecretOpener";
import { RequestImport } from "../components/requests";
import { ErrorNotice, Notice, PageHeader, Spinner, StableLabel, StatusPill, useConfirmSwap, NeedsCrypto } from "../components/ui";
import { b64uDecode, type Bytes } from "../crypto/encoding";
import { useI18n } from "../i18n/react";
import { parseResponseKeyMaterial, recoverResponseKey } from "../crypto/request";
import { formatDateTime } from "../lib/format";
import { setStatus, waitingForReply } from "../lib/requestStatus";
import { hasLegacyRequest, loadRequest, updateRequest } from "../lib/requestStore";

const isGone = (e: unknown) =>
  e instanceof ApiError && (e.code === "not_found" || e.code === "forbidden" || e.code === "unauthorized");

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
  useEffect(() => setCreds(loadRequest(id)), [id]);

  const [info, setInfo] = useState<RequestResponseInfo | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [linkKey, setLinkKey] = useState<Bytes | null>(null);
  /** "broken": the server's reply key material is malformed; "stored": our key can't use it. */
  const [keyError, setKeyError] = useState<"broken" | "stored" | null>(null);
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
      (k) => live && setLinkKey(k),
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
        <ErrorNotice error={error} onRetry={refresh} />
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
          ) : linkKey ? (
            <SecretOpener
              secretId={info.secretId}
              linkKey={linkKey}
              subject="reply"
              onOpened={() => updateRequest(id, { collected: true })}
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

      <p>
        <Link className="text-link" to="/request">
          {t("inbox.newRequest")}
        </Link>
      </p>
    </div>
  );
}
