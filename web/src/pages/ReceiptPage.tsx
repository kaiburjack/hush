import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router";
import { ApiError, api, type Receipt } from "../api";
import { ErrorNotice, Notice, PageHeader, Spinner, StableLabel, StatusPill, useConfirmSwap } from "../components/ui";
import type { MsgKey } from "../i18n/core";
import { useI18n } from "../i18n/react";
import { formatDateTime, formatRelative } from "../lib/format";
import { useSecretFragment } from "../lib/fragment";

const TOKEN_RE = /^[A-Za-z0-9_-]{16,256}$/;
const validToken = (raw: string) => TOKEN_RE.test(raw);

const ACCESS_LABEL: Record<string, MsgKey> = {
  oidc: "receipt.accessOidc",
  email_code: "receipt.accessEmailCode",
};

const END_LABEL: Record<string, MsgKey> = {
  burned: "receipt.endBurned",
  expired: "receipt.endExpired",
  revoked: "receipt.endRevoked",
};

export function ReceiptTimeline({ r }: { r: Receipt }) {
  const { t } = useI18n();
  const ended = r.status === "burned" || r.status === "expired" || r.status === "revoked";
  const method = r.accessMethod ? ACCESS_LABEL[r.accessMethod] : undefined;
  return (
    <ol className="timeline">
      <li className="is-done">
        <span className="timeline-label">{t("receipt.created")}</span>
        <time dateTime={r.createdAt}>{formatDateTime(r.createdAt)}</time>
      </li>
      <li className={r.firstViewedAt ? "is-done" : ""}>
        <span className="timeline-label">
          {r.firstViewedAt ? t("receipt.opened", { count: Math.max(1, r.views) }) : t("receipt.notOpened")}
        </span>
        {r.firstViewedAt && <time dateTime={r.firstViewedAt}>{formatDateTime(r.firstViewedAt)}</time>}
        {r.lastViewedAt && r.views > 1 && (
          <span className="field-hint">{t("receipt.lastOpened", { when: formatRelative(r.lastViewedAt) })}</span>
        )}
        {r.viewerEmail && (
          <span className="field-hint break-anywhere">
            {method
              ? t("receipt.byWith", { email: r.viewerEmail, method: t(method as "receipt.accessOidc") })
              : t("receipt.by", { email: r.viewerEmail })}
          </span>
        )}
      </li>
      <li className={ended ? "is-done" : ""}>
        <span className="timeline-label">{ended ? t(END_LABEL[r.status] as "receipt.endBurned") : t("receipt.willExpire")}</span>
        <time dateTime={r.expiresAt}>
          {ended ? "" : t("receipt.expiresAt", { date: formatDateTime(r.expiresAt), relative: formatRelative(r.expiresAt) })}
        </time>
      </li>
    </ol>
  );
}

export function ReceiptPage() {
  const { t } = useI18n();
  const token = useSecretFragment(validToken);
  const [receipt, setReceipt] = useState<Receipt | null>(null);
  /** Load failure: replaces the receipt. */
  const [error, setError] = useState<unknown>(null);
  /** Action failure: shown inline, the receipt stays. */
  const [actionError, setActionError] = useState<unknown>(null);
  const swap = useConfirmSwap();
  const [deleting, setDeleting] = useState(false);

  const load = useCallback(() => {
    if (!token) return;
    api.receipt(token).then(
      (r) => {
        setError(null);
        setReceipt(r);
      },
      (e: unknown) => {
        setError(e);
        setReceipt(null);
      },
    );
  }, [token]);

  useEffect(load, [load]);

  if (!token) {
    return (
      <div className="page">
        <PageHeader title={t("receipt.incompleteTitle")}>{t("receipt.incompleteBody")}</PageHeader>
      </div>
    );
  }

  const revoke = async () => {
    setDeleting(true);
    setActionError(null);
    try {
      await api.revokeReceipt(token);
      swap.close();
    } catch (e) {
      // 409: it was opened or expired meanwhile. Show the current state instead of an error.
      if (!(e instanceof ApiError && e.code === "conflict")) setActionError(e);
      swap.close();
    } finally {
      setDeleting(false);
      load();
    }
  };

  const active = receipt && (receipt.status === "pending" || receipt.status === "viewed");

  return (
    <div className="page">
      <PageHeader title={t("receipt.title")}>{t("receipt.lede")}</PageHeader>
      {error instanceof ApiError && error.code === "not_found" ? (
        <Notice tone="info" title={t("receipt.goneTitle")}>
          {t("receipt.goneBody")}
        </Notice>
      ) : error != null ? (
        <ErrorNotice error={error} onRetry={load} />
      ) : !receipt ? (
        <Spinner label={t("receipt.loading")} />
      ) : (
        <div className="panel">
          <div className="panel-head">
            <h2>{receipt.hasFile ? t("receipt.kindFile") : t("receipt.kindSecret")}</h2>
            <StatusPill status={receipt.status} />
          </div>
          <ReceiptTimeline r={receipt} />
          <div className="form-actions">
            <button type="button" className="btn" onClick={load}>
              {t("receipt.refresh")}
            </button>
            {active &&
              (swap.confirming ? (
                <div className="confirm" role="group" aria-label={t("receipt.confirmGroup")}>
                  <span>{t("receipt.confirmText")}</span>
                  <button ref={swap.confirmRef} type="button" className="btn btn-danger" onClick={revoke} disabled={deleting}>
                    <StableLabel
                      current={deleting ? t("receipt.deleting") : t("receipt.delete")}
                      variants={[t("receipt.delete"), t("receipt.deleting")]}
                    />
                  </button>
                  <button type="button" className="btn btn-quiet" onClick={swap.close}>
                    {t("receipt.keepIt")}
                  </button>
                </div>
              ) : (
                <button ref={swap.triggerRef} type="button" className="btn btn-danger-quiet" onClick={swap.open}>
                  {t("receipt.deleteNow")}
                </button>
              ))}
          </div>
        </div>
      )}
      {(receipt || error != null) && (
        <p>
          <Link className="text-link" to="/">
            {t("receipt.shareAnother")}
          </Link>
        </p>
      )}
      {/* Last on the page, so a failed delete never pushes anything down. Never auto-retried. */}
      {actionError != null && <ErrorNotice error={actionError} />}
    </div>
  );
}
