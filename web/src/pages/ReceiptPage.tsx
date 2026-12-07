import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "../lib/router";
import { ApiError, api, type Receipt } from "../api";
import { ErrorNotice, Notice, PageHeader, Spinner, StableLabel, StatusPill, useConfirmSwap } from "../components/ui";
import { DELETE_OVERRIDES } from "../i18n/errors";
import type { MsgKey } from "../i18n/core";
import { useI18n } from "../i18n/react";
import { formatDateTime, formatRelative } from "../lib/format";
import { forgetFragment, useSecretFragment } from "../lib/fragment";

const TOKEN_RE = /^[A-Za-z0-9_-]{16,256}$/;
const validToken = (raw: string) => TOKEN_RE.test(raw);

const ACCESS_LABEL: Record<string, MsgKey> = {
  oidc: "receipt.accessOidc",
  email_code: "receipt.accessEmailCode",
};

const RECEIPT_STATUSES = ["pending", "viewed", "burned", "expired", "revoked"];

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
        <span className="timeline-label">
          {/* Sized to the longest ending, so the step can change in place (e.g. deleted here). */}
          <StableLabel
            current={ended ? t(END_LABEL[r.status] as "receipt.endBurned") : t("receipt.willExpire")}
            variants={[t("receipt.willExpire"), ...Object.values(END_LABEL).map((k) => t(k as "receipt.endBurned"))]}
          />
        </span>
        {/* Keeps its line when the secret ends (deleted here, after a slow server): nothing moves. */}
        <time dateTime={r.expiresAt} className={ended ? "is-off" : undefined} aria-hidden={ended || undefined}>
          {t("receipt.expiresAt", { date: formatDateTime(r.expiresAt), relative: formatRelative(r.expiresAt) })}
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
  /** Deleted from this page: the confirmation keeps its space (hidden), so the late result moves nothing. */
  const [kept, setKept] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);

  const load = useCallback(() => {
    if (!token) return Promise.resolve();
    // This page's path while it asks (the answer may arrive after the user left).
    const path = window.location.pathname;
    return api.receipt(token).then(
      (r) => {
        setError(null);
        setReceipt(r);
        // Done: the secret is gone for good, so the stored copy of the token has no more use.
        if (r.status === "burned" || r.status === "expired" || r.status === "revoked") forgetFragment(path);
      },
      (e: unknown) => {
        setError(e);
        setReceipt(null);
        if (e instanceof ApiError && e.code === "not_found" && !e.uncoded) forgetFragment(path);
      },
    );
  }, [token]);

  useEffect(() => {
    void load();
  }, [load]);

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
    let settled = true;
    try {
      await api.revokeReceipt(token);
    } catch (e) {
      // 409: it was opened or expired meanwhile. Show the current state instead of an error.
      if (!(e instanceof ApiError && e.code === "conflict")) {
        setActionError(e);
        settled = false;
      }
    }
    if (settled) {
      // The confirmation goes away with the new state; focus moves to the receipt (its status is announced).
      setKept(true);
      heading.current?.focus();
      await load();
      setDeleting(false);
    } else {
      setDeleting(false);
      swap.close();
      void load();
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
            <h2 ref={heading} tabIndex={-1}>
              {receipt.hasFile ? t("receipt.kindFile") : t("receipt.kindSecret")}
            </h2>
            <span role="status">
              <StatusPill status={receipt.status} stableWith={RECEIPT_STATUSES} />
            </span>
          </div>
          <ReceiptTimeline r={receipt} />
          <div className="form-actions">
            <button type="button" className="btn" onClick={load}>
              {t("receipt.refresh")}
            </button>
            {(active || kept) &&
              (swap.confirming || kept ? (
                <div
                  className={active ? "confirm" : "confirm is-off"}
                  role="group"
                  aria-label={t("receipt.confirmGroup")}
                  inert={!active}
                  aria-hidden={active ? undefined : true}
                >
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
      {actionError != null && <ErrorNotice error={actionError} overrides={DELETE_OVERRIDES} />}
    </div>
  );
}
