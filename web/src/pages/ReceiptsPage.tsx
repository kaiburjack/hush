import { useCallback, useEffect, useState } from "react";
import { Link } from "../lib/router";
import { ApiError, api, type Receipt } from "../api";
import { ErrorNotice, Notice, PageHeader, RowConfirm, StatusPill } from "../components/ui";
import { useConfig } from "../config";
import { useI18n } from "../i18n/react";
import { formatDateTime, formatRelative } from "../lib/format";
import { STATUS_CHECK_CONCURRENCY, forEachLimited } from "../lib/pool";
import { RECEIPTS_CHANGED, forgetReceipt, listReceipts, pruneReceipts, receiptLapsed, type StoredReceipt } from "../lib/receiptStore";

type Live = Receipt["status"] | "gone" | "unknown";
const FINISHED: Live[] = ["burned", "expired", "revoked", "gone"];

const STATUSES = ["pending", "viewed", "burned", "expired", "revoked", "gone"];
/** Status lookups in flight at once (the server's rate limit allows short bursts only). */

/** Tracking links for secrets created in this browser (DESIGN §4.8). */
export function ReceiptsPage() {
  const cfg = useConfig();
  const { t } = useI18n();
  // Very old entries are dropped before the first render, so no row ever disappears on screen.
  const [recs, setRecs] = useState<StoredReceipt[]>(() => {
    pruneReceipts();
    return listReceipts();
  });
  const [live, setLive] = useState<Record<string, Live>>({});
  const [cleared, setCleared] = useState<number | null>(null);
  /** The last status lookup that failed for a reason other than "gone" (GETs are already auto-retried). */
  const [checkError, setCheckError] = useState<unknown>(null);
  const [round, setRound] = useState(0);

  useEffect(() => {
    const refresh = () => setRecs(listReceipts());
    window.addEventListener(RECEIPTS_CHANGED, refresh);
    window.addEventListener("storage", refresh);
    return () => {
      window.removeEventListener(RECEIPTS_CHANGED, refresh);
      window.removeEventListener("storage", refresh);
    };
  }, []);

  useEffect(() => {
    let active = true;
    const now = Date.now();
    // Finished ones are known; lapsed ones the server has deleted (shown as "gone" below).
    const todo = recs.filter((r) => !FINISHED.includes(live[r.secretId] as Live) && !receiptLapsed(r, now));
    // A few lookups at a time: a long list must not trip the server's rate limit.
    void forEachLimited(
      todo,
      STATUS_CHECK_CONCURRENCY,
      async (r) => {
        try {
          const res = await api.receipt(r.token);
          if (active) setLive((l) => ({ ...l, [r.secretId]: res.status }));
        } catch (e) {
          if (!active) return;
          const gone = e instanceof ApiError && e.code === "not_found";
          if (!gone) setCheckError(e);
          setLive((l) => ({ ...l, [r.secretId]: gone ? "gone" : "unknown" }));
        }
      },
      () => !active,
    );
    return () => {
      active = false;
    };
    // Re-check only when the stored set changes or the user asks (finished ones are skipped).
  }, [recs, round]);

  const recheck = useCallback(() => {
    setCheckError(null);
    setRound((n) => n + 1);
  }, []);

  const now = Date.now();
  const statusOf = (r: StoredReceipt): Live | undefined => live[r.secretId] ?? (receiptLapsed(r, now) ? "gone" : undefined);
  const finished = recs.filter((r) => FINISHED.includes(statusOf(r) as Live));
  const anyUnknown = recs.some((r) => statusOf(r) === "unknown");

  return (
    <div className="page page-wide">
      <PageHeader title={t("receipts.title")}>{t("receipts.lede")}</PageHeader>
      {!cfg.features.receipts && <Notice tone="info">{t("receipts.disabled")}</Notice>}
      <section className="list-section" aria-labelledby="receipts-h">
        <div className="section-head">
          <h2 id="receipts-h">{t("receipts.heading")}</h2>
          {recs.length > 0 && (
            <div className="section-actions">
              <button
                type="button"
                className="btn btn-small btn-quiet"
                disabled={finished.length === 0}
                onClick={() => {
                  finished.forEach((r) => forgetReceipt(r.secretId));
                  setCleared(finished.length);
                }}
              >
                {t("receipts.clearFinished")}
              </button>
            </div>
          )}
        </div>
        <div className="message-slot" aria-live="polite">
          {cleared !== null && <Notice tone="success">{t("receipts.cleared", { count: cleared })}</Notice>}
        </div>
        {recs.length === 0 ? (
          <div className="empty">
            <p>{t("receipts.empty")}</p>
            {!cfg.features.readOnly && (
              <Link className="btn btn-primary" to="/">
                {t("receipts.share")}
              </Link>
            )}
          </div>
        ) : (
          <ul className="rows">
            {recs.map((r) => {
              const s = statusOf(r);
              const active = s === "pending" || s === "viewed";
              const shared = (when: string) => (r.hasFile ? t("receipts.rowFile", { when }) : t("receipts.rowText", { when }));
              return (
                <li key={r.secretId} className="row" aria-label={shared(formatDateTime(r.createdAt))}>
                  <div className="row-main">
                    <span className="row-title">{shared(formatRelative(r.createdAt))}</span>
                    <span className="field-hint">
                      {r.oneTime ? t("receipts.oneView") : t("receipts.multiView")}
                      {/* Laid out from the start and shown once the status says it still applies,
                          so a status arriving late never rewraps the row. */}
                      <span className={active ? undefined : "is-off"} aria-hidden={active ? undefined : true}>
                        {t("receipts.expires", { when: formatRelative(r.expiresAt) })}
                      </span>
                    </span>
                  </div>
                  <StatusPill status={s ?? null} stableWith={[...STATUSES, "unknown"]} />
                  <div className="row-actions">
                    <Link className="btn btn-small" to={`/receipt#${r.token}`}>
                      {t("receipts.openTracking")}
                    </Link>
                    <RowConfirm
                      label={t("receipts.forget")}
                      confirmLabel={t("receipts.forgetConfirm")}
                      onConfirm={() => forgetReceipt(r.secretId)}
                    />
                  </div>
                </li>
              );
            })}
          </ul>
        )}
        {/* After the list, so it never pushes rows down. */}
        {anyUnknown && checkError != null && (
          <ErrorNotice error={checkError} onRetry={recheck} retryLabel={t("receipts.checkAgain")} />
        )}
      </section>
    </div>
  );
}
