import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router";
import { ApiError, api, type Receipt } from "../api";
import { ErrorNotice, Notice, PageHeader, RowConfirm, StatusPill } from "../components/ui";
import { useConfig } from "../config";
import { useI18n } from "../i18n/react";
import { formatDateTime, formatRelative } from "../lib/format";
import { RECEIPTS_CHANGED, forgetReceipt, listReceipts, type StoredReceipt } from "../lib/receiptStore";

type Live = Receipt["status"] | "gone" | "unknown";
const FINISHED: Live[] = ["burned", "expired", "revoked", "gone"];

const STATUSES = ["pending", "viewed", "burned", "expired", "revoked", "gone"];

/** Tracking links for secrets created in this browser (DESIGN §4.8). */
export function ReceiptsPage() {
  const cfg = useConfig();
  const { t } = useI18n();
  const [recs, setRecs] = useState<StoredReceipt[]>(listReceipts);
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
    for (const r of recs) {
      if (live[r.secretId] && FINISHED.includes(live[r.secretId]!)) continue;
      api.receipt(r.token).then(
        (res) => active && setLive((l) => ({ ...l, [r.secretId]: res.status })),
        (e: unknown) => {
          if (!active) return;
          const gone = e instanceof ApiError && e.code === "not_found";
          if (!gone) setCheckError(e);
          setLive((l) => ({ ...l, [r.secretId]: gone ? "gone" : "unknown" }));
        },
      );
    }
    return () => {
      active = false;
    };
    // Re-check only when the stored set changes or the user asks (finished ones are skipped).
  }, [recs, round]);

  const recheck = useCallback(() => {
    setCheckError(null);
    setRound((n) => n + 1);
  }, []);

  const finished = recs.filter((r) => FINISHED.includes(live[r.secretId] as Live));
  const anyUnknown = recs.some((r) => live[r.secretId] === "unknown");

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
              const s = live[r.secretId];
              const shared = (when: string) => (r.hasFile ? t("receipts.rowFile", { when }) : t("receipts.rowText", { when }));
              return (
                <li key={r.secretId} className="row" aria-label={shared(formatDateTime(r.createdAt))}>
                  <div className="row-main">
                    <span className="row-title">{shared(formatRelative(r.createdAt))}</span>
                    <span className="field-hint">
                      {r.oneTime ? t("receipts.oneView") : t("receipts.multiView")}
                      {s === "pending" || s === "viewed" ? t("receipts.expires", { when: formatRelative(r.expiresAt) }) : ""}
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
