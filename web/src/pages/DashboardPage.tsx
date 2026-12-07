import { useCallback, useEffect, useState } from "react";
import { Link } from "../lib/router";
import { api, type MyRequest, type Receipt } from "../api";
import { useRequestLabel } from "../components/requests";
import { ErrorNotice, PageHeader, RowConfirm, SignInPrompt, Spinner, StatusPill } from "../components/ui";
import { DELETE_OVERRIDES } from "../i18n/errors";
import type { ReactNode } from "react";
import { useConfig } from "../config";
import { useI18n } from "../i18n/react";
import { formatDateTime, formatRelative } from "../lib/format";
import { forgetRequest, loadRequest, updateRequest } from "../lib/requestStore";

export function DashboardPage() {
  const cfg = useConfig();
  const { t } = useI18n();
  const [secrets, setSecrets] = useState<Receipt[] | null>(null);
  const [requests, setRequests] = useState<MyRequest[] | null>(null);
  /** Loading failures, per list: they replace that list's spinner. */
  const [secretsError, setSecretsError] = useState<unknown>(null);
  const [requestsError, setRequestsError] = useState<unknown>(null);
  /** A failed delete/cancel: shown above the lists, which stay visible. */
  const [actionError, setActionError] = useState<unknown>(null);

  const load = useCallback(() => {
    api.mySecrets().then(
      (r) => {
        setSecretsError(null);
        setSecrets(r.items);
      },
      setSecretsError,
    );
    if (cfg.features.requests)
      api.myRequests().then(
        (r) => {
          setRequestsError(null);
          setRequests(r.items);
        },
        setRequestsError,
      );
  }, [cfg.features.requests]);

  useEffect(() => {
    if (cfg.user) load();
  }, [cfg.user, load]);

  if (!cfg.user) {
    return (
      <div className="page">
        <PageHeader title={t("dashboard.title")} />
        {cfg.auth.enabled ? <SignInPrompt what="dashboard" /> : <p>{t("dashboard.noAccounts")}</p>}
      </div>
    );
  }

  const act = async (fn: () => Promise<void>) => {
    setActionError(null);
    try {
      await fn();
    } catch (e) {
      setActionError(e);
    }
    load();
  };

  // GETs are retried automatically in api.ts; the button is the manual retry after that.
  const listState = (items: unknown[] | null, err: unknown, loadingLabel: string): ReactNode =>
    items === null ? err != null ? <ErrorNotice error={err} onRetry={load} /> : <Spinner label={loadingLabel} /> : null;

  // Both lists appear together, so the first never pushes the second down after it loaded.
  const loading = (secrets === null && secretsError == null) || (cfg.features.requests && requests === null && requestsError == null);
  if (loading) {
    return (
      <div className="page page-wide">
        <PageHeader title={t("dashboard.title")}>{t("dashboard.lede", { email: cfg.user.email })}</PageHeader>
        <Spinner label={t("dashboard.loading")} />
      </div>
    );
  }

  return (
    <div className="page page-wide">
      <PageHeader title={t("dashboard.title")}>{t("dashboard.lede", { email: cfg.user.email })}</PageHeader>

      <section className="list-section" aria-labelledby="secrets-h">
        <div className="section-head">
          <h2 id="secrets-h">{t("dashboard.secrets")}</h2>
          <button type="button" className="btn btn-small btn-quiet" onClick={load}>
            {t("dashboard.refresh")}
          </button>
        </div>
        {!secrets ? (
          listState(secrets, secretsError, t("dashboard.loadingSecrets"))
        ) : secrets.length === 0 ? (
          <div className="empty">
            <p>{t("dashboard.noSecrets")}</p>
            {!cfg.features.readOnly && (
              <Link className="btn btn-primary" to="/">
                {t("dashboard.share")}
              </Link>
            )}
          </div>
        ) : (
          <ul className="rows">
            {secrets.map((s) => {
              const active = s.status === "pending" || s.status === "viewed";
              return (
                <li key={s.id ?? s.secretId} className="row">
                  <div className="row-main">
                    <span className="row-title">
                      {s.hasFile
                        ? t("dashboard.rowFile", { when: formatRelative(s.createdAt) })
                        : t("dashboard.rowText", { when: formatRelative(s.createdAt) })}
                    </span>
                    <span className="field-hint">
                      {s.oneTime ? t("dashboard.oneView") : t("dashboard.views", { count: s.views })}
                      {s.firstViewedAt ? t("dashboard.firstOpened", { date: formatDateTime(s.firstViewedAt) }) : ""}
                      {active ? t("dashboard.expires", { when: formatRelative(s.expiresAt) }) : ""}
                    </span>
                  </div>
                  <StatusPill status={s.status} />
                  <div className="row-actions">
                    {active && (
                      <RowConfirm label={t("dashboard.delete")} confirmLabel={t("dashboard.deleteNow")} onConfirm={() => act(() => api.revokeMySecret(s.secretId))} />
                    )}
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </section>

      {cfg.features.requests && (
        <section className="list-section" aria-labelledby="requests-h">
          <div className="section-head">
            <h2 id="requests-h">{t("dashboard.requests")}</h2>
          </div>
          {!requests ? (
            listState(requests, requestsError, t("dashboard.loadingRequests"))
          ) : requests.length === 0 ? (
            <div className="empty">
              <p>{t("dashboard.noRequests")}</p>
              {!cfg.features.readOnly && (
                <Link className="btn" to="/request">
                  {t("dashboard.requestSecret")}
                </Link>
              )}
            </div>
          ) : (
            <ul className="rows">
              {requests.map((r) => (
                <MyRequestRow key={r.id} r={r} act={act} reload={load} />
              ))}
            </ul>
          )}
        </section>
      )}
      {/* A failed delete/cancel: last on the page, so the lists never move. Never auto-retried. */}
      {actionError != null && <ErrorNotice error={actionError} overrides={DELETE_OVERRIDES} />}
    </div>
  );
}

function MyRequestRow({ r, act, reload }: { r: MyRequest; act: (fn: () => Promise<void>) => Promise<void>; reload: () => void }) {
  const { t } = useI18n();
  const stored = loadRequest(r.id);
  const label = useRequestLabel(r.label, stored);
  return (
    <li className="row">
      <div className="row-main">
        <span className="row-title">{label || t("dashboard.untitled")}</span>
        <span className="field-hint">
          {r.fulfilledAt
            ? t("dashboard.answered", { date: formatDateTime(r.fulfilledAt) })
            : r.status === "open"
              ? t("dashboard.openUntil", { date: formatDateTime(r.expiresAt) })
              : t("dashboard.created", { date: formatDateTime(r.createdAt) })}
          {!stored && t("dashboard.noKey")}
        </span>
      </div>
      <StatusPill status={r.status} />
      <div className="row-actions">
        {stored && (r.status === "fulfilled" || r.status === "fulfilling" || r.status === "open") && (
          <Link className="btn btn-small" to={`/inbox/${encodeURIComponent(r.id)}`}>
            {t("dashboard.openInbox")}
          </Link>
        )}
        {r.status === "open" && (
          <RowConfirm
            label={t("dashboard.cancel")}
            confirmLabel={t("dashboard.cancelRequest")}
            onConfirm={() =>
              act(async () => {
                await api.cancelMyRequest(r.id);
                updateRequest(r.id, { cancelled: true });
              })
            } />
        )}
        {stored && r.status === "fulfilled" && !stored.collected ? (
          // A reply is waiting and this key is the only way to read it: forget only when confirmed.
          <RowConfirm
            label={t("dashboard.forgetKey")}
            confirmLabel={t("dashboard.forgetUnread")}
            onConfirm={() => {
              forgetRequest(r.id);
              reload();
            }}
          />
        ) : stored && r.status !== "open" && r.status !== "fulfilling" && (
          <button
            type="button"
            className="btn btn-small btn-quiet"
            onClick={() => {
              forgetRequest(r.id);
              reload();
            }}
          >
            {t("dashboard.forgetKey")}
          </button>
        )}
      </div>
    </li>
  );
}
