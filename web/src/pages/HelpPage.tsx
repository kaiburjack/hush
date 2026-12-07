import { Link } from "../lib/router";
import { PageHeader } from "../components/ui";
import { useConfig } from "../config";
import { useI18n } from "../i18n/react";
import { formatBytes, formatDuration } from "../lib/format";

/** Plain-language explanation of how sharing works and what it protects against (DESIGN §4.10). */
export function HelpPage() {
  const cfg = useConfig();
  const { t, tr } = useI18n();
  const { features, limits } = cfg;
  return (
    <div className="page prose">
      <PageHeader title={t("help.title", { app: cfg.appName })}>{t("help.lede")}</PageHeader>

      <section aria-labelledby="h-e2e">
        <h2 id="h-e2e">{t("help.e2eTitle")}</h2>
        <p>{tr("help.e2eBody", { hash: <code>#</code> })}</p>
        <p>{t("help.e2eSees")}</p>
      </section>

      <section aria-labelledby="h-views">
        <h2 id="h-views">{t("help.viewsTitle")}</h2>
        <p>
          {t("help.viewsBody", {
            max: limits.maxExpiry ? t("help.viewsMax", { duration: formatDuration(limits.maxExpiry) }) : "",
          })}
        </p>
      </section>

      <section aria-labelledby="h-password">
        <h2 id="h-password">{t("help.passwordTitle")}</h2>
        <p>{t("help.passwordBody")}</p>
      </section>

      {features.files && (
        <section aria-labelledby="h-files">
          <h2 id="h-files">{t("help.filesTitle")}</h2>
          <p>{t("help.filesBody", { size: formatBytes(limits.maxFileBytes) })}</p>
        </section>
      )}

      {(features.receipts || features.requests || features.restrictedRecipients) && (
        <section aria-labelledby="h-more">
          <h2 id="h-more">{t("help.moreTitle")}</h2>
          <ul>
            {features.receipts && (
              <li>
                {tr("help.receiptsBody", {
                  term: <strong>{t("help.receiptsTerm")}</strong>,
                  link: <Link to="/receipts">{t("help.receiptsLink")}</Link>,
                })}
              </li>
            )}
            {features.requests && <li>{tr("help.requestsBody", { term: <strong>{t("help.requestsTerm")}</strong> })}</li>}
            {features.restrictedRecipients && (
              <li>
                {tr("help.recipientsBody", {
                  term: <strong>{t("help.recipientsTerm")}</strong>,
                  codes: features.emailCodes ? t("help.recipientsCodes") : "",
                })}
              </li>
            )}
          </ul>
        </section>
      )}

      <section aria-labelledby="h-limits">
        <h2 id="h-limits">{t("help.limitsTitle")}</h2>
        <ul>
          <li>{t("help.limitCode")}</li>
          <li>{t("help.limitSize")}</li>
          <li>{t("help.limitLink")}</li>
          <li>{t("help.limitDevice")}</li>
        </ul>
      </section>
    </div>
  );
}
