import { useMemo } from "react";
import { useParams } from "../lib/router";
import { SecretOpener } from "../components/SecretOpener";
import { PageHeader, NeedsCrypto } from "../components/ui";
import type { Bytes } from "../crypto/encoding";
import { useI18n } from "../i18n/react";
import { forgetFragment, keyFromFragment, useSecretFragment } from "../lib/fragment";

const keyFromHash = (hash: string): Bytes | null => keyFromFragment(hash.replace(/^#/, ""));

/** Only a well-formed key may replace a stored one (a stray "#main" must not destroy it). */
const validKey = (raw: string) => keyFromHash(raw) !== null;

/** Encrypts or decrypts: nothing happens on a page without WebCrypto (H4). */
export function OpenPage() {
  return (
    <NeedsCrypto>
      <OpenPageBody />
    </NeedsCrypto>
  );
}

function OpenPageBody() {
  const { id = "" } = useParams();
  const { t } = useI18n();
  const hash = useSecretFragment(validKey);
  const linkKey = useMemo(() => keyFromHash(hash), [hash]);
  const malformedHash = hash.length > 0 && !linkKey;
  // This page's own path, captured while it is shown: an open can finish after the user left.
  const path = window.location.pathname;

  return (
    <div className="page">
      <PageHeader title={t("openPage.title")}>{t("openPage.lede")}</PageHeader>
      {malformedHash && (
        <p className="field-error" role="alert">
          {t("openPage.badKey")}
        </p>
      )}
      {/* The stored copy of the key goes once it can't open anything any more (one-time secret
          handed out, or gone); what this tab holds in memory is enough to come back to it. */}
      <SecretOpener key={id} secretId={id} linkKey={linkKey} onKeySpent={() => forgetFragment(path)} />
    </div>
  );
}
