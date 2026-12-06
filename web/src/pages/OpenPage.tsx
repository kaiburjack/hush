import { useMemo } from "react";
import { useParams } from "react-router";
import { SecretOpener } from "../components/SecretOpener";
import { PageHeader, NeedsCrypto } from "../components/ui";
import type { Bytes } from "../crypto/encoding";
import { useI18n } from "../i18n/react";
import { keyFromFragment, useSecretFragment } from "../lib/fragment";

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

  return (
    <div className="page">
      <PageHeader title={t("openPage.title")}>{t("openPage.lede")}</PageHeader>
      {malformedHash && (
        <p className="field-error" role="alert">
          {t("openPage.badKey")}
        </p>
      )}
      <SecretOpener key={id} secretId={id} linkKey={linkKey} />
    </div>
  );
}
