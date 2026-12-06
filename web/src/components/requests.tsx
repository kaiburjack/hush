import { useEffect, useId, useState, type FormEvent } from "react";
import { ApiError, api } from "../api";
import { b64uDecode } from "../crypto/encoding";
import { openRequestLabel, requestPublicKeyFromPrivate } from "../crypto/request";
import { describeError } from "../i18n/errors";
import { useI18n } from "../i18n/react";
import { useHoldReload } from "../lib/buildWatch";
import { ImportError, exportRequest, parseImport, saveRequest, type StoredRequest } from "../lib/requestStore";
import { CopyButton, Notice, StableLabel } from "./ui";

/** Read-only export of a stored request, for moving it to another browser. */
export function ExportPanel({ rec }: { rec: StoredRequest }) {
  const { t, tr } = useI18n();
  const id = useId();
  const text = exportRequest(rec);
  return (
    <div className="import-box">
      <label htmlFor={id} className="field-label">
        {t("request.exportData")}
      </label>
      <textarea id={id} className="export-box" readOnly rows={4} value={text} onFocus={(e) => e.currentTarget.select()} spellCheck={false} />
      <div className="form-actions">
        <CopyButton text={text} label={t("request.copyExport")} className="btn btn-small" />
      </div>
      <p className="field-hint">{tr("request.exportHint", { import: <em>{t("request.exportHintImport")}</em> })}</p>
    </div>
  );
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

/**
 * Import a request exported from another browser. Checks that both private parts (the P-256 key
 * and the ML-KEM seed) belong to the public key and that the server accepts the manage token before saving.
 */
export function RequestImport({ expectedId, onImported }: { expectedId?: string; onImported?: (rec: StoredRequest) => void }) {
  const { t, lang } = useI18n();
  const id = useId();
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [done, setDone] = useState(false);
  useHoldReload(busy || text !== "");

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setDone(false);
    try {
      const rec = parseImport(text);
      if (expectedId && rec.id !== expectedId) throw new ImportError("request.importOtherRequest");
      let pub: Uint8Array;
      try {
        pub = await requestPublicKeyFromPrivate(b64uDecode(rec.privateKey), b64uDecode(rec.pqSeed));
      } catch {
        throw new ImportError("request.importKeyDamaged");
      }
      if (!sameBytes(pub, b64uDecode(rec.publicKey))) throw new ImportError("request.importMismatch");
      try {
        await api.requestResponse(rec.id, rec.manageToken);
      } catch (err) {
        if (err instanceof ApiError && (err.code === "not_found" || err.code === "forbidden" || err.code === "unauthorized")) {
          throw new ImportError("request.importUnknown");
        }
        throw err;
      }
      if (!saveRequest(rec)) throw new ImportError("request.importStoreFailed");
      setText("");
      setDone(true);
      onImported?.(rec);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="import-box" onSubmit={submit}>
      <label htmlFor={id} className="field-label">
        {t("request.pasteExport")}
      </label>
      <textarea
        id={id}
        className="export-box"
        rows={4}
        value={text}
        onChange={(e) => setText(e.target.value)}
        spellCheck={false}
        autoComplete="off"
          aria-invalid={error != null ? true : undefined}
      />
      <div className="form-actions">
        <button type="submit" className="btn" disabled={busy || text.trim() === ""}>
          <StableLabel current={busy ? t("request.checking") : t("request.import")} variants={[t("request.import"), t("request.checking")]} />
        </button>
      </div>
      {/* After the button, so a message appearing pushes nothing on screen. */}
      {error != null && <Notice tone="error">{describeError(error, {}, lang)}</Notice>}
      {done && !onImported && <Notice tone="success">{t("request.imported")}</Notice>}
    </form>
  );
}

/**
 * Decrypts a request label from the server with the locally stored label key. Falls back to the
 * locally cached plaintext, or a placeholder (in the current language) when this browser doesn't
 * have the key.
 */
export function useRequestLabel(ciphertext: string, rec: StoredRequest | null): string {
  const { t } = useI18n();
  // null: can't be shown here (the placeholder is translated at render, so it follows the language).
  const [label, setLabel] = useState<string | null>(() => (ciphertext === "" ? "" : (rec?.label ?? null)));
  const labelKey = rec?.labelKey ?? null;
  const cached = rec?.label;
  useEffect(() => {
    if (ciphertext === "") {
      setLabel("");
      return;
    }
    if (!labelKey) {
      setLabel(cached || null);
      return;
    }
    let live = true;
    openRequestLabel(ciphertext, b64uDecode(labelKey)).then(
      (l) => live && setLabel(l),
      () => live && setLabel(cached || null),
    );
    return () => {
      live = false;
    };
  }, [ciphertext, labelKey, cached]);
  return label ?? t("request.encryptedLabel");
}
