import { useEffect, useId, useRef, useState, type DragEvent } from "react";
import { useConfig } from "../config";
import { useI18n } from "../i18n/react";
import { formatBytes, formatDuration, unitName } from "../lib/format";
import { encryptedFileSize, type SecretContent } from "../lib/secrets";

const CUSTOM_UNITS = [
  { value: 60, unit: "minute" },
  { value: 3600, unit: "hour" },
  { value: 86400, unit: "day" },
] as const;

/** Expiry picker: presets from the server plus an optional custom duration capped at maxExpiry. */
export function ExpiryField({
  label,
  value,
  onChange,
  presets,
}: {
  label: string;
  value: number;
  onChange: (seconds: number) => void;
  presets?: number[];
}) {
  const { limits, policy } = useConfig();
  const { t } = useI18n();
  const id = useId();
  // Exactly what the server's config says (it enforces min_expiry ≥ 1m itself).
  const minExpiry = policy.minExpiry;
  const options = (presets ?? limits.expiries).filter((s) => s <= limits.maxExpiry && s >= minExpiry);
  const forced = policy.forceExpiry;
  const isPreset = options.includes(value);
  const [custom, setCustom] = useState(!isPreset && limits.allowCustomExpiry && !forced);

  // Keep what is shown and what is submitted identical: a value the select can't show (a
  // non-preset default with custom expiry off, or a policy-forced duration) is snapped.
  useEffect(() => {
    if (forced) {
      if (value !== forced) onChange(forced);
      return;
    }
    if (!isPreset && !custom && options.length > 0) {
      const nearest = options.reduce((best, s) => (Math.abs(s - value) < Math.abs(best - value) ? s : best), options[0]!);
      onChange(nearest);
    }
  }, [forced, isPreset, custom, value, options, onChange]);
  const [amount, setAmount] = useState(() => (isPreset ? 2 : Math.max(1, Math.round(value / 3600))));
  // Raw text of the amount box, so it can be cleared and retyped (the clamped number lives in `amount`).
  const [amountText, setAmountText] = useState(() => String(amount));
  const [unit, setUnit] = useState<number>(3600);
  const max = limits.maxExpiry;

  const applyCustom = (a: number, u: number) => {
    const s = Math.min(max, Math.max(minExpiry, Math.round(a) * u));
    onChange(s);
  };

  if (forced) {
    return (
      <div className="field">
        <span className="field-label" id={id}>
          {label}
        </span>
        <p className="fixed-value" aria-labelledby={id}>
          {formatDuration(forced)} <span className="field-hint">{t("fields.setByServer")}</span>
        </p>
      </div>
    );
  }

  return (
    <div className="field">
      <label className="field-label" htmlFor={id}>
        {label}
      </label>
      <select
        id={id}
        value={custom ? "custom" : String(value)}
        onChange={(e) => {
          if (e.target.value === "custom") {
            setCustom(true);
            applyCustom(amount, unit);
          } else {
            setCustom(false);
            onChange(Number(e.target.value));
          }
        }}
      >
        {options.map((s) => (
          <option key={s} value={s}>
            {formatDuration(s)}
          </option>
        ))}
        {limits.allowCustomExpiry && <option value="custom">{t("fields.custom")}</option>}
      </select>
      {custom && limits.allowCustomExpiry && (
        <div className="custom-expiry">
          <input
            type="number"
            min={1}
            inputMode="numeric"
            aria-label={t("fields.customAmount")}
            value={amountText}
            onChange={(e) => {
              setAmountText(e.target.value);
              const a = Math.max(1, Math.round(Number(e.target.value)) || 1);
              setAmount(a);
              applyCustom(a, unit);
            }}
            onBlur={() => setAmountText(String(amount))}
          />
          <select
            aria-label={t("fields.customUnit")}
            value={unit}
            onChange={(e) => {
              const u = Number(e.target.value);
              setUnit(u);
              applyCustom(amount, u);
            }}
          >
            {CUSTOM_UNITS.map((u) => (
              <option key={u.value} value={u.value}>
                {unitName(u.unit)}
              </option>
            ))}
          </select>
          <span className="field-hint">
            {value >= max
              ? t("fields.cappedAt", { duration: formatDuration(max) })
              : value <= minExpiry && minExpiry > 60
                ? t("fields.atLeast", { duration: formatDuration(minExpiry) })
                : t("fields.equals", { duration: formatDuration(value) })}
          </span>
        </div>
      )}
    </div>
  );
}

export function Toggle({
  label,
  hint,
  checked,
  onChange,
  disabled,
}: {
  label: string;
  hint?: string;
  checked: boolean;
  onChange: (v: boolean) => void;
  disabled?: boolean;
}) {
  const id = useId();
  return (
    <div className={`toggle${disabled ? " is-disabled" : ""}`}>
      <input
        id={id}
        type="checkbox"
        role="switch"
        checked={checked}
        disabled={disabled}
        aria-labelledby={`${id}-l`}
        aria-describedby={hint ? `${id}-h` : undefined}
        onChange={(e) => onChange(e.target.checked)}
      />
      <label htmlFor={id}>
        <span className="toggle-label" id={`${id}-l`}>
          {label}
        </span>
        {hint && (
          <span className="field-hint" id={`${id}-h`}>
            {hint}
          </span>
        )}
      </label>
    </div>
  );
}

export function PasswordField({
  label,
  value,
  onChange,
  hint,
  autoFocus,
  autoComplete = "new-password",
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  hint?: string;
  autoFocus?: boolean;
  autoComplete?: string;
}) {
  const id = useId();
  const { t } = useI18n();
  const [show, setShow] = useState(false);
  return (
    <div className="field">
      <label className="field-label" htmlFor={id}>
        {label}
      </label>
      <div className="input-with-action">
        <input
          id={id}
          type={show ? "text" : "password"}
          value={value}
          autoComplete={autoComplete}
          autoFocus={autoFocus}
          spellCheck={false}
          onChange={(e) => onChange(e.target.value)}
        />
        <button type="button" className="btn btn-quiet" onClick={() => setShow((s) => !s)} aria-pressed={show}>
          {show ? t("fields.hide") : t("fields.show")}
        </button>
      </div>
      {hint && <p className="field-hint">{hint}</p>}
    </div>
  );
}

/** Text / file input for a secret. Calls onChange with null while the input is empty or invalid. */
export function SecretInput({
  value,
  onChange,
  allowFiles,
  disabled,
  maxEnvelopeBytes,
  signInMaxBytes,
}: {
  value: SecretContent | null;
  onChange: (c: SecretContent | null) => void;
  allowFiles: boolean;
  disabled?: boolean;
  /** The encrypted-envelope limit that applies (it differs for new secrets and request replies). */
  maxEnvelopeBytes: number;
  /** The larger envelope limit signing in would unlock (null: signing in wouldn't help). */
  signInMaxBytes?: number | null;
}) {
  const { limits } = useConfig();
  const { t } = useI18n();
  const [mode, setMode] = useState<"text" | "file">(value?.kind ?? "text");
  const [text, setText] = useState(value?.kind === "text" ? value.text : "");
  const [file, setFile] = useState<File | null>(value?.kind === "file" ? value.file : null);
  const [note, setNote] = useState(value?.kind === "file" ? (value.note ?? "") : "");
  /** A chosen file over the limit (the message is built at render, so it follows the language). */
  const [fileError, setFileError] = useState<{ name: string; size: number } | null>(null);
  const [dragging, setDragging] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);
  const textId = useId();
  const noteId = useId();

  // Envelope overhead: header + salt + iv + tag + JSON wrapping (~80 bytes) – leave headroom.
  const maxTextBytes = Math.max(0, maxEnvelopeBytes - 256);
  const textBytes = new TextEncoder().encode(text).length;
  const textTooLong = textBytes > maxTextBytes;

  const emitText = (t: string) => {
    setText(t);
    const tooLong = new TextEncoder().encode(t).length > maxTextBytes;
    onChange(t.length > 0 && !tooLong ? { kind: "text", text: t } : null);
  };

  const emitFile = (f: File | null, n: string) => {
    setFile(f);
    setNote(n);
    if (!f) {
      setFileError(null);
      onChange(null);
      return;
    }
    if (encryptedFileSize(f) > limits.maxFileBytes) {
      setFileError({ name: f.name, size: f.size });
      onChange(null);
      return;
    }
    setFileError(null);
    onChange({ kind: "file", file: f, note: n || undefined });
  };

  const switchMode = (m: "text" | "file") => {
    setMode(m);
    if (m === "text") emitText(text);
    else emitFile(file, note);
  };

  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    setDragging(false);
    if (disabled) return;
    const f = e.dataTransfer.files[0];
    if (f) emitFile(f, note);
  };

  return (
    <div className="secret-input">
      {allowFiles && (
        <div className="segmented" role="tablist" aria-label={t("fields.whatToShare")}>
          <button type="button" role="tab" aria-selected={mode === "text"} onClick={() => switchMode("text")} disabled={disabled}>
            {t("fields.tabText")}
          </button>
          <button type="button" role="tab" aria-selected={mode === "file"} onClick={() => switchMode("file")} disabled={disabled}>
            {t("fields.tabFile")}
          </button>
        </div>
      )}

      {mode === "text" ? (
        <div className="field">
          <label htmlFor={textId} className="visually-hidden">
            {t("fields.secret")}
          </label>
          <textarea
            id={textId}
            className="secret-text"
            rows={7}
            placeholder={t("fields.secretPlaceholder")}
            value={text}
            disabled={disabled}
            spellCheck={false}
            autoComplete="off"
            onChange={(e) => emitText(e.target.value)}
            aria-invalid={textTooLong}
          />
          {textTooLong && (
            <p className="field-error" role="alert">
              {t("fields.textTooLong", { size: formatBytes(textBytes), max: formatBytes(maxTextBytes) })}
              {signInMaxBytes != null && " " + t("fields.signInForMore", { max: formatBytes(Math.max(0, signInMaxBytes - 256)) })}
            </p>
          )}
        </div>
      ) : (
        <>
          <div
            className={`dropzone${dragging ? " is-dragging" : ""}${file ? " has-file" : ""}`}
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={onDrop}
          >
            <input
              ref={fileInput}
              type="file"
              className="visually-hidden"
              id={`${noteId}-file`}
              disabled={disabled}
              onChange={(e) => emitFile(e.target.files?.[0] ?? null, note)}
            />
            {file ? (
              <div className="file-chosen">
                <span className="file-name">{file.name}</span>
                <span className="field-hint">{formatBytes(file.size)}</span>
                <button
                  type="button"
                  className="btn btn-quiet"
                  disabled={disabled}
                  onClick={() => {
                    if (fileInput.current) fileInput.current.value = "";
                    emitFile(null, note);
                  }}
                >
                  {t("fields.remove")}
                </button>
              </div>
            ) : (
              <label htmlFor={`${noteId}-file`} className="dropzone-label">
                <span className="dropzone-title">{t("fields.dropTitle")}</span>
                <span className="field-hint">{t("fields.dropHint", { max: formatBytes(limits.maxFileBytes) })}</span>
              </label>
            )}
          </div>
          {fileError && (
            <p className="field-error" role="alert">
              {t("fields.fileTooLarge", { name: fileError.name, size: formatBytes(fileError.size), max: formatBytes(limits.maxFileBytes) })}
            </p>
          )}
          <div className="field">
            <label htmlFor={noteId} className="field-label">
              {t("fields.note")} <span className="optional">{t("fields.noteOptional")}</span>
            </label>
            <input id={noteId} type="text" value={note} disabled={disabled} onChange={(e) => emitFile(file, e.target.value)} />
          </div>
        </>
      )}
    </div>
  );
}
