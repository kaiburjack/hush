import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState, type DragEvent, type KeyboardEvent, type Ref } from "react";
import { useConfig } from "../config";
import { useI18n } from "../i18n/react";
import { formatBytes, formatDuration, unitName } from "../lib/format";
import { maxTextBytes, sealedTextBytes } from "../lib/limits";
import { encryptedFileSize, type SecretContent } from "../lib/secrets";
import { GeneratorControls, type GeneratorState } from "./generator";

const CUSTOM_UNITS = [
  { value: 60, unit: "minute" },
  { value: 3600, unit: "hour" },
  { value: 86400, unit: "day" },
] as const;

/** Seconds as an amount of the largest custom unit that divides them (minutes, rounded, otherwise). */
export function customParts(seconds: number): { amount: number; unit: number } {
  for (const u of [...CUSTOM_UNITS].reverse()) {
    if (seconds >= u.value && seconds % u.value === 0) return { amount: seconds / u.value, unit: u.value };
  }
  return { amount: Math.max(1, Math.round(seconds / 60)), unit: 60 };
}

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
  // A custom value starts as shown in the largest unit that divides it (1800 s = 30 minutes, not
  // "1 hours"), so the amount and unit say exactly what is submitted. Presets start at 2 hours.
  const [initial] = useState(() => (isPreset ? { amount: 2, unit: 3600 } : customParts(value)));
  const [amount, setAmount] = useState(initial.amount);
  // Raw text of the amount box, so it can be cleared and retyped (the clamped number lives in `amount`).
  const [amountText, setAmountText] = useState(() => String(initial.amount));
  const [unit, setUnit] = useState<number>(initial.unit);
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
  inputRef,
  generator,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  hint?: string;
  autoFocus?: boolean;
  autoComplete?: string;
  inputRef?: Ref<HTMLInputElement>;
  /** Offers "Generate" (the link password): a generated value is shown, since it must be passed on. */
  generator?: GeneratorState;
}) {
  const id = useId();
  const { t } = useI18n();
  const [show, setShow] = useState(false);
  const input = useRef<HTMLInputElement | null>(null);
  const setInput = useCallback(
    (el: HTMLInputElement | null) => {
      input.current = el;
      if (typeof inputRef === "function") inputRef(el);
      else if (inputRef) (inputRef as { current: HTMLInputElement | null }).current = el;
    },
    [inputRef],
  );
  // Focused when it appears (React's autoFocus): Preact only renders the autofocus attribute,
  // which browsers apply during page load, not to a field shown later.
  useLayoutEffect(() => {
    if (autoFocus) input.current?.focus();
  }, []);
  return (
    <div className="field">
      <label className="field-label" htmlFor={id}>
        {label}
      </label>
      <div className="input-with-action">
        <input
          id={id}
          ref={setInput}
          type={show ? "text" : "password"}
          value={value}
          autoComplete={autoComplete}
          spellCheck={false}
          onChange={(e) => onChange(e.target.value)}
        />
        <button type="button" className="btn btn-quiet" onClick={() => setShow((s) => !s)} aria-pressed={show}>
          {show ? t("fields.hide") : t("fields.show")}
        </button>
      </div>
      {generator && (
        <GeneratorControls
          state={generator}
          target="linkPassword"
          value={value}
          onFill={(v) => {
            onChange(v);
            setShow(true);
          }}
        />
      )}
      {hint && <p className="field-hint">{hint}</p>}
    </div>
  );
}

type Mode = "text" | "file";
const MODES: readonly Mode[] = ["text", "file"];

/** Text / file input for a secret. Calls onChange with null while the input is empty or invalid. */
export function SecretInput({
  value,
  onChange,
  allowFiles,
  disabled,
  maxEnvelopeBytes,
  signInMaxBytes,
  generator,
}: {
  value: SecretContent | null;
  onChange: (c: SecretContent | null) => void;
  allowFiles: boolean;
  disabled?: boolean;
  /** Offers "Generate password" for the text (the create page, with ui.passwordGenerator). */
  generator?: GeneratorState;
  /** The encrypted-envelope limit that applies (it differs for new secrets and request replies). */
  maxEnvelopeBytes: number;
  /** The larger envelope limit signing in would unlock (null: signing in wouldn't help). */
  signInMaxBytes?: number | null;
}) {
  const { limits } = useConfig();
  const { t } = useI18n();
  const [mode, setMode] = useState<Mode>(value?.kind ?? "text");
  const [text, setText] = useState(value?.kind === "text" ? value.text : "");
  const [file, setFile] = useState<File | null>(value?.kind === "file" ? value.file : null);
  const [note, setNote] = useState(value?.kind === "file" ? (value.note ?? "") : "");
  /** A chosen file over the limit (the message is built at render, so it follows the language). */
  const [fileError, setFileError] = useState<{ name: string; size: number } | null>(null);
  const [dragging, setDragging] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);
  const textId = useId();
  const noteId = useId();
  const tabsId = useId();
  const tabRefs = useRef<Partial<Record<Mode, HTMLButtonElement | null>>>({});

  // Measured exactly as sealed (JSON escapes count), so the form and the server agree on the limit.
  const maxBytes = maxTextBytes(maxEnvelopeBytes);
  const textBytes = sealedTextBytes(text);
  const textTooLong = textBytes > maxBytes;

  const emitText = (t: string) => {
    setText(t);
    const tooLong = sealedTextBytes(t) > maxBytes;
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

  const switchMode = (m: Mode) => {
    setMode(m);
    if (m === "text") emitText(text);
    else emitFile(file, note);
  };

  /** Arrow keys, Home and End move between the tabs and select them (automatic activation). */
  const onTabKey = (e: KeyboardEvent<HTMLDivElement>) => {
    const i = MODES.indexOf(mode);
    const next =
      e.key === "ArrowRight" || e.key === "ArrowDown"
        ? MODES[(i + 1) % MODES.length]
        : e.key === "ArrowLeft" || e.key === "ArrowUp"
          ? MODES[(i + MODES.length - 1) % MODES.length]
          : e.key === "Home"
            ? MODES[0]
            : e.key === "End"
              ? MODES[MODES.length - 1]
              : undefined;
    if (!next || disabled) return;
    e.preventDefault();
    if (next !== mode) switchMode(next);
    tabRefs.current[next]?.focus();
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
        <div className="segmented" role="tablist" aria-label={t("fields.whatToShare")} onKeyDown={onTabKey}>
          {MODES.map((m) => (
            <button
              key={m}
              ref={(el) => {
                tabRefs.current[m] = el;
              }}
              type="button"
              role="tab"
              id={`${tabsId}-${m}`}
              aria-selected={mode === m}
              aria-controls={`${tabsId}-panel`}
              // Roving tabindex (WAI-ARIA tabs): Tab reaches the selected tab, arrows move between them.
              tabIndex={mode === m ? 0 : -1}
              onClick={() => switchMode(m)}
              disabled={disabled}
            >
              {m === "text" ? t("fields.tabText") : t("fields.tabFile")}
            </button>
          ))}
        </div>
      )}

      <div
        className="secret-input-panel"
        {...(allowFiles ? { role: "tabpanel", id: `${tabsId}-panel`, "aria-labelledby": `${tabsId}-${mode}` } : {})}
      >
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
                {t("fields.textTooLong", { size: formatBytes(textBytes), max: formatBytes(maxBytes) })}
                {signInMaxBytes != null && " " + t("fields.signInForMore", { max: formatBytes(maxTextBytes(signInMaxBytes)) })}
              </p>
            )}
            {generator && <GeneratorControls state={generator} target="secret" value={text} onFill={emitText} disabled={disabled} />}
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
    </div>
  );
}
