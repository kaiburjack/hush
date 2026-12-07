/**
 * "Generate password" for the secret text and the link password (DESIGN §4.13, `ui.password_generator`).
 *
 * Layout never moves on its own: the action row and the in-page "replace your text?" question
 * share one grid cell; the status line under it (strength, a problem with the options, the word
 * list loading or failing) is sized to the longest text it can show; the Copy button keeps its
 * space while it is hidden; the options for characters and for passphrases share one cell. Only
 * the user's own click on "Options" opens the panel below. Focus stays where it is when a value
 * is generated; a polite live region says what happened.
 */
import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState, type KeyboardEvent } from "react";
import { useI18n } from "../i18n/react";
import {
  LOOKALIKES,
  MAX_LENGTH,
  MAX_WORDS,
  MIN_LENGTH,
  MIN_WORDS,
  SYMBOLS,
  displayBits,
  entropyBits,
  generate,
  loadOptions,
  saveOptions,
  validate,
  type GenOptions,
  type Kind,
} from "../lib/passgen";
import { loadWordlist } from "../lib/wordlist";
import { Toggle } from "./fields";
import { CopyButton, useConfirmSwap } from "./ui";

export interface GeneratorState {
  options: GenOptions;
  setOptions: (o: GenOptions) => void;
}

/** The generator's options, remembered in this browser (valid ones only; never a generated value). */
export function useGeneratorOptions(): GeneratorState {
  const [options, set] = useState<GenOptions>(loadOptions);
  const setOptions = useCallback((o: GenOptions) => {
    set(o);
    if (validate(o) === null) saveOptions(o);
  }, []);
  return { options, setOptions };
}

/** Makes a value with the current options (loading the word list first for a passphrase). */
async function generateWith(o: GenOptions): Promise<string> {
  return generate(o, o.kind === "passphrase" ? await loadWordlist() : null);
}

type Target = "secret" | "linkPassword";

const TEXTS: Record<
  Target,
  {
    generate: "gen.generate" | "gen.generateLinkPassword";
    copy: "gen.copySecret" | "gen.copyPassword";
    question: "gen.replaceQuestion" | "gen.replacePasswordQuestion";
    announce: "gen.announceSecret" | "gen.announceLinkPassword";
  }
> = {
  secret: { generate: "gen.generate", copy: "gen.copySecret", question: "gen.replaceQuestion", announce: "gen.announceSecret" },
  linkPassword: {
    generate: "gen.generateLinkPassword",
    copy: "gen.copyPassword",
    question: "gen.replacePasswordQuestion",
    announce: "gen.announceLinkPassword",
  },
};

/**
 * Generate / Copy / Options for one target. `value` is the target's current content: generating
 * over something the user typed asks first (in the page); a value this control generated is
 * replaced directly. The value stays editable; `onFill` writes it.
 */
export function GeneratorControls({
  state,
  target,
  value,
  onFill,
  disabled = false,
}: {
  state: GeneratorState;
  target: Target;
  value: string;
  onFill: (v: string) => void;
  disabled?: boolean;
}) {
  const { t } = useI18n();
  const { options } = state;
  const texts = TEXTS[target];
  const panelId = useId();
  const statusId = useId();
  const questionId = useId();
  const [open, setOpen] = useState(false);
  // The value this control generated last, with the options it was generated with: the
  // strength line describes that value while the field still holds it, and otherwise what
  // Generate would give now.
  const [last, setLast] = useState<{ value: string; options: string; bits: number } | null>(null);
  const [pending, setPending] = useState(false);
  const [failed, setFailed] = useState(false);
  const [announce, setAnnounce] = useState<{ n: number; text: string } | null>(null);
  const swap = useConfirmSwap();
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const problem = validate(options);
  const bits = problem === null ? displayBits(entropyBits(options)) : null;
  // Forget the generated value once the field is emptied: Copy is for what was generated.
  const generated = last !== null && value !== "";
  const showsGenerated = last !== null && value === last.value && last.options === JSON.stringify(options);
  useEffect(() => {
    if (value === "" && last !== null) setLast(null);
  }, [value, last]);
  // A word list failure is about the options it happened with: any change (another kind, say)
  // clears it, so the line never shows a stale error.
  useEffect(() => {
    setFailed(false);
  }, [options]);
  // The field's current content, for a generation that finishes after the user typed.
  const current = useRef(value);
  useLayoutEffect(() => {
    current.current = value;
  }, [value]);

  const run = async () => {
    swap.close();
    if (problem !== null || pending) return;
    // What the field held when the user asked (empty, our own value, or text they agreed to
    // replace): only that may be overwritten.
    const asked = value;
    setFailed(false);
    setPending(true);
    try {
      const v = await generateWith(options);
      if (!alive.current) return;
      if (current.current !== asked) {
        // Typed into while the word list loaded: never overwrite. Ask in the page instead,
        // without taking focus from the field (the next keystroke must not answer it).
        swap.ask();
        setAnnounce((a) => ({ n: (a?.n ?? 0) + 1, text: t(texts.question) }));
        return;
      }
      onFill(v);
      setLast({ value: v, options: JSON.stringify(options), bits: bits ?? 0 });
      setAnnounce((a) => ({ n: (a?.n ?? 0) + 1, text: t(texts.announce, { bits: bits ?? 0 }) }));
    } catch {
      if (alive.current) setFailed(true);
    } finally {
      if (alive.current) setPending(false);
    }
  };
  const onGenerate = () => {
    if (value !== "" && value !== last?.value) swap.open();
    else void run();
  };

  const limits = { min: MIN_LENGTH, max: MAX_LENGTH };
  const wordLimits = { min: MIN_WORDS, max: MAX_WORDS };
  const problemText =
    problem === "no_classes" ? t("gen.errNoClasses") : problem === "words" ? t("gen.errWords", wordLimits) : problem ? t("gen.errLength", limits) : null;
  const status = failed
    ? t("gen.errWordlist")
      : pending
        ? t("gen.loadingWords")
        : (problemText ??
          (showsGenerated && last !== null ? t("gen.strength", { bits: last.bits }) : t("gen.strengthNext", { bits: bits ?? 0 })));
  // Each variant reserved in the class it is shown in (an error is bolder, so it can wrap sooner).
  const reserve: [string, "field-error" | "field-hint"][] = [
    [t("gen.errWordlist"), "field-error"],
    [t("gen.loadingWords"), "field-hint"],
    [t("gen.errNoClasses"), "field-error"],
    [t("gen.errLength", limits), "field-error"],
    [t("gen.errWords", wordLimits), "field-error"],
    [t("gen.strength", { bits: 999 }), "field-hint"],
    [t("gen.strengthNext", { bits: 999 }), "field-hint"],
  ];
  const isError = failed || problemText !== null;
  const generateLabel = t(texts.generate);

  return (
    <div className="gen" onKeyDown={(e) => swap.confirming && e.key === "Escape" && swap.close()}>
      <div className="swap-slot">
        <div className={swap.confirming ? "swap-layer is-off" : "swap-layer"} inert={swap.confirming} aria-hidden={swap.confirming || undefined}>
          <div className="gen-row">
            <button
              ref={swap.triggerRef}
              type="button"
              className="btn"
              onClick={onGenerate}
              disabled={disabled || problem !== null}
              aria-label={target === "linkPassword" ? t("gen.generateLinkPasswordName") : undefined}
              aria-describedby={statusId}
            >
              {generateLabel}
            </button>
            <span className={generated ? "gen-copy" : "gen-copy is-off"} inert={!generated} aria-hidden={!generated || undefined}>
              <CopyButton text={value} label={t(texts.copy)} />
            </span>
            <button
              type="button"
              className="btn btn-quiet gen-options-toggle"
              aria-expanded={open}
              aria-controls={panelId}
              aria-label={t("gen.optionsName")}
              disabled={disabled}
              onClick={() => setOpen((o) => !o)}
            >
              {t("gen.options")}
              <span className="gen-chevron" aria-hidden="true" />
            </button>
          </div>
        </div>
        <div
          className={swap.confirming ? "swap-layer" : "swap-layer is-off"}
          inert={!swap.confirming}
          aria-hidden={!swap.confirming || undefined}
          role="group"
          aria-labelledby={questionId}
        >
          <div className="gen-row">
            <span className="gen-question" id={questionId}>
              {t(texts.question)}
            </span>
            <button ref={swap.confirmRef} type="button" className="btn btn-primary" onClick={() => void run()}>
              {t("gen.replace")}
            </button>
            <button type="button" className="btn btn-quiet" onClick={swap.close}>
              {t("gen.keep")}
            </button>
          </div>
        </div>
      </div>
      {/* Every text this line can show shares one grid cell: a late answer (the word list) moves nothing. */}
      <p className="gen-status reserved-message">
        {reserve.map(([r, cls]) => (
          <span key={`reserve:${r}`} className={`is-off ${cls}`} aria-hidden="true" data-text={r} />
        ))}
        <span id={statusId} className={isError ? "field-error" : "field-hint"} role={failed ? "alert" : undefined}>
          {status}
        </span>
      </p>
      <OptionsPanel id={panelId} open={open} state={state} />
      <span className="visually-hidden gen-live" aria-live="polite">
        {announce && <span key={announce.n}>{announce.text}</span>}
      </span>
    </div>
  );
}

const KINDS: readonly Kind[] = ["chars", "passphrase"];
type SeparatorKey = "gen.sepHyphen" | "gen.sepSpace" | "gen.sepPeriod" | "gen.sepUnderscore" | "gen.sepNone";
const SEPARATOR_KEYS: readonly [string, SeparatorKey][] = [
  ["-", "gen.sepHyphen"],
  [" ", "gen.sepSpace"],
  [".", "gen.sepPeriod"],
  ["_", "gen.sepUnderscore"],
  ["", "gen.sepNone"],
];

/** The generator's options. Both kinds' settings share one grid cell, so switching moves nothing. */
function OptionsPanel({ id, open, state }: { id: string; open: boolean; state: GeneratorState }) {
  const { t } = useI18n();
  const { options: o, setOptions } = state;
  const kindLabel = useId();
  const separatorId = useId();
  const kindRefs = useRef<Partial<Record<Kind, HTMLButtonElement | null>>>({});
  const set = (patch: Partial<GenOptions>) => setOptions({ ...o, ...patch });
  const selectKind = (k: Kind) => {
    set({ kind: k });
    // Fetch the word list ahead of the first passphrase (it is a separate, lazily loaded file).
    if (k === "passphrase") void loadWordlist().catch(() => undefined);
  };
  /** Radio group keys: arrows move and select, wrapping around. */
  const onKindKey = (e: KeyboardEvent<HTMLDivElement>) => {
    const i = KINDS.indexOf(o.kind);
    const step = e.key === "ArrowRight" || e.key === "ArrowDown" ? 1 : e.key === "ArrowLeft" || e.key === "ArrowUp" ? -1 : 0;
    if (!step) return;
    e.preventDefault();
    const next = KINDS[(i + step + KINDS.length) % KINDS.length]!;
    selectKind(next);
    kindRefs.current[next]?.focus();
  };
  const chars = o.kind === "chars";

  return (
    <fieldset className="gen-panel" id={id} hidden={!open}>
      <legend className="visually-hidden">{t("gen.optionsLegend")}</legend>
      <div className="field">
        <span className="field-label" id={kindLabel}>
          {t("gen.kind")}
        </span>
        <div className="segmented gen-kind" role="radiogroup" aria-labelledby={kindLabel} onKeyDown={onKindKey}>
          {KINDS.map((k) => (
            <button
              key={k}
              ref={(el) => {
                kindRefs.current[k] = el;
              }}
              type="button"
              role="radio"
              aria-checked={o.kind === k}
              tabIndex={o.kind === k ? 0 : -1}
              onClick={() => selectKind(k)}
            >
              {k === "chars" ? t("gen.kindChars") : t("gen.kindPassphrase")}
            </button>
          ))}
        </div>
      </div>
      <div className="swap-slot">
        <div className={chars ? "swap-layer gen-layer" : "swap-layer gen-layer is-off"} inert={!chars} aria-hidden={!chars || undefined}>
          <NumberField
            label={t("gen.length")}
            hint={t("gen.lengthHint", { min: MIN_LENGTH, max: MAX_LENGTH })}
            value={o.length}
            min={MIN_LENGTH}
            max={MAX_LENGTH}
            onChange={(n) => set({ length: n })}
          />
          <div className="gen-toggles gen-classes">
            <Toggle label={t("gen.upper")} hint={t("gen.upperHint")} checked={o.upper} onChange={(v) => set({ upper: v })} />
            <Toggle label={t("gen.lower")} hint={t("gen.lowerHint")} checked={o.lower} onChange={(v) => set({ lower: v })} />
            <Toggle label={t("gen.digits")} hint={t("gen.digitsHint")} checked={o.digits} onChange={(v) => set({ digits: v })} />
            <Toggle label={t("gen.symbols")} hint={SYMBOLS} checked={o.symbols} onChange={(v) => set({ symbols: v })} />
            <Toggle
              label={t("gen.avoidLookalikes")}
              hint={t("gen.avoidLookalikesHint", { chars: [...LOOKALIKES].join(" ") })}
              checked={o.avoidLookalikes}
              onChange={(v) => set({ avoidLookalikes: v })}
            />
          </div>
        </div>
        <div className={chars ? "swap-layer gen-layer is-off" : "swap-layer gen-layer"} inert={chars} aria-hidden={chars || undefined}>
          <NumberField
            label={t("gen.words")}
            hint={t("gen.wordsHint", { min: MIN_WORDS, max: MAX_WORDS })}
            value={o.words}
            min={MIN_WORDS}
            max={MAX_WORDS}
            onChange={(n) => set({ words: n })}
          />
          <div className="field">
            <label className="field-label" htmlFor={separatorId}>
              {t("gen.separator")}
            </label>
            <select id={separatorId} value={o.separator} onChange={(e) => set({ separator: e.target.value })}>
              {SEPARATOR_KEYS.map(([sep, key]) => (
                <option key={key} value={sep}>
                  {t(key)}
                </option>
              ))}
            </select>
          </div>
          <div className="gen-toggles">
            <Toggle label={t("gen.capitalize")} checked={o.capitalize} onChange={(v) => set({ capitalize: v })} />
            <Toggle label={t("gen.addDigit")} hint={t("gen.addDigitHint")} checked={o.addDigit} onChange={(v) => set({ addDigit: v })} />
          </div>
          <p className="field-hint">{t("gen.wordlistNote")}</p>
        </div>
      </div>
    </fieldset>
  );
}

/** A whole-number input that can be cleared and retyped; out-of-range values reach the caller (which reports them). */
function NumberField({
  label,
  hint,
  value,
  min,
  max,
  onChange,
}: {
  label: string;
  hint: string;
  value: number;
  min: number;
  max: number;
  onChange: (n: number) => void;
}) {
  const id = useId();
  const [text, setText] = useState(() => String(value));
  // Another control changed the shared options: show the new number.
  useEffect(() => {
    if (Number.isInteger(value) && Number(text) !== value) setText(String(value));
    // Only when the value changes from outside; typing updates both.
  }, [value]);
  return (
    <div className="field gen-number">
      <label className="field-label" htmlFor={id}>
        {label}
      </label>
      <input
        id={id}
        type="number"
        inputMode="numeric"
        min={min}
        max={max}
        step={1}
        value={text}
        aria-describedby={`${id}-hint`}
        onChange={(e) => {
          setText(e.target.value);
          onChange(e.target.value.trim() === "" ? Number.NaN : Number(e.target.value));
        }}
      />
      <span className="field-hint" id={`${id}-hint`}>
        {hint}
      </span>
    </div>
  );
}
