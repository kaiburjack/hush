import { Fragment, useCallback, useMemo, useSyncExternalStore, type ReactNode } from "react";
import {
  LANGS,
  LANG_NAMES,
  getLang,
  parseMessage,
  rawMessage,
  setLang,
  subscribeLang,
  translateIn,
  formatNumber,
  type Lang,
  type MsgKey,
  type Placeholders,
  type Catalog,
  type TArgs,
} from "./core";

type RichVars<K extends MsgKey> = { [P in Placeholders<Catalog[K]>]: ReactNode };
type RichArgs<K extends MsgKey> = [Placeholders<Catalog[K]>] extends [never] ? [] : [vars: RichVars<K>];

export interface I18n {
  lang: Lang;
  /** Plain-text translation. */
  t: <K extends MsgKey>(key: K, ...args: TArgs<K>) => string;
  /** Translation with React nodes in placeholders (e.g. <strong>, <Link>); never uses innerHTML. */
  tr: <K extends MsgKey>(key: K, ...args: RichArgs<K>) => ReactNode;
  setLang: (lang: Lang) => void;
}

/** Current language; re-renders the caller when it changes (form state is kept). */
export function useLang(): Lang {
  return useSyncExternalStore(subscribeLang, getLang, getLang);
}

export function useI18n(): I18n {
  const lang = useLang();
  const t = useCallback(<K extends MsgKey>(key: K, ...args: TArgs<K>) => translateIn(lang, key, ...args), [lang]);
  const tr = useCallback(
    <K extends MsgKey>(key: K, ...args: RichArgs<K>): ReactNode => {
      const vars = args[0] as Record<string, ReactNode> | undefined;
      const parts = parseMessage(rawMessage(key, vars as Record<string, unknown> | undefined, lang));
      return parts.map((p, i) => {
        if (typeof p === "string") return <Fragment key={i}>{p}</Fragment>;
        const v = vars?.[p.name];
        return <Fragment key={i}>{typeof v === "number" ? formatNumber(v, lang) : v}</Fragment>;
      });
    },
    [lang],
  );
  const set = useCallback((l: Lang) => setLang(l, { persist: true }), []);
  return useMemo(() => ({ lang, t, tr, setLang: set }), [lang, t, tr, set]);
}

/**
 * Language switcher: a pair of buttons, so the choice is one tap and the control keeps its size
 * in every language.
 */
export function LanguageSwitcher() {
  const { lang, t, setLang: choose } = useI18n();
  return (
    <div className="lang-switcher" role="group" aria-label={t("layout.language")}>
      {LANGS.map((l) => (
        <button
          key={l}
          type="button"
          lang={l}
          className="lang-option"
          aria-pressed={l === lang}
          // The name starts with the visible code (WCAG 2.5.3 label in name), then the language.
          aria-label={`${l.toUpperCase()} ${LANG_NAMES[l]}`}
          title={LANG_NAMES[l]}
          onClick={() => choose(l)}
        >
          {l.toUpperCase()}
        </button>
      ))}
    </div>
  );
}
