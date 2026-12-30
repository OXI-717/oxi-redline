// English and Russian for the panel, without a library. The language follows the
// browser until the user picks one.
import { createContext, useContext, useMemo, useState, type ReactNode } from "react";
import { en, ru, type MessageKey, type Plural } from "./messages";

export type Locale = "en" | "ru";
export type { MessageKey };
export const LOCALE_KEY = "oxi-redline.locale";

/** The browser may refuse storage altogether; the panel works without it. */
export function readStored(key: string): string | null {
  try {
    return globalThis.localStorage?.getItem(key) ?? null;
  } catch {
    return null;
  }
}

export function writeStored(key: string, value: string): void {
  try {
    globalThis.localStorage?.setItem(key, value);
  } catch {
    // Only the memory of the choice is lost.
  }
}

const browserLanguage = () => globalThis.navigator?.language?.toLowerCase() ?? "";

export function detectLocale(): Locale {
  const stored = readStored(LOCALE_KEY);
  if (stored === "en" || stored === "ru") return stored;
  return browserLanguage().startsWith("ru") ? "ru" : "en";
}

export type Translate = (key: MessageKey, values?: Record<string, string | number>) => string;

const RULES = { en: new Intl.PluralRules("en"), ru: new Intl.PluralRules("ru") };

export function translator(locale: Locale): Translate {
  const messages: Record<MessageKey, string | Plural> = locale === "ru" ? ru : en;
  return (key, values = {}) => {
    const message = messages[key];
    const text =
      typeof message === "string" ? message : (message[RULES[locale].select(Number(values.count)) as keyof Plural] ?? message.other);
    return text.replace(/\{(\w+)\}/g, (whole, name: string) => (name in values ? String(values[name]) : whole));
  };
}

/** The text of a contract identifier. An unknown one is shown as written. */
export function known(t: Translate, prefix: string, value: string): string {
  const key = `${prefix}.${value}`;
  return Object.hasOwn(en, key) ? t(key as MessageKey) : value.replaceAll("_", " ");
}

export interface I18n {
  locale: Locale;
  t: Translate;
  /** Undefined leaves dates to the browser. */
  dateLocale: string | undefined;
  setLocale: (locale: Locale) => void;
}

const dateLocale = (locale: Locale) =>
  locale === "ru" ? "ru" : browserLanguage().startsWith("ru") ? "en" : undefined;

const I18nContext = createContext<I18n>({
  locale: "en",
  t: translator("en"),
  dateLocale: undefined,
  setLocale: () => {},
});

export function I18nProvider({ children }: { children: ReactNode }) {
  const [locale, setState] = useState(detectLocale);
  const value = useMemo<I18n>(
    () => ({
      locale,
      t: translator(locale),
      dateLocale: dateLocale(locale),
      setLocale: (next) => {
        writeStored(LOCALE_KEY, next);
        setState(next);
      },
    }),
    [locale],
  );
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export const useI18n = () => useContext(I18nContext);
