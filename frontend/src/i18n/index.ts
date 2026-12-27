import React, { createContext, useContext, useState } from "react";
import en from "./en.json";
import zhCN from "./zh-CN.json";

export type Locale = "en" | "zh-CN";

const DICTIONARIES: Record<Locale, Record<string, string>> = {
  en,
  "zh-CN": zhCN,
};

interface I18nContextValue {
  locale: Locale;
  setLocale: (next: Locale) => void;
  t: (key: string) => string;
}

const I18nContext = createContext<I18nContextValue>({
  locale: "en",
  setLocale: () => {},
  t: (k) => k,
});

export function I18nProvider({ children }: { children: React.ReactNode }) {
  const saved = (localStorage.getItem("esign_locale") as Locale | null) ?? "en";
  const [locale, setLocaleState] = useState<Locale>(saved === "zh-CN" ? "zh-CN" : "en");

  const setLocale = (next: Locale) => {
    setLocaleState(next);
    localStorage.setItem("esign_locale", next);
  };

  const t = (key: string): string => {
    return DICTIONARIES[locale][key] ?? DICTIONARIES.en[key] ?? key;
  };

  return React.createElement(I18nContext.Provider, { value: { locale, setLocale, t } }, children);
}

export function useI18n(): I18nContextValue {
  return useContext(I18nContext);
}
