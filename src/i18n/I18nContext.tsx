import { createContext, useContext, useEffect, useMemo, useState } from 'react';
import {
  LANGUAGES,
  TRANSLATIONS,
  type LanguageCode,
  type LanguageMeta,
  type TranslationDict,
} from './translations';

interface I18nContextValue {
  lang: LanguageCode;
  setLang: (code: LanguageCode) => void;
  t: TranslationDict;
  dir: 'ltr' | 'rtl';
  languages: LanguageMeta[];
}

const I18nContext = createContext<I18nContextValue | null>(null);

function detectBrowserLanguage(): LanguageCode {
  try {
    const raw = (navigator.language || 'en').toLowerCase();
    const base = raw.split('-')[0] as LanguageCode;
    if (LANGUAGES.some((l) => l.code === base)) return base;
  } catch {
    // Fallback cleanly to English
  }
  return 'en';
}

/**
 * Language selection lives strictly in volatile RAM (zero persistence —
 * no localStorage, cookies, or sessionStorage).
 */
export function I18nProvider({ children }: { children: React.ReactNode }) {
  const [lang, setLang] = useState<LanguageCode>(() => detectBrowserLanguage());

  const meta = useMemo(
    () => LANGUAGES.find((l) => l.code === lang) ?? LANGUAGES[0],
    [lang]
  );

  useEffect(() => {
    document.documentElement.lang = meta.code;
    document.documentElement.dir = meta.dir;
  }, [meta]);

  const value = useMemo<I18nContextValue>(
    () => ({
      lang,
      setLang,
      t: TRANSLATIONS[lang],
      dir: meta.dir,
      languages: LANGUAGES,
    }),
    [lang, meta.dir]
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    return {
      lang: 'en',
      setLang: () => {},
      t: TRANSLATIONS.en,
      dir: 'ltr',
      languages: LANGUAGES,
    };
  }
  return ctx;
}
