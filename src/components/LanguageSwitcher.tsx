import { Globe } from 'lucide-react';
import { useI18n } from '../i18n/I18nContext';
import type { LanguageCode } from '../i18n/translations';

interface LanguageSwitcherProps {
  compact?: boolean;
  className?: string;
}

export function LanguageSwitcher({ compact = false, className = '' }: LanguageSwitcherProps) {
  const { lang, setLang, languages, t } = useI18n();

  return (
    <label
      className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer ${className}`}
    >
      <Globe className="w-3.5 h-3.5 text-slate-500 dark:text-slate-400 shrink-0" />
      <span className="sr-only">{t.chrome.language}</span>
      <select
        value={lang}
        onChange={(e) => setLang(e.target.value as LanguageCode)}
        aria-label={t.chrome.language}
        className={`bg-transparent text-xs font-medium text-slate-700 dark:text-slate-200 focus:outline-none cursor-pointer ${
          compact ? 'max-w-[92px]' : 'w-full'
        }`}
      >
        {languages.map((item) => (
          <option
            key={item.code}
            value={item.code}
            className="bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
          >
            {item.nativeName}
          </option>
        ))}
      </select>
    </label>
  );
}
