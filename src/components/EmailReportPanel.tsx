import { useState } from 'react';
import { Check, Copy, Download, ExternalLink, Mail, ShieldCheck, X } from 'lucide-react';
import {
  buildGmailComposeHref,
  buildMailtoHref,
  copyRichBrandedEmail,
  downloadBrandedEML,
  type BrandedEmailContent,
} from '../utils/emailExport';

interface EmailReportPanelProps {
  content: BrandedEmailContent;
  onClose: () => void;
}

export function EmailReportPanel({ content, onClose }: EmailReportPanelProps) {
  const [recipient, setRecipient] = useState('');
  const [copiedRich, setCopiedRich] = useState(false);

  const handleCopyRich = async () => {
    const ok = await copyRichBrandedEmail(content);
    if (ok) {
      setCopiedRich(true);
      setTimeout(() => setCopiedRich(false), 2000);
    }
  };

  return (
    <div className="no-print bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-xl p-5 sm:p-6 space-y-4 shadow-sm">
      <div className="flex items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          <Mail className="w-4 h-4 text-sky-700 dark:text-sky-400 mt-1 shrink-0" />
          <div>
            <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
              Email Z-Branded Report to Yourself (No Third-Party Servers)
            </h3>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5 leading-relaxed">
              ZetaSHERLOCK intentionally avoids third-party relays like FormSubmit to protect
              sensitive logs, evidence integrity, and law-enforcement confidentiality. Send cleanly
              from your own Gmail or mail app with zero data touching an intermediary server.
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close email panel"
          className="p-1 text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer shrink-0"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <div className="max-w-md">
        <label
          htmlFor="email-recipient"
          className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1"
        >
          Your Email Address (Gmail, Outlook, or Work ID — cleared on close)
        </label>
        <input
          id="email-recipient"
          type="email"
          value={recipient}
          onChange={(e) => setRecipient(e.target.value)}
          placeholder="you@gmail.com"
          className="w-full px-3 py-2 text-xs rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-600/30"
        />
      </div>

      <div className="flex flex-wrap items-center gap-2.5 pt-1">
        <button
          type="button"
          onClick={handleCopyRich}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-lg bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 transition-colors cursor-pointer"
        >
          {copiedRich ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
          {copiedRich ? 'Copied Z-Branded Email' : 'Copy Z-Branded Email (Paste in Gmail)'}
        </button>

        <button
          type="button"
          onClick={() => downloadBrandedEML(content, recipient)}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer"
        >
          <Download className="w-3.5 h-3.5" />
          Download .eml Draft (Full HTML + Z Logo)
        </button>

        <a
          href={buildGmailComposeHref(content, recipient)}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors"
        >
          Open in Gmail
          <ExternalLink className="w-3 h-3" />
        </a>

        <a
          href={buildMailtoHref(content, recipient)}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors"
        >
          Default Mail App
        </a>
      </div>

      <p className="text-[11px] text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
        <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
        Tip: For full rich formatting with the ZetaSHERLOCK Z logo and Powered by Tekzilver header,
        use <strong>Copy Z-Branded Email</strong> or download the <strong>.eml draft</strong> (double-click to open in Outlook/Thunderbird/Apple Mail).
      </p>
    </div>
  );
}
