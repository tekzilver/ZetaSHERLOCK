import { useState } from 'react';
import { Check, Copy, Download, Mail, Printer } from 'lucide-react';
import { ZETASHERLOCK_GITHUB_URL } from '../data/openSourceData';
import type { AnalysisResult } from '../types/forensics';
import { buildInvestigationEmail } from '../utils/emailExport';
import {
  exportAnalysisAsCSV,
  exportAnalysisAsJSON,
  formatArtifactType,
  formatLogFormat,
  formatTimestamp,
  getAttribution,
} from '../utils/formatters';
import { EmailReportPanel } from './EmailReportPanel';
import { ZetaLogo } from './ZetaLogo';

interface ReportViewProps {
  analysis: AnalysisResult | null;
  caseRef: string;
  setCaseRef: (v: string) => void;
  caseTitle: string;
  setCaseTitle: (v: string) => void;
  analystName: string;
  setAnalystName: (v: string) => void;
  organization: string;
  setOrganization: (v: string) => void;
  notes: string;
  setNotes: (v: string) => void;
  onGoInvestigate: () => void;
}

export function ReportView({
  analysis,
  caseRef,
  setCaseRef,
  caseTitle,
  setCaseTitle,
  analystName,
  setAnalystName,
  organization,
  setOrganization,
  notes,
  setNotes,
  onGoInvestigate,
}: ReportViewProps) {
  const [attrFormat, setAttrFormat] = useState<'plain' | 'markdown' | 'html' | 'mit'>('plain');
  const [copied, setCopied] = useState(false);
  const [showEmail, setShowEmail] = useState(false);

  const attribution = getAttribution();

  const handleCopyAttribution = () => {
    navigator.clipboard?.writeText(attribution[attrFormat]).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };

  if (!analysis) {
    return (
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-10 text-center max-w-xl mx-auto mt-8">
        <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
          No active investigation to report
        </h2>
        <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
          Analyze a log file or indicator list first, then return here to customize and print a
          formal forensic report with MIT License attribution.
        </p>
        <button
          type="button"
          onClick={onGoInvestigate}
          className="mt-5 px-4 py-2 text-xs font-semibold rounded-lg bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 transition-colors cursor-pointer"
        >
          Go to Investigate
        </button>
      </div>
    );
  }

  const strongRels = analysis.relationships.filter(
    (r) => r.strength === 'exact' || r.strength === 'strong' || r.strength === 'moderate'
  );
  const uniqueCmds = Array.from(
    new Set(analysis.relationships.flatMap((r) => r.recommendedChecks))
  ).slice(0, 12);

  return (
    <div className="space-y-6">
      {/* Screen-only Controls */}
      <div className="no-print space-y-5">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <h2 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
              Printable Investigation Report
            </h2>
            <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
              Customize report metadata below, then print to PDF/paper or export structured data.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => exportAnalysisAsCSV(analysis, caseRef || 'case')}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              Export CSV
            </button>
            <button
              type="button"
              onClick={() => exportAnalysisAsJSON(analysis, caseRef || 'case')}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              Export JSON
            </button>
            <button
              type="button"
              onClick={() => setShowEmail((v) => !v)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer"
            >
              <Mail className="w-3.5 h-3.5" />
              Email Report
            </button>
            <button
              type="button"
              onClick={() => window.print()}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 transition-colors cursor-pointer"
            >
              <Printer className="w-3.5 h-3.5" />
              Print / Save PDF
            </button>
          </div>
        </div>

        {showEmail && (
          <EmailReportPanel
            content={buildInvestigationEmail({
              analysis,
              caseRef: caseRef || 'ZS-CASE',
              caseTitle: caseTitle || 'Artifact Correlation & Network Analysis',
              analystName,
              organization,
              notes,
            })}
            onClose={() => setShowEmail(false)}
          />
        )}

        {/* Metadata Editor */}
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 grid grid-cols-1 md:grid-cols-4 gap-4">
          <div className="md:col-span-2">
            <label htmlFor="rep-title" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
              Report Title
            </label>
            <input
              id="rep-title"
              type="text"
              value={caseTitle}
              onChange={(e) => setCaseTitle(e.target.value)}
              className="w-full px-3 py-2 text-xs rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100"
            />
          </div>
          <div>
            <label htmlFor="rep-ref" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
              Case Reference
            </label>
            <input
              id="rep-ref"
              type="text"
              value={caseRef}
              onChange={(e) => setCaseRef(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100"
            />
          </div>
          <div>
            <label htmlFor="rep-analyst" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
              Analyst Name
            </label>
            <input
              id="rep-analyst"
              type="text"
              value={analystName}
              onChange={(e) => setAnalystName(e.target.value)}
              placeholder="Optional"
              className="w-full px-3 py-2 text-xs rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100"
            />
          </div>
          <div>
            <label htmlFor="rep-org" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
              Organization / Unit
            </label>
            <input
              id="rep-org"
              type="text"
              value={organization}
              onChange={(e) => setOrganization(e.target.value)}
              placeholder="Optional"
              className="w-full px-3 py-2 text-xs rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100"
            />
          </div>
          <div className="md:col-span-3">
            <label htmlFor="rep-notes" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
              Analyst Assessment Notes
            </label>
            <input
              id="rep-notes"
              type="text"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Summarize incident context, scope, or containment status..."
              className="w-full px-3 py-2 text-xs rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100"
            />
          </div>
        </div>
      </div>

      {/* Printable Forensic Report Sheet */}
      <article className="print-container bg-white text-slate-900 border border-slate-200 rounded-xl p-8 sm:p-10 space-y-8 shadow-sm">
        {/* Report Header */}
        <header className="flex flex-wrap items-start justify-between gap-6 pb-6 border-b-2 border-slate-900">
          <div className="flex items-start gap-4">
            <ZetaLogo size={44} className="shrink-0" />
            <div>
              <p className="text-xs font-semibold text-slate-500">
                ZetaSHERLOCK · Forensic Investigation Report
              </p>
              <h1 className="text-2xl font-bold tracking-tight text-slate-900 mt-0.5">
                {caseTitle || 'Artifact Correlation & Network Analysis'}
              </h1>
              <p className="text-xs text-slate-600 mt-1">
                Powered by Tekzilver · Zero-API Open-Source Offline Analysis
              </p>
            </div>
          </div>

          <dl className="text-xs text-right space-y-1 tabular-nums">
            <div>
              <dt className="inline text-slate-500">Case Ref: </dt>
              <dd className="inline font-mono font-semibold text-slate-900">{caseRef}</dd>
            </div>
            <div>
              <dt className="inline text-slate-500">Generated: </dt>
              <dd className="inline font-mono text-slate-800">{formatTimestamp(analysis.createdAt)}</dd>
            </div>
            {analystName && (
              <div>
                <dt className="inline text-slate-500">Analyst: </dt>
                <dd className="inline font-medium text-slate-900">
                  {analystName}{organization ? `, ${organization}` : ''}
                </dd>
              </div>
            )}
            {analysis.fileName && (
              <div>
                <dt className="inline text-slate-500">Source File: </dt>
                <dd className="inline font-mono text-slate-800">{analysis.fileName}</dd>
              </div>
            )}
          </dl>
        </header>

        {/* Executive Overview */}
        <section className="space-y-3 print-avoid-break">
          <h2 className="text-sm font-bold text-slate-900 uppercase tracking-wide">
            1. Executive Overview
          </h2>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 border border-slate-200 rounded-lg p-4 bg-slate-50">
            <div>
              <p className="text-[11px] text-slate-500">Input Lines</p>
              <p className="font-mono text-lg font-bold tabular-nums text-slate-900">{analysis.totalLines}</p>
            </div>
            <div>
              <p className="text-[11px] text-slate-500">Unique Artifacts</p>
              <p className="font-mono text-lg font-bold tabular-nums text-slate-900">{analysis.artifacts.length}</p>
            </div>
            <div>
              <p className="text-[11px] text-slate-500">Correlated Pairs</p>
              <p className="font-mono text-lg font-bold tabular-nums text-slate-900">{strongRels.length} / {analysis.relationships.length}</p>
            </div>
            <div>
              <p className="text-[11px] text-slate-500">Subnet Clusters</p>
              <p className="font-mono text-lg font-bold tabular-nums text-slate-900">{analysis.subnetClusters.length}</p>
            </div>
          </div>
          <p className="text-xs text-slate-700 leading-relaxed">
            Detected input formats: {analysis.detectedFormats.map(formatLogFormat).join(', ')}.
            All parsing, subnet math, RIR allocation lookups, hostname entropy metrics, and
            User-Agent inspections were executed locally using embedded open-source standards
            (RFCs, IANA registries, and published public prefix lists) without querying external APIs.
          </p>
          {notes && (
            <div className="text-xs text-slate-800 bg-slate-50 border border-slate-200 rounded-lg p-3.5 leading-relaxed">
              <strong className="font-semibold">Analyst Notes: </strong>
              {notes}
            </div>
          )}
        </section>

        {/* Artifact Inventory Table */}
        <section className="space-y-3">
          <h2 className="text-sm font-bold text-slate-900 uppercase tracking-wide">
            2. Extracted Artifact Inventory
          </h2>
          <table className="w-full text-left border border-slate-200 text-xs">
            <thead>
              <tr className="bg-slate-100 border-b border-slate-200">
                <th className="py-2 px-3 font-semibold text-slate-700">Type</th>
                <th className="py-2 px-3 font-semibold text-slate-700">Value</th>
                <th className="py-2 px-3 font-semibold text-slate-700">Open-Source Summary</th>
                <th className="py-2 px-3 font-semibold text-slate-700 text-right">Hits</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {analysis.artifacts.map((a) => (
                <tr key={a.id} className="print-avoid-break">
                  <td className="py-2 px-3 whitespace-nowrap text-slate-600 align-top">
                    {formatArtifactType(a.type)}
                  </td>
                  <td className="py-2 px-3 font-mono text-[11px] text-slate-900 break-all align-top">
                    {a.value}
                  </td>
                  <td className="py-2 px-3 text-slate-700 align-top">
                    {a.summary}
                  </td>
                  <td className="py-2 px-3 text-right font-mono tabular-nums text-slate-800 align-top">
                    {a.count}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>

        {/* Subnet Clusters */}
        {analysis.subnetClusters.length > 0 && (
          <section className="space-y-3 print-avoid-break">
            <h2 className="text-sm font-bold text-slate-900 uppercase tracking-wide">
              3. Network & Subnet Groupings
            </h2>
            <table className="w-full text-left border border-slate-200 text-xs">
              <thead>
                <tr className="bg-slate-100 border-b border-slate-200">
                  <th className="py-2 px-3 font-semibold text-slate-700">Prefix</th>
                  <th className="py-2 px-3 font-semibold text-slate-700">RIR / Classification</th>
                  <th className="py-2 px-3 font-semibold text-slate-700">Members</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {analysis.subnetClusters.map((c) => (
                  <tr key={c.cidr}>
                    <td className="py-2 px-3 font-mono text-[11px] font-semibold text-slate-900 whitespace-nowrap align-top">
                      {c.cidr}
                    </td>
                    <td className="py-2 px-3 text-slate-700 align-top">
                      {c.label} ({c.rir})
                    </td>
                    <td className="py-2 px-3 font-mono text-[11px] text-slate-800 break-all align-top">
                      {c.members.join(', ')}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        )}

        {/* Pairwise Relationship Findings */}
        {analysis.relationships.length > 0 && (
          <section className="space-y-3">
            <h2 className="text-sm font-bold text-slate-900 uppercase tracking-wide">
              4. Relationship & Attribution Assessment
            </h2>
            <div className="space-y-3">
              {(strongRels.length > 0 ? strongRels : analysis.relationships.slice(0, 8))
                .slice(0, 18)
                .map((rel) => (
                  <div
                    key={rel.id}
                    className="border border-slate-200 rounded-lg p-3.5 text-xs space-y-1.5 print-avoid-break"
                  >
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <p className="font-semibold text-slate-900">
                        {rel.verdictTitle}
                      </p>
                      <span className="text-[11px] text-slate-600 font-mono">
                        {rel.pairKind} · {rel.strength.toUpperCase()}
                        {rel.sharedPrefixCidr ? ` · ${rel.sharedPrefixCidr}` : ''}
                      </span>
                    </div>
                    <p className="font-mono text-[11px] text-slate-700 break-all">
                      {rel.sourceValue} ↔ {rel.targetValue}
                    </p>
                    <p className="text-slate-700">
                      <strong>Supporting evidence: </strong>
                      {rel.supportingEvidence.join(' ')}
                    </p>
                    <p className="text-slate-600">
                      <strong>Attribution caveat: </strong>
                      {rel.caveatsAgainstRelation.join(' ')}
                    </p>
                  </div>
                ))}
            </div>
          </section>
        )}

        {/* Offline Verification CLI Commands */}
        {uniqueCmds.length > 0 && (
          <section className="space-y-2.5 print-avoid-break">
            <h2 className="text-sm font-bold text-slate-900 uppercase tracking-wide">
              5. Recommended Independent Verification Commands
            </h2>
            <p className="text-xs text-slate-600">
              Because ZetaSHERLOCK intentionally uses no external APIs, confirm live BGP origin,
              delegation, and DNS records directly before formal legal or incident attribution:
            </p>
            <pre className="text-[10.5px] font-mono bg-slate-50 border border-slate-200 rounded-lg p-3.5 text-slate-800 whitespace-pre-wrap break-all leading-relaxed">
              {uniqueCmds.join('\n')}
            </pre>
          </section>
        )}

        {/* Auto-Decoded Static Payloads */}
        {analysis.decodedPayloads && analysis.decodedPayloads.length > 0 && (
          <section className="space-y-3">
            <h2 className="text-sm font-bold text-slate-900 uppercase tracking-wide">
              6. Static Encoded Payload Analysis (Zero-Execution)
            </h2>
            <p className="text-xs text-slate-600">
              The following encoded or obfuscated strings were detected in the submitted logs and
              decoded statically as inert text without script execution or network callbacks:
            </p>
            <div className="space-y-3">
              {analysis.decodedPayloads.slice(0, 10).map((pl) => (
                <div
                  key={pl.id}
                  className="border border-slate-200 rounded-lg p-3.5 text-xs space-y-1.5 print-avoid-break"
                >
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <p className="font-semibold text-slate-900">{pl.sourceLabel}</p>
                    <span className="font-mono text-[10.5px] text-slate-600">
                      Risk: {pl.riskLevel} · {pl.detectedLanguage}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-800">
                    <strong>Apparent Intent ({pl.primaryObjective}):</strong> {pl.intentNarrative}
                  </p>
                  <p className="text-[11px] text-slate-600">
                    <strong>Layers:</strong> {pl.encodingChain.join(' → ') || 'Literal'}
                    {' · '}
                    <strong>Raw SHA-256:</strong>{' '}
                    <span className="font-mono break-all">{pl.rawSha256}</span>
                  </p>
                  <pre className="text-[10.5px] font-mono bg-slate-50 border border-slate-200 rounded p-2.5 text-slate-800 whitespace-pre-wrap break-all">
                    {pl.finalOutput.slice(0, 600)}
                    {pl.finalOutput.length > 600 ? '…' : ''}
                  </pre>
                  {pl.iocs.length > 0 && (
                    <p className="text-[11px] text-slate-700 font-mono break-all">
                      <strong>Artifacts to Investigate:</strong>{' '}
                      {pl.iocs.map((i) => `${i.type}: ${i.defanged}`).join(' · ')}
                    </p>
                  )}
                </div>
              ))}
            </div>
          </section>
        )}

        {/* MIT License & Required Attribution Footer */}
        <footer className="pt-6 border-t-2 border-slate-900 space-y-3 print-avoid-break">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-xs font-bold uppercase tracking-wide text-slate-900">
              MIT License &amp; Required Attribution (Link Back)
            </h2>
            <div className="no-print flex items-center gap-2">
              {(['plain', 'markdown', 'html', 'mit'] as const).map((fmt) => (
                <button
                  key={fmt}
                  type="button"
                  onClick={() => setAttrFormat(fmt)}
                  className={`px-2 py-0.5 text-[11px] font-medium rounded border cursor-pointer ${
                    attrFormat === fmt
                      ? 'bg-slate-900 text-white border-slate-900'
                      : 'border-slate-300 text-slate-600 hover:bg-slate-100'
                  }`}
                >
                  {fmt.toUpperCase()}
                </button>
              ))}
              <button
                type="button"
                onClick={handleCopyAttribution}
                className="inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-medium rounded border border-slate-300 text-slate-700 hover:bg-slate-100 cursor-pointer"
              >
                {copied ? <Check className="w-3 h-3 text-emerald-600" /> : <Copy className="w-3 h-3" />}
                {copied ? 'Copied' : 'Copy'}
              </button>
            </div>
          </div>
          <pre className="text-[11px] font-mono bg-slate-50 border border-slate-200 rounded-lg p-3 text-slate-800 whitespace-pre-wrap break-all">
            {attribution[attrFormat]}
          </pre>
          <p className="text-[11px] text-slate-500 flex flex-wrap items-center justify-between gap-2">
            <span>
              ZetaSHERLOCK — Free to use under the MIT License with attribution &amp; link back ·{' '}
              <a
                href={ZETASHERLOCK_GITHUB_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="underline text-slate-700"
              >
                {ZETASHERLOCK_GITHUB_URL}
              </a>
            </span>
            <span className="font-semibold text-slate-700">Powered by Tekzilver</span>
          </p>
        </footer>
      </article>
    </div>
  );
}
