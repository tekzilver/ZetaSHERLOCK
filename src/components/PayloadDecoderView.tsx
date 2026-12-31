import { useMemo, useState } from 'react';
import {
  ArrowRight,
  Check,
  Copy,
  Download,
  Lock,
  Mail,
  Printer,
  RotateCcw,
  ShieldCheck,
} from 'lucide-react';
import { ZETASHERLOCK_GITHUB_URL } from '../data/openSourceData';
import { PAYLOAD_SAMPLES } from '../data/samples';
import {
  analyzePayload,
  hexStringToXorScan,
  type DecoderForceMode,
} from '../engine/payloadDecoder';
import type { AnalysisResult, PayloadAnalysisResult } from '../types/forensics';
import { buildPayloadEmail } from '../utils/emailExport';
import { downloadBlob, formatTimestamp, getAttribution } from '../utils/formatters';
import { EmailReportPanel } from './EmailReportPanel';
import { ZetaLogo } from './ZetaLogo';

interface PayloadDecoderViewProps {
  analysis: AnalysisResult | null;
  caseRef: string;
  analystName: string;
  organization: string;
  setAnalystName: (v: string) => void;
  setOrganization: (v: string) => void;
  onSendArtifactsToInvestigate?: (artifactLines: string, label: string) => void;
}

export function PayloadDecoderView({
  analysis,
  caseRef,
  analystName,
  organization,
  setAnalystName,
  setOrganization,
  onSendArtifactsToInvestigate,
}: PayloadDecoderViewProps) {
  const firstAuto = analysis?.decodedPayloads[0];
  const [input, setInput] = useState(() => firstAuto?.rawInput ?? '');
  const [forceMode, setForceMode] = useState<DecoderForceMode>('auto');
  const [forceRot13, setForceRot13] = useState(false);
  const [forceReverse, setForceReverse] = useState(false);
  const [defangMode, setDefangMode] = useState(true);
  const [sourceTag, setSourceTag] = useState<string>(
    () => firstAuto?.sourceLabel ?? 'Manual Payload Input'
  );
  const [showXorScan, setShowXorScan] = useState(false);
  const [showEmail, setShowEmail] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [printPreview, setPrintPreview] = useState(false);

  const result: PayloadAnalysisResult | null = useMemo(() => {
    if (!input.trim()) return null;
    return analyzePayload(input, {
      sourceLabel: sourceTag,
      forceMode,
      forceRot13,
      forceReverse,
    });
  }, [input, sourceTag, forceMode, forceRot13, forceReverse]);

  const xorCandidates = useMemo(() => {
    if (!showXorScan || !input.trim()) return [];
    return hexStringToXorScan(input);
  }, [showXorScan, input]);

  const autoDetected = analysis?.decodedPayloads ?? [];
  const attribution = getAttribution();

  const copyText = (text: string, id: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1600);
  };

  const handleExportJson = () => {
    if (!result) return;
    const payload = {
      tool: 'ZetaSHERLOCK — Static Payload Decoder',
      branding: 'Powered by Tekzilver',
      license: 'MIT',
      attribution: attribution.plain,
      caseRef,
      analystName: analystName || undefined,
      organization: organization || undefined,
      safetyStatement:
        'Analyzed statically in-browser. No scripts were executed and no external network requests were made.',
      result,
    };
    downloadBlob(
      JSON.stringify(payload, null, 2),
      `ZetaSHERLOCK-payload-${caseRef}.json`,
      'application/json'
    );
  };

  const handlePrintPayload = () => {
    setPrintPreview(true);
    setTimeout(() => {
      window.print();
    }, 120);
  };

  return (
    <div className="space-y-6">
      {/* Header (Screen Only) */}
      <div className="no-print flex flex-wrap items-end justify-between gap-4">
        <div className="max-w-2xl">
          <h2 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Safe Static Payload Decoder
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1 leading-relaxed">
            Safely unwrap Base64, PowerShell UTF-16LE, double URL-encoding, hex escapes, Unicode,
            HTML entities, char-code arrays, JWTs, and weak single-byte XOR obfuscation without
            executing code.
          </p>
        </div>

        {result && (
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleExportJson}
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
              onClick={() => setPrintPreview((v) => !v)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer"
            >
              {printPreview ? 'Back to Lab' : 'Preview Print Report'}
            </button>
            <button
              type="button"
              onClick={handlePrintPayload}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 transition-colors cursor-pointer"
            >
              <Printer className="w-3.5 h-3.5" />
              Print Payload Report
            </button>
          </div>
        )}
      </div>

      {showEmail && result && (
        <EmailReportPanel
          content={buildPayloadEmail({
            result,
            caseRef,
            analystName,
            organization,
          })}
          onClose={() => setShowEmail(false)}
        />
      )}

      {/* Screen Lab View */}
      {!printPreview && (
        <div className="no-print space-y-6">
          {/* Safety & Encryption Honesty Notice */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex items-start gap-3">
              <ShieldCheck className="w-4 h-4 text-emerald-700 dark:text-emerald-400 mt-0.5 shrink-0" />
              <div className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                <p className="font-semibold text-slate-900 dark:text-slate-100">
                  Zero-Execution Static Analysis
                </p>
                <p className="mt-0.5">
                  All payloads are handled as inert text with bounded length and layer limits.
                  Nothing is evaluated, rendered as HTML, or transmitted over the network.
                </p>
              </div>
            </div>
            <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex items-start gap-3">
              <Lock className="w-4 h-4 text-slate-600 dark:text-slate-400 mt-0.5 shrink-0" />
              <div className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                <p className="font-semibold text-slate-900 dark:text-slate-100">
                  Encoding vs. True Encryption
                </p>
                <p className="mt-0.5">
                  Reversible encodings (Base64, Hex, URL, UTF-16LE, ROT13, single-byte XOR) can be
                  decoded safely. Strong encryption (AES, RSA, ChaCha20) cannot be decrypted
                  without the secret key.
                </p>
              </div>
            </div>
          </div>

          {/* Auto-Detected Payloads from Log File */}
          {autoDetected.length > 0 && (
            <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-3">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Encoded Payloads Detected in Active Log ({autoDetected.length})
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {autoDetected.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setInput(item.rawInput);
                      setSourceTag(item.sourceLabel ?? 'Auto-detected from log');
                      setForceRot13(false);
                      setForceReverse(false);
                    }}
                    className="text-left p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 hover:border-slate-400 dark:hover:border-slate-600 transition-colors cursor-pointer"
                  >
                    <p className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                      {item.sourceLabel}
                    </p>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                      {item.encodingChain.join(' → ') || item.detectedLanguage} · Risk: {item.riskLevel}
                    </p>
                    <p className="mt-1.5 font-mono text-[11px] text-slate-600 dark:text-slate-400 truncate">
                      {item.rawInput}
                    </p>
                  </button>
                ))}
              </div>
            </section>
          )}

          {/* Input Area */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="font-semibold text-slate-900 dark:text-slate-100">
                  Training Samples:
                </span>
                {PAYLOAD_SAMPLES.map((s) => (
                  <button
                    key={s.id}
                    type="button"
                    onClick={() => {
                      setInput(s.payload);
                      setSourceTag(`Sample: ${s.label}`);
                      setForceRot13(false);
                      setForceReverse(false);
                      setShowXorScan(false);
                    }}
                    className="px-2.5 py-1 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    {s.label.split(' ')[0]} {s.id === 'ps-encoded' ? '-Enc' : s.id === 'double-url-sqli' ? 'URL' : s.id === 'php-base64' ? 'Base64' : s.id === 'hex-shell' ? 'Shell' : ''}
                  </button>
                ))}
              </div>
              {input && (
                <button
                  type="button"
                  onClick={() => {
                    setInput('');
                    setSourceTag('Manual Payload Input');
                    setForceRot13(false);
                    setForceReverse(false);
                    setShowXorScan(false);
                  }}
                  className="inline-flex items-center gap-1 text-xs text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  Clear
                </button>
              )}
            </div>

            <label htmlFor="payload-input" className="sr-only">
              Paste encoded or obfuscated payload string
            </label>
            <textarea
              id="payload-input"
              value={input}
              onChange={(e) => {
                setInput(e.target.value);
                setSourceTag('Manual Payload Input');
              }}
              rows={5}
              spellCheck={false}
              placeholder="Paste Base64, PowerShell -EncodedCommand, URL-encoded query, \xNN hex escapes, Unicode escapes, HTML entities, String.fromCharCode(), JWT, or obfuscated script text..."
              className="w-full rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 p-4 font-mono text-[12.5px] leading-relaxed text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-sky-600/30 resize-y"
            />

            {/* Optional Manual Decoder & Transform Toggles */}
            <div className="flex flex-wrap items-center justify-between gap-3 pt-1 text-xs">
              <div className="flex flex-wrap items-center gap-4">
                <label className="inline-flex items-center gap-2 text-slate-700 dark:text-slate-300">
                  <span className="font-medium">Mode:</span>
                  <select
                    value={forceMode}
                    onChange={(e) => setForceMode(e.target.value as DecoderForceMode)}
                    className="px-2.5 py-1 rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 text-xs text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-600/30"
                  >
                    <option value="auto">Auto-detect (multi-layer)</option>
                    <option value="base64">Force Base64 / Base64URL</option>
                    <option value="hex">Force Hexadecimal</option>
                    <option value="base32">Force Base32</option>
                    <option value="url">Force URL / Percent Decode</option>
                    <option value="binary">Force Binary (8-bit)</option>
                    <option value="ascii_dec">Force ASCII Decimal</option>
                  </select>
                </label>
                <label className="inline-flex items-center gap-2 cursor-pointer text-slate-700 dark:text-slate-300">
                  <input
                    type="checkbox"
                    checked={forceRot13}
                    onChange={(e) => setForceRot13(e.target.checked)}
                    className="rounded border-slate-300"
                  />
                  ROT13 first
                </label>
                <label className="inline-flex items-center gap-2 cursor-pointer text-slate-700 dark:text-slate-300">
                  <input
                    type="checkbox"
                    checked={forceReverse}
                    onChange={(e) => setForceReverse(e.target.checked)}
                    className="rounded border-slate-300"
                  />
                  Reverse first
                </label>
                <label className="inline-flex items-center gap-2 cursor-pointer text-slate-700 dark:text-slate-300">
                  <input
                    type="checkbox"
                    checked={defangMode}
                    onChange={(e) => setDefangMode(e.target.checked)}
                    className="rounded border-slate-300"
                  />
                  Defang IOCs
                </label>
              </div>

              <button
                type="button"
                onClick={() => setShowXorScan((v) => !v)}
                className="text-sky-700 dark:text-sky-400 font-medium hover:underline cursor-pointer"
              >
                {showXorScan ? 'Hide Single-Byte XOR Scan' : 'Try Single-Byte XOR Scan'}
              </button>
            </div>
          </div>

          {/* Optional XOR Candidate Scanner */}
          {showXorScan && input.trim() && (
            <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Single-Byte XOR Key Scan (0x01–0xFF)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Tests weak single-byte XOR keys (common in script droppers) and ranks readable printable results.
                </p>
              </div>
              {xorCandidates.length > 0 ? (
                <div className="divide-y divide-slate-100 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                  {xorCandidates.map((cand) => (
                    <div key={cand.keyHex} className="p-3 bg-slate-50 dark:bg-slate-950 text-xs space-y-1">
                      <p className="font-mono text-slate-700 dark:text-slate-300">
                        <strong>Key {cand.keyHex}</strong> (dec {cand.keyDec}) · Readability score {cand.score}
                      </p>
                      <pre className="font-mono text-[11px] text-slate-800 dark:text-slate-200 whitespace-pre-wrap break-all">
                        {cand.preview}
                      </pre>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  No single-byte XOR key produced high-readability text. The input may not be single-byte XOR encoded.
                </p>
              )}
            </section>
          )}

          {/* Clean empty state when no payload has been entered yet */}
          {!result && (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-8 text-center">
              <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Ready to decode safely (zero execution)
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1.5 max-w-lg mx-auto">
                Paste a Base64 string, full Apache/Nginx log entry, PowerShell -EncodedCommand,
                hex/URL-encoded snippet, or click any Training Sample above. The full decoded script
                will appear here immediately as plain, inert text.
              </p>
            </div>
          )}

          {/* Decoded Analysis Results */}
          {result && (
            <div className="space-y-6">
              {/* Summary Metrics Strip */}
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-px bg-slate-200 dark:bg-slate-800 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
                <div className="bg-white dark:bg-slate-900 p-4">
                  <p className="text-xs text-slate-500 dark:text-slate-400">Static Risk Level</p>
                  <p
                    className={`mt-1 text-lg font-bold ${
                      result.riskLevel === 'High'
                        ? 'text-red-700 dark:text-red-400'
                        : result.riskLevel === 'Medium'
                          ? 'text-amber-700 dark:text-amber-400'
                          : 'text-slate-900 dark:text-slate-100'
                    }`}
                  >
                    {result.riskLevel}
                  </p>
                </div>
                <div className="bg-white dark:bg-slate-900 p-4">
                  <p className="text-xs text-slate-500 dark:text-slate-400">Detected Structure</p>
                  <p className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
                    {result.detectedLanguage}
                  </p>
                </div>
                <div className="bg-white dark:bg-slate-900 p-4">
                  <p className="text-xs text-slate-500 dark:text-slate-400">Layers Unwrapped</p>
                  <p className="mt-1 font-mono text-lg font-bold tabular-nums text-slate-900 dark:text-slate-100">
                    {result.layers.length}
                  </p>
                </div>
                <div className="bg-white dark:bg-slate-900 p-4">
                  <p className="text-xs text-slate-500 dark:text-slate-400">Entropy (Raw → Decoded)</p>
                  <p className="mt-1 font-mono text-sm font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                    {result.rawEntropy} → {result.finalEntropy} bits
                  </p>
                </div>
              </div>

              {/* Final Decoded Script / Output (SHOWN FIRST so analysts see decoded code immediately) */}
              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
                <div className="px-5 py-3 border-b border-slate-100 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {result.wasTransformed
                        ? `Decoded Script / Output (Safe Inert Text — ${result.layers.length} layer${result.layers.length > 1 ? 's' : ''} unwrapped)`
                        : 'Decoded Output (No Encoding Layer Unwrapped — Raw Input Shown)'}
                    </span>
                    {result.encodingChain.length > 0 && (
                      <p className="text-[11px] font-mono text-sky-700 dark:text-sky-400 mt-0.5">
                        {result.encodingChain.join(' → ')}
                      </p>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={() => copyText(result.finalOutput, 'decoded-out')}
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
                  >
                    {copiedId === 'decoded-out' ? (
                      <Check className="w-3.5 h-3.5 text-emerald-600" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" />
                    )}
                    {copiedId === 'decoded-out' ? 'Copied' : 'Copy Text'}
                  </button>
                </div>
                {!result.wasTransformed && (
                  <p className="px-5 py-2.5 bg-amber-50 dark:bg-amber-950/30 border-b border-amber-100 dark:border-amber-900/40 text-xs text-amber-900 dark:text-amber-300">
                    No reversible encoding wrapper was auto-detected. If this is Base64, try selecting{' '}
                    <strong>Force Base64 / Base64URL</strong> in the <strong>Mode</strong> dropdown above
                    (or paste just the encoded token). Note: strong encryption (AES/RSA) cannot be decrypted without the key.
                  </p>
                )}
                <pre className="p-5 bg-slate-50 dark:bg-slate-950 font-mono text-[12.5px] leading-relaxed text-slate-900 dark:text-slate-100 overflow-x-auto whitespace-pre-wrap break-all">
                  {result.finalOutput}
                </pre>
              </div>

              {/* What This Script Was Intended To Do */}
              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-5">
                <div className="border-b border-slate-100 dark:border-slate-800 pb-3.5">
                  <p className="text-xs font-semibold text-sky-700 dark:text-sky-400">
                    Intent Summary (Plain-Language Static Assessment)
                  </p>
                  <h3 className="mt-1 text-lg font-bold text-slate-900 dark:text-slate-100">
                    {result.primaryObjective}
                  </h3>
                  <p className="mt-2 text-sm leading-relaxed text-slate-700 dark:text-slate-300">
                    {result.intentNarrative}
                  </p>
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                  <div className="space-y-2.5">
                    <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                      What the script appears to do step-by-step
                    </h4>
                    <ol className="space-y-2 text-xs leading-relaxed text-slate-700 dark:text-slate-300 list-decimal list-inside">
                      {result.probableSteps.map((step, i) => (
                        <li key={i} className="pb-1.5 border-b border-slate-100 dark:border-slate-800 last:border-0">
                          {step}
                        </li>
                      ))}
                    </ol>
                  </div>

                  <div className="space-y-2.5">
                    <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                      Recommended follow-up investigation steps
                    </h4>
                    <ul className="space-y-2 text-xs leading-relaxed text-slate-700 dark:text-slate-300">
                      {result.investigationChecklist.map((item, i) => (
                        <li key={i} className="pb-1.5 border-b border-slate-100 dark:border-slate-800 last:border-0">
                          • {item}
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>

                {result.notes.length > 0 && (
                  <ul className="space-y-1 text-xs text-amber-800 dark:text-amber-400 pt-3 border-t border-slate-100 dark:border-slate-800">
                    {result.notes.map((n, i) => (
                      <li key={i}>• {n}</li>
                    ))}
                  </ul>
                )}
              </div>

              {/* Extracted Artifacts for Further Investigation (Full-width triage table) */}
              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
                <div className="px-5 py-4 border-b border-slate-100 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      Artifacts to Investigate Further ({result.iocs.length})
                    </h3>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                      IPs, URLs, hostnames, ASNs, email IDs, hashes, CVEs, User-Agents, file paths, and registry keys found in this payload.
                    </p>
                  </div>
                  {result.iocs.length > 0 && (
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() =>
                          copyText(
                            result.iocs
                              .map((i) => `${i.type}: ${defangMode ? i.defanged : i.raw}`)
                              .join('\n'),
                            'copy-iocs'
                          )
                        }
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer"
                      >
                        {copiedId === 'copy-iocs' ? (
                          <Check className="w-3.5 h-3.5 text-emerald-600" />
                        ) : (
                          <Copy className="w-3.5 h-3.5" />
                        )}
                        {copiedId === 'copy-iocs' ? 'Copied List' : 'Copy List'}
                      </button>
                      {onSendArtifactsToInvestigate &&
                        result.iocs.some((i) =>
                          ['IPv4', 'IPv6', 'ASN', 'Domain', 'URL', 'Hash'].includes(i.type)
                        ) && (
                          <button
                            type="button"
                            onClick={() => {
                              const lines = result.iocs
                                .filter((i) =>
                                  ['IPv4', 'IPv6', 'ASN', 'Domain', 'URL', 'Hash'].includes(i.type)
                                )
                                .map((i) => i.raw)
                                .join('\n');
                              onSendArtifactsToInvestigate(lines, 'decoded-payload-artifacts.txt');
                            }}
                            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 transition-colors cursor-pointer"
                          >
                            Correlate in Relationships
                            <ArrowRight className="w-3.5 h-3.5" />
                          </button>
                        )}
                    </div>
                  )}
                </div>

                {result.iocs.length > 0 ? (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead>
                        <tr className="bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400">
                          <th className="py-2.5 px-4 font-semibold whitespace-nowrap">Type</th>
                          <th className="py-2.5 px-4 font-semibold">
                            Value ({defangMode ? 'Defanged' : 'Raw'})
                          </th>
                          <th className="py-2.5 px-4 font-semibold">Offline Context & Why Investigate</th>
                          <th className="py-2.5 px-4 font-semibold">Suggested Action</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                        {result.iocs.map((ioc, idx) => (
                          <tr key={idx} className="align-top hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                            <td className="py-3 px-4 font-medium text-slate-600 dark:text-slate-400 whitespace-nowrap">
                              {ioc.type}
                            </td>
                            <td className="py-3 px-4 font-mono text-[11.5px] font-medium text-slate-900 dark:text-slate-100 break-all max-w-[260px]">
                              {defangMode ? ioc.defanged : ioc.raw}
                            </td>
                            <td className="py-3 px-4 space-y-0.5 text-slate-700 dark:text-slate-300 max-w-[300px]">
                              {ioc.context && (
                                <p className="font-medium text-slate-900 dark:text-slate-100">
                                  {ioc.context}
                                </p>
                              )}
                              <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                                {ioc.whyInvestigate}
                              </p>
                            </td>
                            <td className="py-3 px-4 font-mono text-[11px] text-slate-700 dark:text-slate-300 max-w-[260px] break-words leading-relaxed">
                              {ioc.suggestedAction}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="p-6 text-xs text-slate-500 dark:text-slate-400">
                    No IPs, URLs, hostnames, ASNs, email IDs, hashes, CVEs, file paths, or registry
                    keys were found inside this payload.
                  </p>
                )}
              </div>

              {/* Layer-by-Layer Decode Trail */}
              {result.layers.length > 0 && (
                <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Step-by-Step Decoding Chain
                  </h3>
                  <div className="space-y-3">
                    {result.layers.map((layer) => (
                      <div
                        key={layer.step}
                        className="p-4 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-1.5 text-xs"
                      >
                        <div className="flex flex-wrap items-baseline justify-between gap-2">
                          <span className="font-semibold text-slate-900 dark:text-slate-100">
                            Layer {layer.step}: {layer.method}
                          </span>
                          <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                            Entropy {layer.entropyBefore} → {layer.entropyAfter} · {layer.outputLength} chars
                          </span>
                        </div>
                        <p className="text-slate-600 dark:text-slate-400">{layer.details}</p>
                        <pre className="mt-1.5 font-mono text-[11px] text-slate-800 dark:text-slate-200 whitespace-pre-wrap break-all bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded p-2.5">
                          {layer.output.slice(0, 800)}
                          {layer.output.length > 800 ? '…' : ''}
                        </pre>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Behavior Findings */}
              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-3">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Static Behavior Findings ({result.findings.length})
                </h3>
                {result.findings.length > 0 ? (
                  <ul className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
                    {result.findings.map((f, idx) => (
                      <li key={idx} className="py-3 first:pt-0 last:pb-0 space-y-1">
                        <div className="flex items-baseline justify-between gap-2">
                          <span className="font-semibold text-slate-900 dark:text-slate-100">
                            {f.label}
                          </span>
                          <span
                            className={`font-medium shrink-0 ${
                              f.severity === 'High'
                                ? 'text-red-700 dark:text-red-400'
                                : 'text-amber-700 dark:text-amber-400'
                            }`}
                          >
                            {f.severity}
                          </span>
                        </div>
                        <p className="text-slate-600 dark:text-slate-400">{f.explanation}</p>
                        <p className="font-mono text-[11px] text-slate-700 dark:text-slate-300">
                          Matched token: {f.evidence}
                        </p>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    No high-risk script, execution, or exploitation patterns matched offline rules.
                  </p>
                )}
              </div>

              {/* Evidence Integrity Hashes (Law Enforcement Chain of Custody) */}
              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-3">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Evidence Integrity & Chain of Custody (SHA-256)
                </h3>
                <dl className="space-y-2 text-xs font-mono">
                  <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-100 dark:border-slate-800">
                    <dt className="text-slate-500 dark:text-slate-400">Raw Input SHA-256 ({result.rawLength} chars)</dt>
                    <dd className="text-slate-900 dark:text-slate-100 break-all">{result.rawSha256}</dd>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <dt className="text-slate-500 dark:text-slate-400">Decoded Output SHA-256 ({result.finalLength} chars)</dt>
                    <dd className="text-slate-900 dark:text-slate-100 break-all">{result.finalSha256}</dd>
                  </div>
                </dl>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Dedicated Printable Payload Forensic Report */}
      {result && (
        <div className={printPreview ? 'block space-y-4' : 'hidden print-only'}>
          {printPreview && (
            <div className="no-print bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label htmlFor="pl-analyst" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Investigator / Officer Name
                </label>
                <input
                  id="pl-analyst"
                  type="text"
                  value={analystName}
                  onChange={(e) => setAnalystName(e.target.value)}
                  placeholder="Optional"
                  className="w-full px-3 py-2 text-xs rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="pl-org" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Agency / Unit / Organization
                </label>
                <input
                  id="pl-org"
                  type="text"
                  value={organization}
                  onChange={(e) => setOrganization(e.target.value)}
                  placeholder="Optional"
                  className="w-full px-3 py-2 text-xs rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100"
                />
              </div>
            </div>
          )}

          <article className="print-container bg-white text-slate-900 border border-slate-200 rounded-xl p-8 sm:p-10 space-y-6 shadow-sm">
            <header className="flex flex-wrap items-start justify-between gap-6 pb-5 border-b-2 border-slate-900">
              <div className="flex items-start gap-4">
                <ZetaLogo size={44} className="shrink-0" />
                <div>
                  <p className="text-xs font-semibold text-slate-500">
                    ZetaSHERLOCK · Static Payload Forensic Report
                  </p>
                  <h1 className="text-xl font-bold tracking-tight text-slate-900 mt-0.5">
                    Encoded Payload Examination & Integrity Record
                  </h1>
                  <p className="text-xs text-slate-600 mt-1">
                    Powered by Tekzilver · Offline Zero-Execution Analysis
                  </p>
                </div>
              </div>
              <dl className="text-xs text-right space-y-1 tabular-nums">
                <div>
                  <dt className="inline text-slate-500">Case Ref: </dt>
                  <dd className="inline font-mono font-semibold text-slate-900">{caseRef}</dd>
                </div>
                <div>
                  <dt className="inline text-slate-500">Analyzed: </dt>
                  <dd className="inline font-mono text-slate-800">{formatTimestamp(result.analyzedAt)}</dd>
                </div>
                {analystName && (
                  <div>
                    <dt className="inline text-slate-500">Examiner: </dt>
                    <dd className="inline font-medium text-slate-900">
                      {analystName}{organization ? `, ${organization}` : ''}
                    </dd>
                  </div>
                )}
              </dl>
            </header>

            <section className="space-y-2.5 print-avoid-break">
              <h2 className="text-xs font-bold uppercase tracking-wide text-slate-900">
                1. Intent Summary & Handling Attestation
              </h2>
              <p className="text-sm font-bold text-slate-900">{result.primaryObjective}</p>
              <p className="text-xs text-slate-700 leading-relaxed">{result.intentNarrative}</p>
              <div className="pt-1">
                <p className="text-[11px] font-semibold text-slate-800 mb-1">
                  Probable Script Action Sequence:
                </p>
                <ol className="list-decimal list-inside text-[11px] text-slate-700 space-y-0.5 leading-relaxed">
                  {result.probableSteps.map((s, i) => (
                    <li key={i}>{s}</li>
                  ))}
                </ol>
              </div>
              <p className="text-[10.5px] text-slate-600 bg-slate-50 border border-slate-200 rounded p-2.5">
                <strong>Handling Statement:</strong> This artifact was examined purely as inert text
                inside client-side browser memory. No scripts were executed, no external URLs were
                resolved, and no evidence left the examining workstation.
              </p>
            </section>

            <section className="space-y-2 print-avoid-break">
              <h2 className="text-xs font-bold uppercase tracking-wide text-slate-900">
                2. Chain-of-Custody Integrity Hashes (SHA-256)
              </h2>
              <table className="w-full text-left border border-slate-200 text-xs">
                <tbody className="divide-y divide-slate-200">
                  <tr>
                    <th className="py-2 px-3 bg-slate-50 font-semibold text-slate-700 w-44">Source</th>
                    <td className="py-2 px-3 text-slate-800">{result.sourceLabel ?? 'Manual input'}</td>
                  </tr>
                  <tr>
                    <th className="py-2 px-3 bg-slate-50 font-semibold text-slate-700">Raw SHA-256</th>
                    <td className="py-2 px-3 font-mono text-[10.5px] break-all">{result.rawSha256}</td>
                  </tr>
                  <tr>
                    <th className="py-2 px-3 bg-slate-50 font-semibold text-slate-700">Decoded SHA-256</th>
                    <td className="py-2 px-3 font-mono text-[10.5px] break-all">{result.finalSha256}</td>
                  </tr>
                  <tr>
                    <th className="py-2 px-3 bg-slate-50 font-semibold text-slate-700">Encoding Chain</th>
                    <td className="py-2 px-3 text-slate-800">
                      {result.encodingChain.length > 0 ? result.encodingChain.join(' → ') : 'None (literal text)'}
                    </td>
                  </tr>
                  <tr>
                    <th className="py-2 px-3 bg-slate-50 font-semibold text-slate-700">Risk / Structure</th>
                    <td className="py-2 px-3 text-slate-800">
                      {result.riskLevel} · {result.detectedLanguage} (Entropy {result.rawEntropy} → {result.finalEntropy})
                    </td>
                  </tr>
                </tbody>
              </table>
            </section>

            <section className="space-y-2 print-avoid-break">
              <h2 className="text-xs font-bold uppercase tracking-wide text-slate-900">
                3. Raw Evidence Input
              </h2>
              <pre className="text-[10.5px] font-mono bg-slate-50 border border-slate-200 rounded p-3 whitespace-pre-wrap break-all">
                {result.rawInput}
              </pre>
            </section>

            <section className="space-y-2 print-avoid-break">
              <h2 className="text-xs font-bold uppercase tracking-wide text-slate-900">
                4. Final Decoded Output (Inert Text)
              </h2>
              <pre className="text-[10.5px] font-mono bg-slate-50 border border-slate-200 rounded p-3 whitespace-pre-wrap break-all">
                {result.finalOutput}
              </pre>
            </section>

            {result.findings.length > 0 && (
              <section className="space-y-2 print-avoid-break">
                <h2 className="text-xs font-bold uppercase tracking-wide text-slate-900">
                  5. Static Behavior Findings
                </h2>
                <table className="w-full text-left border border-slate-200 text-xs">
                  <thead>
                    <tr className="bg-slate-100 border-b border-slate-200">
                      <th className="py-1.5 px-2.5 font-semibold">Severity</th>
                      <th className="py-1.5 px-2.5 font-semibold">Indicator</th>
                      <th className="py-1.5 px-2.5 font-semibold">Matched Token</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {result.findings.map((f, i) => (
                      <tr key={i}>
                        <td className="py-1.5 px-2.5 font-semibold">{f.severity}</td>
                        <td className="py-1.5 px-2.5">{f.label}</td>
                        <td className="py-1.5 px-2.5 font-mono text-[10.5px]">{f.evidence}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </section>
            )}

            {result.iocs.length > 0 && (
              <section className="space-y-2 print-avoid-break">
                <h2 className="text-xs font-bold uppercase tracking-wide text-slate-900">
                  6. Extracted Artifacts for Further Investigation
                </h2>
                <table className="w-full text-left border border-slate-200 text-xs">
                  <thead>
                    <tr className="bg-slate-100 border-b border-slate-200">
                      <th className="py-1.5 px-2.5 font-semibold whitespace-nowrap">Type</th>
                      <th className="py-1.5 px-2.5 font-semibold">Defanged Value</th>
                      <th className="py-1.5 px-2.5 font-semibold">Context / Why Investigate</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {result.iocs.map((ioc, i) => (
                      <tr key={i} className="align-top">
                        <td className="py-1.5 px-2.5 whitespace-nowrap">{ioc.type}</td>
                        <td className="py-1.5 px-2.5 font-mono text-[10.5px] break-all">{ioc.defanged}</td>
                        <td className="py-1.5 px-2.5 text-[10.5px] text-slate-700">
                          {ioc.context ? <strong>{ioc.context} — </strong> : null}
                          {ioc.whyInvestigate}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </section>
            )}

            <section className="space-y-1.5 print-avoid-break">
              <h2 className="text-xs font-bold uppercase tracking-wide text-slate-900">
                7. Recommended Follow-Up Investigation Checklist
              </h2>
              <ul className="list-disc list-inside text-[10.5px] text-slate-700 space-y-0.5 leading-relaxed">
                {result.investigationChecklist.map((c, i) => (
                  <li key={i}>{c}</li>
                ))}
              </ul>
            </section>

            <footer className="pt-5 border-t-2 border-slate-900 space-y-2 print-avoid-break">
              <p className="text-[11px] font-bold uppercase tracking-wide text-slate-900">
                MIT License &amp; Required Attribution
              </p>
              <p className="text-[10.5px] font-mono text-slate-700 bg-slate-50 border border-slate-200 rounded p-2.5">
                {attribution.plain}
              </p>
              <p className="text-[10.5px] text-slate-500 flex flex-wrap justify-between gap-2">
                <span>
                  ZetaSHERLOCK ·{' '}
                  <a
                    href={ZETASHERLOCK_GITHUB_URL}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="underline text-slate-700"
                  >
                    {ZETASHERLOCK_GITHUB_URL}
                  </a>
                </span>
                <span className="font-semibold text-slate-800">Powered by Tekzilver</span>
              </p>
            </footer>
          </article>
        </div>
      )}
    </div>
  );
}
