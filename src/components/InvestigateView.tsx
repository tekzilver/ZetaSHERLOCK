import { useRef, useState } from 'react';
import {
  ArrowRight,
  Check,
  Copy,
  FileText,
  Globe,
  RotateCcw,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { SAMPLE_CASES } from '../data/samples';
import {
  supportsLiveLookup,
  type LiveLookupResult,
} from '../engine/liveLookup';
import type { ActiveView, AnalysisResult, ForensicArtifact } from '../types/forensics';
import { formatArtifactType, formatLogFormat } from '../utils/formatters';
import { LiveLookupPanel } from './LiveLookupPanel';

interface InvestigateViewProps {
  rawInput: string;
  setRawInput: (v: string) => void;
  fileName: string;
  setFileName: (v: string) => void;
  onAnalyze: (input: string, fileName?: string, autoLive?: boolean) => void;
  onLoadSample: (content: string, fileName: string) => void;
  onNavigate: (view: ActiveView) => void;
  analysis: AnalysisResult | null;
  liveResults: Record<string, LiveLookupResult>;
  liveLoading: Record<string, boolean>;
  onRunLiveLookup: (art: ForensicArtifact, force?: boolean) => void;
  onAddResolvedIps: (ips: string[]) => void;
}

export function InvestigateView({
  rawInput,
  setRawInput,
  fileName,
  setFileName,
  onAnalyze,
  onLoadSample,
  onNavigate,
  analysis,
  liveResults,
  liveLoading,
  onRunLiveLookup,
  onAddResolvedIps,
}: InvestigateViewProps) {
  const [dragging, setDragging] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const summaryRef = useRef<HTMLElement | null>(null);

  const scrollToSummary = () => {
    setTimeout(() => {
      summaryRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, 60);
  };

  const copyCommand = (cmd: string) => {
    navigator.clipboard?.writeText(cmd).catch(() => {});
    setCopiedCmd(cmd);
    setTimeout(() => setCopiedCmd(null), 1500);
  };

  const handleFile = (file: File) => {
    setErrorMsg(null);
    if (file.size > 5 * 1024 * 1024) {
      setErrorMsg('File exceeds 5 MB browser limit. Split large logs before dropping.');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === 'string' ? reader.result : '';
      setRawInput(text);
      setFileName(file.name);
      onAnalyze(text, file.name);
      scrollToSummary();
    };
    reader.onerror = () => setErrorMsg('Could not read the selected file.');
    reader.readAsText(file);
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) {
      handleFile(file);
      return;
    }
    const droppedText = e.dataTransfer.getData('text/plain');
    if (droppedText) {
      setRawInput(droppedText);
      setFileName('');
      onAnalyze(droppedText);
      scrollToSummary();
    }
  };

  const handleRun = (autoLive = false) => {
    setErrorMsg(null);
    if (!rawInput.trim()) {
      setErrorMsg('Paste indicators or drop a log file before running analysis.');
      return;
    }
    onAnalyze(rawInput, fileName || undefined, autoLive);
    scrollToSummary();
  };

  const handleClear = () => {
    setRawInput('');
    setFileName('');
    setErrorMsg(null);
  };

  return (
    <div className="space-y-8">
      {/* Intro Heading */}
      <div className="max-w-3xl">
        <h2
          className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-slate-100"
          style={{ textWrap: 'balance' }}
        >
          Inspect and correlate any network or log artifact offline
        </h2>
        <p className="mt-2.5 text-sm sm:text-[15px] leading-relaxed text-slate-600 dark:text-slate-400">
          Drop a log file or paste domains, IP addresses, CIDR ranges, ASNs, or User-Agent strings.
          Run instant offline math &amp; correlation, or opt in to live open-source WHOIS (RDAP),
          DNS-over-HTTPS, and BGP/ASN lookups directly in your browser — no API keys, nothing saved.
        </p>
      </div>

      {/* Dropzone & Input Workbench */}
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={handleDrop}
        className={`rounded-xl border transition-colors duration-150 bg-white dark:bg-slate-900 p-5 sm:p-6 ${
          dragging
            ? 'border-sky-600 dark:border-sky-400 ring-2 ring-sky-600/15'
            : 'border-slate-200 dark:border-slate-800'
        }`}
      >
        <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-100 dark:border-slate-800">
          <div className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400">
            <span className="font-semibold text-slate-900 dark:text-slate-100">
              Evidence Input
            </span>
            <span aria-hidden="true">·</span>
            <span>Logs, IPs (v4/v6), CIDRs, ASNs, Hostnames, User-Agents</span>
            {fileName && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono text-slate-800 dark:text-slate-200 truncate max-w-[200px]">
                  {fileName}
                </span>
              </>
            )}
          </div>

          <div className="flex items-center gap-2">
            <input
              ref={fileInputRef}
              type="file"
              accept=".log,.txt,.csv,.tsv,.json,.jsonl,.syslog,.cef,.out,.err,text/*"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) handleFile(file);
                e.target.value = '';
              }}
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Upload className="w-3.5 h-3.5" />
              Upload File
            </button>
            {rawInput && (
              <button
                type="button"
                onClick={handleClear}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                Clear
              </button>
            )}
          </div>
        </div>

        <label htmlFor="evidence-textarea" className="sr-only">
          Paste logs, IP addresses, ASNs, user agents, or hostnames
        </label>
        <textarea
          id="evidence-textarea"
          value={rawInput}
          onChange={(e) => {
            setRawInput(e.target.value);
            if (fileName) setFileName('');
          }}
          onKeyDown={(e) => {
            if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
              e.preventDefault();
              handleRun(true);
            }
          }}
          placeholder={`Drop any .log / .txt / .json / .csv file here, or paste entries such as:\n\n8.8.8.8\n8.8.4.4\nAS15169\nAS396982\n198.51.100.14 - - [28/Dec/2026:14:21:08 +0000] "GET /.env HTTP/1.1" 404 162 "-" "curl/8.4.0"\nlogin-verify.paypa1-security.com`}
          rows={9}
          spellCheck={false}
          className="w-full mt-4 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 p-4 font-mono text-[13px] leading-relaxed text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-600 focus:outline-none focus:ring-2 focus:ring-sky-600/30 focus:border-sky-600 dark:focus:border-sky-400 resize-y"
        />

        {errorMsg && (
          <p className="mt-3 text-xs font-medium text-red-700 dark:text-red-400">
            {errorMsg}
          </p>
        )}

        <div className="mt-4 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <ShieldCheck className="w-4 h-4 text-slate-500 dark:text-slate-400 shrink-0" />
            <span>
              Live lookups are opt-in (free DoH, IANA/ARIN RDAP, RIPEstat) · Zero API keys · Volatile RAM only
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={() => handleRun(false)}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Analyze Offline
            </button>
            <button
              type="button"
              onClick={() => handleRun(true)}
              className="inline-flex items-center gap-2 px-5 py-2 text-xs font-semibold rounded-lg bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Globe className="w-3.5 h-3.5" />
              Analyze + Live WHOIS / DNS
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Live Summary Strip if analysis exists */}
      {analysis && (
        <section ref={summaryRef} className="space-y-4 scroll-mt-20">
          <div className="flex flex-wrap items-baseline justify-between gap-3">
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Investigation Summary
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                {analysis.totalLines} non-empty line{analysis.totalLines !== 1 ? 's' : ''}
                <span className="mx-1.5" aria-hidden="true">·</span>
                Formats: {analysis.detectedFormats.map(formatLogFormat).join(', ')}
              </p>
            </div>
            <div className="flex items-center gap-4 text-xs font-medium">
              <button
                type="button"
                onClick={() => onNavigate('artifacts')}
                className="text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
              >
                Inspect Artifacts
              </button>
              <button
                type="button"
                onClick={() => onNavigate('correlations')}
                className="text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
              >
                Open Relationship Lab
              </button>
              <button
                type="button"
                onClick={() => onNavigate('report')}
                className="text-slate-700 dark:text-slate-300 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
              >
                Print Report
              </button>
            </div>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-4 gap-px bg-slate-200 dark:bg-slate-800 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            {[
              {
                label: 'Unique Artifacts',
                value: analysis.artifacts.length,
                detail: `${analysis.summaryCounts.ipv4 + analysis.summaryCounts.ipv6} IPs · ${analysis.summaryCounts.asn} ASNs`,
              },
              {
                label: 'Relationships Evaluated',
                value: analysis.relationships.length,
                detail: `${analysis.relationships.filter((r) => r.strength === 'strong' || r.strength === 'exact').length} strong or exact links`,
              },
              {
                label: 'Subnet Clusters',
                value: analysis.subnetClusters.length,
                detail: `${analysis.subnetClusters.filter((c) => c.members.length > 1).length} shared /24 or /48 blocks`,
              },
              {
                label: 'Hosts & User-Agents',
                value: analysis.summaryCounts.hostname + analysis.summaryCounts.user_agent,
                detail: `${analysis.summaryCounts.hostname} hosts · ${analysis.summaryCounts.user_agent} UAs`,
              },
            ].map((stat) => (
              <div
                key={stat.label}
                className="bg-white dark:bg-slate-900 p-4 sm:p-5"
              >
                <p className="text-xs text-slate-500 dark:text-slate-400">{stat.label}</p>
                <p className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                  {stat.value}
                </p>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                  {stat.detail}
                </p>
              </div>
            ))}
          </div>

          {/* Quick Preview of Top Findings */}
          {analysis.relationships.length > 0 && (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-100 dark:border-slate-800 flex items-center justify-between gap-4">
                <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Notable Correlations Found
                </h4>
                <button
                  type="button"
                  onClick={() => onNavigate('correlations')}
                  className="text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
                >
                  View all {analysis.relationships.length}
                </button>
              </div>
              <div className="divide-y divide-slate-100 dark:divide-slate-800">
                {analysis.relationships.slice(0, 5).map((rel) => (
                  <button
                    key={rel.id}
                    type="button"
                    onClick={() => onNavigate('correlations')}
                    className="w-full text-left px-5 py-3.5 hover:bg-slate-50 dark:hover:bg-slate-800/60 transition-colors flex flex-wrap items-center justify-between gap-3 cursor-pointer"
                  >
                    <div className="min-w-0">
                      <p className="text-xs text-slate-500 dark:text-slate-400">
                        {rel.pairKind}
                        <span className="mx-1.5" aria-hidden="true">·</span>
                        <span
                          className={
                            rel.strength === 'strong' || rel.strength === 'exact'
                              ? 'text-emerald-700 dark:text-emerald-400 font-medium'
                              : rel.strength === 'moderate'
                                ? 'text-amber-700 dark:text-amber-400 font-medium'
                                : 'text-slate-600 dark:text-slate-400'
                          }
                        >
                          {rel.strength.charAt(0).toUpperCase() + rel.strength.slice(1)} link
                        </span>
                      </p>
                      <p className="text-sm font-medium text-slate-900 dark:text-slate-100 mt-0.5">
                        {rel.verdictTitle}
                      </p>
                      <p className="text-xs font-mono text-slate-600 dark:text-slate-400 mt-0.5 truncate max-w-2xl">
                        {rel.sourceValue} ↔ {rel.targetValue}
                      </p>
                    </div>
                    {rel.metricBadge && (
                      <span className="font-mono text-xs tabular-nums text-slate-600 dark:text-slate-300 whitespace-nowrap shrink-0">
                        {rel.metricBadge}
                      </span>
                    )}
                  </button>
                ))}
              </div>
            </div>
          )}

          {/* Full inline detail cards directly on Investigate for small/single lookups (no extra tab click needed) */}
          {analysis.artifacts.length > 0 && analysis.artifacts.length <= 6 && (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-100 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Offline Artifact Details ({analysis.artifacts.length})
                  </h4>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    Extracted immediately using embedded open-source RFC, IANA, RIR, and static rules.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => onNavigate('artifacts')}
                  className="text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Open full Artifacts tab
                </button>
              </div>
              <div className="divide-y divide-slate-100 dark:divide-slate-800">
                {analysis.artifacts.map((art) => (
                  <InlineArtifactDetail
                    key={art.id}
                    art={art}
                    copiedCmd={copiedCmd}
                    onCopyCmd={copyCommand}
                    liveResult={liveResults[art.id]}
                    liveLoading={Boolean(liveLoading[art.id])}
                    onRunLive={(force) => onRunLiveLookup(art, force)}
                    onAddResolvedIps={onAddResolvedIps}
                  />
                ))}
              </div>
            </div>
          )}

          {analysis.artifacts.length === 0 && (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 text-sm text-slate-600 dark:text-slate-400">
              No recognizable IPv4, IPv6, CIDR, ASN, hostname, hash, or User-Agent patterns were
              detected in the input. Try loading one of the sample investigations below.
            </div>
          )}

          {/* Auto-decoded payloads callout */}
          {analysis.decodedPayloads.length > 0 && (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl px-5 py-4 flex flex-wrap items-center justify-between gap-3">
              <div className="text-xs leading-relaxed">
                <p className="font-semibold text-slate-900 dark:text-slate-100">
                  {analysis.decodedPayloads.length} encoded payload{analysis.decodedPayloads.length > 1 ? 's' : ''} safely decoded statically
                </p>
                <p className="text-slate-500 dark:text-slate-400 mt-0.5">
                  Extracted from log entries without executing code. Review decoding chains, SHA-256 hashes, and defanged IOCs.
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('payloads')}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Open Payload Decoder
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          )}

          {/* Breakdown row */}
          {analysis.artifacts.length > 0 && (
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-slate-500 dark:text-slate-400">
              {(Object.keys(analysis.summaryCounts) as Array<keyof typeof analysis.summaryCounts>)
                .filter((k) => analysis.summaryCounts[k] > 0)
                .map((k) => (
                  <span key={k} className="tabular-nums">
                    {formatArtifactType(k)}: <strong className="text-slate-800 dark:text-slate-200 font-mono">{analysis.summaryCounts[k]}</strong>
                  </span>
                ))}
            </div>
          )}
        </section>
      )}

      {/* Sample Cases */}
      <section className="pt-2 border-t border-slate-200 dark:border-slate-800 space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Load a Sample Investigation
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Explore real parsing, subnet math, ASN correlation, and lookalike hostname detection instantly.
          </p>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {SAMPLE_CASES.map((sample) => (
            <button
              key={sample.id}
              type="button"
              onClick={() => {
                onLoadSample(sample.content, sample.fileName);
                scrollToSummary();
              }}
              className="text-left p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-slate-400 dark:hover:border-slate-600 transition-colors flex flex-col justify-between gap-3 cursor-pointer"
            >
              <div>
                <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                  <FileText className="w-3.5 h-3.5 shrink-0" />
                  <span className="font-mono truncate">{sample.fileName}</span>
                </div>
                <h4 className="mt-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {sample.label}
                </h4>
                <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                  {sample.description}
                </p>
              </div>
              <span className="text-xs font-medium text-sky-700 dark:text-sky-400 inline-flex items-center gap-1">
                Run sample <ArrowRight className="w-3 h-3" />
              </span>
            </button>
          ))}
        </div>
      </section>
    </div>
  );
}

function DetailRow({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="min-w-0">
      <dt className="text-[11px] text-slate-500 dark:text-slate-400">{label}</dt>
      <dd
        className={`text-xs text-slate-900 dark:text-slate-100 mt-0.5 break-all ${
          mono ? 'font-mono' : 'font-medium'
        }`}
      >
        {value}
      </dd>
    </div>
  );
}

function InlineArtifactDetail({
  art,
  copiedCmd,
  onCopyCmd,
  liveResult,
  liveLoading,
  onRunLive,
  onAddResolvedIps,
}: {
  art: ForensicArtifact;
  copiedCmd: string | null;
  onCopyCmd: (cmd: string) => void;
  liveResult: LiveLookupResult | undefined;
  liveLoading: boolean;
  onRunLive: (force?: boolean) => void;
  onAddResolvedIps: (ips: string[]) => void;
}) {
  const cliCommands: string[] = [];
  if (art.type === 'hostname') {
    cliCommands.push(`whois ${art.hostname?.registrableDomain ?? art.value}`);
    cliCommands.push(`dig ${art.value} A AAAA NS MX TXT +noall +answer`);
    cliCommands.push(`nslookup ${art.value}`);
  } else if (art.type === 'ipv4' || art.type === 'ipv6') {
    cliCommands.push(`whois ${art.value}`);
    cliCommands.push(`dig -x ${art.value} +short`);
  } else if (art.type === 'asn') {
    cliCommands.push(`whois -h whois.radb.net -- '-i origin ${art.value}'`);
  }

  return (
    <div className="p-5 space-y-3.5">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div className="min-w-0">
          <p className="text-xs font-medium text-sky-700 dark:text-sky-400">
            {formatArtifactType(art.type)}
          </p>
          <p className="text-base font-mono font-semibold text-slate-900 dark:text-slate-100 break-all mt-0.5">
            {art.value}
          </p>
        </div>
        <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums shrink-0">
          Line{art.lineNumbers.length > 1 ? 's' : ''} {art.lineNumbers.join(', ')}
        </span>
      </div>

      {art.ipv4 && (
        <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-6 gap-y-2.5">
          <DetailRow label="RFC Scope" value={`${art.ipv4.rfcScope} (${art.ipv4.rfcRef})`} />
          <DetailRow label="RIR Registry" value={`${art.ipv4.rir} · ${art.ipv4.rirDesignation}`} />
          <DetailRow
            label="Known Network / ASN"
            value={
              art.ipv4.knownPrefix
                ? `${art.ipv4.knownPrefix.org} (AS${art.ipv4.knownPrefix.asn}) · ${art.ipv4.knownPrefix.cidr}`
                : 'Not in embedded public-prefix snapshot'
            }
          />
          <DetailRow label="Reverse DNS (PTR)" value={art.ipv4.ptr} mono />
          <DetailRow label="Decimal / Hex" value={`${art.ipv4.decimal} / ${art.ipv4.hex}`} mono />
          <DetailRow label="Binary Octets" value={art.ipv4.binaryOctets.join('.')} mono />
        </dl>
      )}

      {art.ipv6 && (
        <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-6 gap-y-2.5">
          <DetailRow label="RFC Scope" value={`${art.ipv6.rfcScope} (${art.ipv6.rfcRef})`} />
          <DetailRow label="RIR Registry" value={art.ipv6.rir} />
          <DetailRow
            label="Known Network / ASN"
            value={
              art.ipv6.knownPrefix
                ? `${art.ipv6.knownPrefix.org} (AS${art.ipv6.knownPrefix.asn})`
                : 'Not in embedded public-prefix snapshot'
            }
          />
          <DetailRow label="Expanded Form" value={art.ipv6.expanded} mono />
          <DetailRow label="/48 Site · /64 LAN" value={`${art.ipv6.prefix48} · ${art.ipv6.prefix64}`} mono />
          <DetailRow label="Reverse DNS (PTR)" value={art.ipv6.ptr} mono />
        </dl>
      )}

      {art.cidr && (
        <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-6 gap-y-2.5">
          <DetailRow label="Network Address" value={art.cidr.networkAddress} mono />
          <DetailRow label="Broadcast Address" value={art.cidr.broadcastAddress ?? 'N/A (IPv6)'} mono />
          <DetailRow label="Netmask" value={art.cidr.netmask ?? `/${art.cidr.prefixLength}`} mono />
          <DetailRow label="First / Last Usable" value={`${art.cidr.firstUsable ?? '—'} → ${art.cidr.lastUsable ?? '—'}`} mono />
          <DetailRow label="Total / Usable" value={`${art.cidr.totalAddresses} / ${art.cidr.usableAddresses}`} mono />
          <DetailRow label="RIR / Scope" value={`${art.cidr.rir} · ${art.cidr.rfcScope}`} />
        </dl>
      )}

      {art.asn && (
        <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-6 gap-y-2.5">
          <DetailRow
            label="Organization"
            value={art.asn.inLocalCatalog ? (art.asn.org ?? 'Known') : 'Not in offline catalog — run live WHOIS'}
          />
          <DetailRow label="RIR Registry" value={art.asn.rir} />
          <DetailRow label="Bit Size" value={art.asn.bitSize} />
          <DetailRow label="IANA Block" value={art.asn.ianaBlock} />
          {art.asn.country && <DetailRow label="Country" value={art.asn.country} />}
          {art.asn.category && <DetailRow label="Category" value={art.asn.category} />}
          {art.asn.notes && (
            <div className="sm:col-span-2 lg:col-span-3">
              <DetailRow label="Attribution Notes" value={art.asn.notes} />
            </div>
          )}
        </dl>
      )}

      {art.hostname && (
        <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-6 gap-y-2.5">
          <DetailRow label="Registrable Domain (eTLD+1)" value={art.hostname.registrableDomain} mono />
          <DetailRow label="TLD" value={`.${art.hostname.tld}`} mono />
          <DetailRow label="Subdomain" value={art.hostname.subdomain || '(none — apex domain)'} mono />
          <DetailRow label="Label Depth" value={String(art.hostname.depth)} mono />
          <DetailRow
            label="Shannon Entropy"
            value={`${art.hostname.entropy} — ${art.hostname.entropyAssessment}`}
          />
          <DetailRow
            label="Flags"
            value={
              [
                art.hostname.isPunycode ? 'Punycode (IDN)' : null,
                art.hostname.hasNonAscii ? 'Non-ASCII chars' : null,
                art.hostname.isLocalInternal ? 'Local/internal TLD' : null,
                art.hostname.suspiciousKeywords.length > 0
                  ? `Keywords: ${art.hostname.suspiciousKeywords.join(', ')}`
                  : null,
              ]
                .filter(Boolean)
                .join(' · ') || 'No lexical anomalies detected'
            }
          />
        </dl>
      )}

      {art.userAgent && (
        <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-6 gap-y-2.5">
          <DetailRow label="Browser / Client" value={`${art.userAgent.browser} ${art.userAgent.browserVersion}`.trim()} />
          <DetailRow label="OS / Engine" value={`${art.userAgent.os} · ${art.userAgent.engine}`} />
          <DetailRow label="Device Type" value={art.userAgent.deviceType} />
          <DetailRow label="Assessment" value={art.userAgent.riskHint} />
          {art.userAgent.anomalies.length > 0 && (
            <div className="sm:col-span-2">
              <DetailRow label="Anomalies" value={art.userAgent.anomalies.join(' · ')} />
            </div>
          )}
        </dl>
      )}

      {art.hash && (
        <dl className="grid grid-cols-1 sm:grid-cols-3 gap-x-6 gap-y-2.5">
          <DetailRow label="Algorithm" value={art.hash.algorithm} />
          <DetailRow label="Hex Length" value={`${art.hash.length} chars`} mono />
          <DetailRow label="Shannon Entropy" value={String(art.hash.entropy)} mono />
        </dl>
      )}

      {supportsLiveLookup(art) && (
        <div className="pt-2.5 border-t border-slate-100 dark:border-slate-800">
          <LiveLookupPanel
            result={liveResult}
            loading={liveLoading}
            onRun={onRunLive}
            onAddResolvedIps={onAddResolvedIps}
            label="Pull Live WHOIS / DNS / ASN"
          />
        </div>
      )}

      {cliCommands.length > 0 && (
        <div className="pt-2.5 border-t border-slate-100 dark:border-slate-800 space-y-2">
          <p className="text-[11px] text-slate-500 dark:text-slate-400">
            Prefer terminal lookups? Copy one of these local CLI commands:
          </p>
          <div className="flex flex-wrap gap-2">
            {cliCommands.map((cmd) => (
              <button
                key={cmd}
                type="button"
                onClick={() => onCopyCmd(cmd)}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-mono rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:border-slate-400 dark:hover:border-slate-600 transition-colors cursor-pointer"
              >
                {copiedCmd === cmd ? (
                  <Check className="w-3 h-3 text-emerald-600 shrink-0" />
                ) : (
                  <Copy className="w-3 h-3 text-slate-400 shrink-0" />
                )}
                <span>{cmd}</span>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
