import { useMemo, useState } from 'react';
import { Check, Copy, Search, Terminal } from 'lucide-react';
import {
  supportsLiveLookup,
  type LiveLookupResult,
} from '../engine/liveLookup';
import { useI18n } from '../i18n/I18nContext';
import type { AnalysisResult, ArtifactType, ForensicArtifact } from '../types/forensics';
import { LiveLookupPanel } from './LiveLookupPanel';

interface ArtifactsViewProps {
  analysis: AnalysisResult | null;
  onGoInvestigate: () => void;
  liveResults: Record<string, LiveLookupResult>;
  liveLoading: Record<string, boolean>;
  onRunLiveLookup: (art: ForensicArtifact, force?: boolean) => void;
  onAddResolvedIps: (ips: string[]) => void;
}

const FILTER_IDS: Array<'all' | ArtifactType> = [
  'all',
  'ipv4',
  'ipv6',
  'payload',
  'url',
  'hostname',
  'file_path',
  'cidr',
  'asn',
  'hash',
  'user_agent',
];

export function ArtifactsView({
  analysis,
  onGoInvestigate,
  liveResults,
  liveLoading,
  onRunLiveLookup,
  onAddResolvedIps,
}: ArtifactsViewProps) {
  const { t } = useI18n();
  const [filter, setFilter] = useState<'all' | ArtifactType>('all');
  const [query, setQuery] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  const filtered = useMemo(() => {
    if (!analysis) return [];
    const q = query.trim().toLowerCase();
    return analysis.artifacts.filter((a) => {
      if (filter !== 'all' && a.type !== filter) return false;
      if (!q) return true;
      return (
        a.value.toLowerCase().includes(q) ||
        a.displayLabel.toLowerCase().includes(q) ||
        a.summary.toLowerCase().includes(q) ||
        a.tags.some((t) => t.toLowerCase().includes(q))
      );
    });
  }, [analysis, filter, query]);

  const selected: ForensicArtifact | null = useMemo(() => {
    if (!filtered.length) return null;
    if (selectedId) {
      const found = filtered.find((a) => a.id === selectedId);
      if (found) return found;
    }
    return filtered[0];
  }, [filtered, selectedId]);

  const copyText = (text: string, id: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedCmd(id);
    setTimeout(() => setCopiedCmd(null), 1600);
  };

  if (!analysis || analysis.artifacts.length === 0) {
    return (
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-10 text-center max-w-xl mx-auto mt-8">
        <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
          {t.artifacts.emptyTitle}
        </h2>
        <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
          {t.artifacts.emptyBody}
        </p>
        <button
          type="button"
          onClick={onGoInvestigate}
          className="mt-5 px-4 py-2 text-xs font-semibold rounded-lg bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 transition-colors cursor-pointer"
        >
          {t.common.goToInvestigate}
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            {t.artifacts.title}
          </h2>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1 tabular-nums">
            {filtered.length} / {analysis.artifacts.length} {t.artifacts.shownSuffix}
          </p>
        </div>

        <div className="relative w-full sm:w-72">
          <Search className="w-4 h-4 text-slate-400 absolute start-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t.artifacts.searchPlaceholder}
            className="w-full ps-9 pe-3 py-2 text-xs rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-sky-600/30"
          />
        </div>
      </div>

      {/* Interactive Filter Segmented Bar */}
      <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg w-fit">
        {FILTER_IDS.map((id) => {
          const count =
            id === 'all'
              ? analysis.artifacts.length
              : analysis.summaryCounts[id];
          if (id !== 'all' && count === 0) return null;
          const active = filter === id;
          const label = id === 'all' ? t.common.all : t.artifactTypes[id];
          return (
            <button
              key={id}
              type="button"
              onClick={() => setFilter(id)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 tabular-nums cursor-pointer ${
                active
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-sm'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              {label} ({count})
            </button>
          );
        })}
      </div>

      {/* Split Table + Detail Panel */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Artifact List Table */}
        <div className="lg:col-span-7 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/50 text-xs font-semibold text-slate-600 dark:text-slate-400">
                  <th className="py-2.5 px-4">{t.artifacts.colType}</th>
                  <th className="py-2.5 px-4">{t.artifacts.colArtifact}</th>
                  <th className="py-2.5 px-4 text-end">{t.artifacts.colHits}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {filtered.map((item) => {
                  const isActive = selected?.id === item.id;
                  return (
                    <tr
                      key={item.id}
                      onClick={() => setSelectedId(item.id)}
                      className={`cursor-pointer transition-colors ${
                        isActive
                          ? 'bg-sky-50/80 dark:bg-sky-950/40'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                      }`}
                    >
                      <td className="py-3 px-4 text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap align-top">
                        <div>{t.artifactTypes[item.type]}</div>
                        {item.origin === 'decoded_payload' && (
                          <div className="text-[10px] font-medium text-red-700 dark:text-red-400 mt-0.5">
                            {t.origin.decoded_payload}
                          </div>
                        )}
                        {item.origin === 'http_request' && (
                          <div className="text-[10px] font-medium text-indigo-700 dark:text-indigo-400 mt-0.5">
                            {t.origin.http_request}
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-4 min-w-0">
                        <p className="font-mono text-[13px] font-medium text-slate-900 dark:text-slate-100 break-all">
                          {item.type === 'user_agent'
                            ? item.displayLabel
                            : item.url?.defanged ?? item.value}
                        </p>
                        <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 line-clamp-1">
                          {item.summary}
                        </p>
                      </td>
                      <td className="py-3 px-4 text-end font-mono text-xs tabular-nums text-slate-700 dark:text-slate-300 whitespace-nowrap align-top">
                        {item.count}
                      </td>
                    </tr>
                  );
                })}
                {filtered.length === 0 && (
                  <tr>
                    <td
                      colSpan={3}
                      className="py-8 px-4 text-center text-sm text-slate-500 dark:text-slate-400"
                    >
                      {t.artifacts.noMatches}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Detailed Inspector Panel */}
        <div className="lg:col-span-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-5 lg:sticky lg:top-20">
          {selected ? (
            <>
              <div className="border-b border-slate-100 dark:border-slate-800 pb-4">
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {t.artifactTypes[selected.type]}
                  <span className="mx-1.5" aria-hidden="true">·</span>
                  <span className="tabular-nums">
                    {selected.count}
                  </span>
                  <span className="mx-1.5" aria-hidden="true">·</span>
                  <span className="tabular-nums">
                    L{selected.lineNumbers.slice(0, 6).join(', ')}
                    {selected.lineNumbers.length > 6 ? '…' : ''}
                  </span>
                </p>
                <h3 className="mt-1.5 font-mono text-base font-semibold text-slate-900 dark:text-slate-100 break-all">
                  {selected.url?.defanged ?? selected.value}
                </h3>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                  {selected.summary}
                </p>
                {selected.originDetail && (
                  <p className="mt-1.5 text-[11px] font-medium text-slate-500 dark:text-slate-400">
                    {t.artifacts.sourceLabel}: {selected.originDetail}
                  </p>
                )}
              </div>

              {/* IPv4 details */}
              {selected.ipv4 && (
                <div className="space-y-4">
                  <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-xs">
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Scope / RFC</dt>
                      <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                        {selected.ipv4.rfcScope} ({selected.ipv4.rfcRef})
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">RIR Allocation</dt>
                      <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                        {selected.ipv4.rir}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Class / Default Mask</dt>
                      <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                        Class {selected.ipv4.ipClass} · {selected.ipv4.defaultMask}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Decimal / Hex</dt>
                      <dd className="mt-0.5 font-mono tabular-nums text-slate-900 dark:text-slate-100">
                        {selected.ipv4.decimal} · {selected.ipv4.hex}
                      </dd>
                    </div>
                    <div className="col-span-2">
                      <dt className="text-slate-500 dark:text-slate-400">Reverse DNS (PTR)</dt>
                      <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100 break-all">
                        {selected.ipv4.ptr}
                      </dd>
                    </div>
                    <div className="col-span-2">
                      <dt className="text-slate-500 dark:text-slate-400">Binary Representation (32-bit)</dt>
                      <dd className="mt-1 font-mono text-[11px] bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md px-3 py-2 text-slate-800 dark:text-slate-200 break-all">
                        {selected.ipv4.binaryFull}
                      </dd>
                    </div>
                  </dl>

                  {selected.ipv4.knownPrefix && (
                    <div className="pt-3 border-t border-slate-100 dark:border-slate-800 text-xs space-y-1">
                      <p className="font-semibold text-slate-900 dark:text-slate-100">
                        Published Open-Source Prefix Match
                      </p>
                      <p className="font-mono text-slate-700 dark:text-slate-300">
                        {selected.ipv4.knownPrefix.cidr} · AS{selected.ipv4.knownPrefix.asn} · {selected.ipv4.knownPrefix.org}
                      </p>
                      <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                        {selected.ipv4.knownPrefix.notes}
                      </p>
                      <p className="text-slate-500 dark:text-slate-500">
                        Source: {selected.ipv4.knownPrefix.source}
                      </p>
                    </div>
                  )}

                  <OfflineCommand
                    cmd={`whois -h whois.cymru.com " -v ${selected.value}"`}
                    label="Verify live ASN/prefix offline CLI"
                    copied={copiedCmd === 'cmd1'}
                    onCopy={() => copyText(`whois -h whois.cymru.com " -v ${selected.value}"`, 'cmd1')}
                  />
                </div>
              )}

              {/* IPv6 details */}
              {selected.ipv6 && (
                <div className="space-y-4">
                  <dl className="grid grid-cols-1 gap-y-3 text-xs">
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Expanded (128-bit)</dt>
                      <dd className="mt-0.5 font-mono text-[11px] text-slate-900 dark:text-slate-100 break-all">
                        {selected.ipv6.expanded}
                      </dd>
                    </div>
                    <div className="grid grid-cols-2 gap-4">
                      <div>
                        <dt className="text-slate-500 dark:text-slate-400">Scope</dt>
                        <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                          {selected.ipv6.rfcScope}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-slate-500 dark:text-slate-400">RIR</dt>
                        <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                          {selected.ipv6.rir}
                        </dd>
                      </div>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Standard Prefixes</dt>
                      <dd className="mt-1 font-mono text-[11px] space-y-0.5 text-slate-800 dark:text-slate-200">
                        <div>/32 ISP: {selected.ipv6.prefix32}</div>
                        <div>/48 Site: {selected.ipv6.prefix48}</div>
                        <div>/64 LAN: {selected.ipv6.prefix64}</div>
                      </dd>
                    </div>
                    {selected.ipv6.embeddedIpv4 && (
                      <div>
                        <dt className="text-slate-500 dark:text-slate-400">Embedded IPv4</dt>
                        <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                          {selected.ipv6.embeddedIpv4}
                        </dd>
                      </div>
                    )}
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Reverse DNS (PTR)</dt>
                      <dd className="mt-0.5 font-mono text-[10px] text-slate-700 dark:text-slate-300 break-all">
                        {selected.ipv6.ptr}
                      </dd>
                    </div>
                  </dl>
                  {selected.ipv6.knownPrefix && (
                    <div className="pt-3 border-t border-slate-100 dark:border-slate-800 text-xs space-y-1">
                      <p className="font-semibold text-slate-900 dark:text-slate-100">
                        Published Prefix Match
                      </p>
                      <p className="font-mono text-slate-700 dark:text-slate-300">
                        {selected.ipv6.knownPrefix.cidr} · AS{selected.ipv6.knownPrefix.asn} · {selected.ipv6.knownPrefix.org}
                      </p>
                      <p className="text-slate-600 dark:text-slate-400">{selected.ipv6.knownPrefix.notes}</p>
                    </div>
                  )}
                </div>
              )}

              {/* CIDR details */}
              {selected.cidr && (
                <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-xs">
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Network Address</dt>
                    <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">{selected.cidr.networkAddress}</dd>
                  </div>
                  {selected.cidr.broadcastAddress && (
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Broadcast</dt>
                      <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">{selected.cidr.broadcastAddress}</dd>
                    </div>
                  )}
                  {selected.cidr.netmask && (
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Netmask</dt>
                      <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">{selected.cidr.netmask}</dd>
                    </div>
                  )}
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Total Addresses</dt>
                    <dd className="mt-0.5 font-mono tabular-nums text-slate-900 dark:text-slate-100">{selected.cidr.totalAddresses}</dd>
                  </div>
                  {selected.cidr.firstUsable && selected.cidr.lastUsable && (
                    <div className="col-span-2">
                      <dt className="text-slate-500 dark:text-slate-400">Usable Host Range</dt>
                      <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                        {selected.cidr.firstUsable} — {selected.cidr.lastUsable} ({selected.cidr.usableAddresses})
                      </dd>
                    </div>
                  )}
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">RIR</dt>
                    <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">{selected.cidr.rir}</dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Scope</dt>
                    <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">{selected.cidr.rfcScope}</dd>
                  </div>
                </dl>
              )}

              {/* ASN details */}
              {selected.asn && (
                <div className="space-y-4">
                  <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-xs">
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Number Format</dt>
                      <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">{selected.asn.bitSize}</dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">RIR</dt>
                      <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">{selected.asn.rir}</dd>
                    </div>
                    <div className="col-span-2">
                      <dt className="text-slate-500 dark:text-slate-400">IANA Allocation Block</dt>
                      <dd className="mt-0.5 text-slate-900 dark:text-slate-100">
                        {selected.asn.ianaBlock}{selected.asn.rfcRef ? ` (${selected.asn.rfcRef})` : ''}
                      </dd>
                    </div>
                    {selected.asn.inLocalCatalog ? (
                      <>
                        <div className="col-span-2">
                          <dt className="text-slate-500 dark:text-slate-400">Organization</dt>
                          <dd className="mt-0.5 font-semibold text-slate-900 dark:text-slate-100">
                            {selected.asn.org} ({selected.asn.country})
                          </dd>
                        </div>
                        <div className="col-span-2">
                          <dt className="text-slate-500 dark:text-slate-400">Role & Services</dt>
                          <dd className="mt-0.5 text-slate-700 dark:text-slate-300">
                            {selected.asn.category} · {selected.asn.commonServices}
                          </dd>
                        </div>
                        <div className="col-span-2">
                          <dt className="text-slate-500 dark:text-slate-400">Attribution Notes</dt>
                          <dd className="mt-0.5 text-slate-600 dark:text-slate-400 leading-relaxed">
                            {selected.asn.notes}
                          </dd>
                        </div>
                      </>
                    ) : (
                      <div className="col-span-2 text-slate-600 dark:text-slate-400 leading-relaxed bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg p-3">
                        Not listed in ZetaSHERLOCK’s offline catalog of major global ASNs. Rather than
                        guessing ownership without an API, verify this ASN directly using the RIR
                        WHOIS command below.
                      </div>
                    )}
                  </dl>
                  <OfflineCommand
                    cmd={`whois -h whois.radb.net ${selected.asn.formatted}`}
                    label="Query IRR / RADb from terminal"
                    copied={copiedCmd === 'asn-cmd'}
                    onCopy={() => copyText(`whois -h whois.radb.net ${selected.asn!.formatted}`, 'asn-cmd')}
                  />
                </div>
              )}

              {/* Hostname details */}
              {selected.hostname && (
                <div className="space-y-4">
                  <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-xs">
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Registrable Root (eTLD+1)</dt>
                      <dd className="mt-0.5 font-mono font-medium text-slate-900 dark:text-slate-100">
                        {selected.hostname.registrableDomain}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">TLD / Depth</dt>
                      <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                        .{selected.hostname.tld} · {selected.hostname.depth} labels
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Subdomain</dt>
                      <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100 break-all">
                        {selected.hostname.subdomain || '— (apex)'}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Shannon Entropy</dt>
                      <dd className="mt-0.5 font-mono tabular-nums text-slate-900 dark:text-slate-100">
                        {selected.hostname.entropy} bits/char
                      </dd>
                    </div>
                    <div className="col-span-2">
                      <dt className="text-slate-500 dark:text-slate-400">Lexical Assessment</dt>
                      <dd className="mt-0.5 text-slate-800 dark:text-slate-200">
                        {selected.hostname.entropyAssessment}
                        {selected.hostname.isPunycode ? ' · Contains Punycode (xn--)' : ''}
                        {selected.hostname.hasNonAscii ? ' · Contains non-ASCII characters (homoglyph risk)' : ''}
                      </dd>
                    </div>
                    {selected.hostname.suspiciousKeywords.length > 0 && (
                      <div className="col-span-2">
                        <dt className="text-slate-500 dark:text-slate-400">Notable Tokens / Indicators</dt>
                        <dd className="mt-0.5 font-mono text-amber-800 dark:text-amber-400">
                          {selected.hostname.suspiciousKeywords.join(', ')}
                        </dd>
                      </div>
                    )}
                  </dl>
                  <OfflineCommand
                    cmd={`dig +short A ${selected.hostname.normalized} AAAA ${selected.hostname.normalized}`}
                    label="Resolve DNS locally"
                    copied={copiedCmd === 'dns-cmd'}
                    onCopy={() =>
                      copyText(
                        `dig +short A ${selected.hostname!.normalized} AAAA ${selected.hostname!.normalized}`,
                        'dns-cmd'
                      )
                    }
                  />
                </div>
              )}

              {/* User-Agent details */}
              {selected.userAgent && (
                <div className="space-y-4">
                  <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-xs">
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Client / Browser</dt>
                      <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                        {selected.userAgent.browser} {selected.userAgent.browserVersion !== '—' ? selected.userAgent.browserVersion : ''}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Device Class</dt>
                      <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                        {selected.userAgent.deviceType}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Operating System</dt>
                      <dd className="mt-0.5 text-slate-900 dark:text-slate-100">{selected.userAgent.os}</dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Engine</dt>
                      <dd className="mt-0.5 text-slate-900 dark:text-slate-100">{selected.userAgent.engine}</dd>
                    </div>
                    <div className="col-span-2">
                      <dt className="text-slate-500 dark:text-slate-400">Assessment</dt>
                      <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                        {selected.userAgent.riskHint}
                      </dd>
                    </div>
                    {selected.userAgent.signatureMatch && (
                      <div className="col-span-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg p-3 space-y-1">
                        <p className="font-semibold text-slate-900 dark:text-slate-100">
                          Matched Signature: {selected.userAgent.signatureMatch.name}
                        </p>
                        <p className="text-slate-600 dark:text-slate-400">
                          {selected.userAgent.signatureMatch.category} — {selected.userAgent.signatureMatch.notes}
                        </p>
                      </div>
                    )}
                    {selected.userAgent.anomalies.length > 0 && (
                      <div className="col-span-2 space-y-1">
                        <dt className="text-amber-800 dark:text-amber-400 font-semibold">Header Anomalies</dt>
                        {selected.userAgent.anomalies.map((an, i) => (
                          <dd key={i} className="text-slate-700 dark:text-slate-300 leading-relaxed">
                            • {an}
                          </dd>
                        ))}
                      </div>
                    )}
                  </dl>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                    Note: User-Agent headers are client-supplied and trivially spoofed. Never attribute
                    identity solely on a User-Agent string.
                  </p>
                </div>
              )}

              {/* Hash details */}
              {selected.hash && (
                <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-xs">
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Algorithm</dt>
                    <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">{selected.hash.algorithm}</dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Hex Length / Entropy</dt>
                    <dd className="mt-0.5 font-mono tabular-nums text-slate-900 dark:text-slate-100">
                      {selected.hash.length} chars · {selected.hash.entropy} bits
                    </dd>
                  </div>
                </dl>
              )}

              {/* Decoded Payload details */}
              {selected.payload && (
                <div className="space-y-3 text-xs">
                  <dl className="grid grid-cols-2 gap-x-4 gap-y-3">
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Risk Level</dt>
                      <dd
                        className={`mt-0.5 font-semibold ${
                          selected.payload.riskLevel === 'High'
                            ? 'text-red-700 dark:text-red-400'
                            : selected.payload.riskLevel === 'Medium'
                              ? 'text-amber-700 dark:text-amber-400'
                              : 'text-slate-900 dark:text-slate-100'
                        }`}
                      >
                        {selected.payload.riskLevel}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Language / Format</dt>
                      <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                        {selected.payload.detectedLanguage}
                      </dd>
                    </div>
                    <div className="col-span-2">
                      <dt className="text-slate-500 dark:text-slate-400">Encoding Layers Unwrapped</dt>
                      <dd className="mt-0.5 font-mono text-[11px] text-slate-800 dark:text-slate-200">
                        {selected.payload.encodingChain.join(' → ') || 'Literal / static text'}
                      </dd>
                    </div>
                    <div className="col-span-2">
                      <dt className="text-slate-500 dark:text-slate-400">Static Intent Summary</dt>
                      <dd className="mt-0.5 text-slate-700 dark:text-slate-300 leading-relaxed">
                        {selected.payload.intentNarrative}
                      </dd>
                    </div>
                    {selected.payload.findingLabels.length > 0 && (
                      <div className="col-span-2">
                        <dt className="text-slate-500 dark:text-slate-400">Matched Behaviors</dt>
                        <dd className="mt-1 space-y-1 text-slate-700 dark:text-slate-300">
                          {selected.payload.findingLabels.map((lbl, i) => (
                            <div key={i}>• {lbl}</div>
                          ))}
                        </dd>
                      </div>
                    )}
                    <div className="col-span-2">
                      <dt className="text-slate-500 dark:text-slate-400">Decoded SHA-256</dt>
                      <dd className="mt-0.5 font-mono text-[10.5px] text-slate-700 dark:text-slate-300 break-all">
                        {selected.payload.finalSha256}
                      </dd>
                    </div>
                  </dl>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">
                    Open the Payload Decoder tab to inspect the full decoded script text, layer breakdown, and printable Payload Forensic Report.
                  </p>
                </div>
              )}

              {/* URL details */}
              {selected.url && (
                <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-xs">
                  <div className="col-span-2">
                    <dt className="text-slate-500 dark:text-slate-400">Defanged URL</dt>
                    <dd className="mt-0.5 font-mono text-[11px] text-slate-900 dark:text-slate-100 break-all">
                      {selected.url.defanged}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Scheme</dt>
                    <dd className="mt-0.5 font-mono uppercase text-slate-900 dark:text-slate-100">
                      {selected.url.scheme}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Target Host</dt>
                    <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100 break-all">
                      {selected.url.host || '—'}
                    </dd>
                  </div>
                  <div className="col-span-2">
                    <dt className="text-slate-500 dark:text-slate-400">Path & Query</dt>
                    <dd className="mt-0.5 font-mono text-[11px] text-slate-800 dark:text-slate-200 break-all">
                      {selected.url.path}
                    </dd>
                  </div>
                </dl>
              )}

              {/* File Path details */}
              {selected.filePath && (
                <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-xs">
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Observed Role</dt>
                    <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                      {selected.filePath.role}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Executable Script Extension</dt>
                    <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                      {selected.filePath.isExecutableWebExt ? 'Yes — prioritize review' : 'No'}
                    </dd>
                  </div>
                </dl>
              )}

              {/* Source Context Lines */}
              {supportsLiveLookup(selected) && (
                <div className="pt-3 border-t border-slate-100 dark:border-slate-800">
                  <LiveLookupPanel
                    result={liveResults[selected.id]}
                    loading={Boolean(liveLoading[selected.id])}
                    onRun={(force) => onRunLiveLookup(selected, force)}
                    onAddResolvedIps={onAddResolvedIps}
                    label={t.artifacts.pullLive}
                  />
                </div>
              )}

              {selected.sourceContext.length > 0 && (
                <div className="pt-4 border-t border-slate-100 dark:border-slate-800 space-y-2">
                  <p className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                    {t.artifacts.evidencePreview}
                  </p>
                  <div className="space-y-1.5">
                    {selected.sourceContext.slice(0, 3).map((line, i) => (
                      <pre
                        key={i}
                        className="text-[11px] font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md p-2.5 overflow-x-auto text-slate-700 dark:text-slate-300 whitespace-pre-wrap break-all"
                      >
                        {line}
                      </pre>
                    ))}
                  </div>
                </div>
              )}
            </>
          ) : (
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Select an artifact from the table to inspect full offline details.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}

function OfflineCommand({
  cmd,
  label,
  copied,
  onCopy,
}: {
  cmd: string;
  label: string;
  copied: boolean;
  onCopy: () => void;
}) {
  return (
    <div className="pt-3 border-t border-slate-100 dark:border-slate-800">
      <p className="text-[11px] text-slate-500 dark:text-slate-400 flex items-center gap-1.5 mb-1.5">
        <Terminal className="w-3.5 h-3.5" />
        {label}
      </p>
      <div className="flex items-center justify-between gap-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md px-3 py-2">
        <code className="text-[11px] font-mono text-slate-800 dark:text-slate-200 break-all">
          {cmd}
        </code>
        <button
          type="button"
          onClick={onCopy}
          aria-label="Copy command"
          className="text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 shrink-0 cursor-pointer"
        >
          {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
        </button>
      </div>
    </div>
  );
}
