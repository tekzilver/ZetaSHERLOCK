import { Globe, Loader2, Plus, RefreshCw } from 'lucide-react';
import {
  formatRdapDate,
  type LiveLookupResult,
} from '../engine/liveLookup';

interface LiveLookupPanelProps {
  result: LiveLookupResult | undefined;
  loading: boolean;
  onRun: (force?: boolean) => void;
  onAddResolvedIps?: (ips: string[]) => void;
  label?: string;
}

export function LiveLookupPanel({
  result,
  loading,
  onRun,
  onAddResolvedIps,
  label = 'Live WHOIS / DNS / ASN',
}: LiveLookupPanelProps) {
  if (!result && !loading) {
    return (
      <button
        type="button"
        onClick={() => onRun(false)}
        className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg bg-sky-700 text-white hover:bg-sky-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 transition-colors cursor-pointer"
      >
        <Globe className="w-3.5 h-3.5" />
        {label}
      </button>
    );
  }

  if (loading) {
    return (
      <div className="flex items-center gap-2 text-xs text-sky-700 dark:text-sky-400 py-2">
        <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" />
        <span>Querying free open-source DNS, RDAP/WHOIS, and RIPEstat BGP records…</span>
      </div>
    );
  }

  if (!result) return null;

  return (
    <div className="rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 p-4 space-y-3.5">
      <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-200 dark:border-slate-800">
        <div className="flex items-center gap-2 min-w-0">
          <Globe className="w-3.5 h-3.5 text-sky-700 dark:text-sky-400 shrink-0" />
          <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
            Live Open-Source Intelligence
          </span>
          {result.sources.length > 0 && (
            <span className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
              · {result.sources.join(' · ')}
            </span>
          )}
        </div>
        <div className="flex items-center gap-2">
          {result.resolvedIps.length > 0 && onAddResolvedIps && (
            <button
              type="button"
              onClick={() => onAddResolvedIps(result.resolvedIps)}
              className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 transition-colors cursor-pointer"
            >
              <Plus className="w-3 h-3" />
              Correlate resolved IP{result.resolvedIps.length > 1 ? 's' : ''}
            </button>
          )}
          <button
            type="button"
            onClick={() => onRun(true)}
            title="Refresh live lookup"
            className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-white dark:hover:bg-slate-900 transition-colors cursor-pointer"
          >
            <RefreshCw className="w-3 h-3" />
            Refresh
          </button>
        </div>
      </div>

      {result.error && (
        <p className="text-xs text-red-700 dark:text-red-400 font-medium">
          Lookup error: {result.error}
        </p>
      )}

      {/* Live Routing / Origin ASN (RIPEstat) */}
      {result.routing && (
        <div className="space-y-1.5">
          <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
            Live BGP Routing &amp; Origin ASN
          </p>
          <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-5 gap-y-2 text-xs">
            {result.routing.prefix && (
              <div>
                <dt className="text-[11px] text-slate-500 dark:text-slate-400">Announced Prefix</dt>
                <dd className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                  {result.routing.prefix}
                </dd>
              </div>
            )}
            {result.routing.asns.map((a) => (
              <div key={a.asn} className="sm:col-span-2">
                <dt className="text-[11px] text-slate-500 dark:text-slate-400">
                  Origin ASN {a.announced === false ? '(Not currently announced)' : '(Active)'}
                </dt>
                <dd className="text-slate-900 dark:text-slate-100 font-medium">
                  <span className="font-mono font-semibold">AS{a.asn}</span>
                  {a.holder ? ` — ${a.holder}` : ''}
                  {a.rirDesc ? (
                    <span className="text-slate-500 dark:text-slate-400"> · {a.rirDesc}</span>
                  ) : null}
                </dd>
              </div>
            ))}
            {typeof result.routing.announcedPrefixCount === 'number' && (
              <div className="sm:col-span-3">
                <dt className="text-[11px] text-slate-500 dark:text-slate-400">
                  Announced Prefixes ({result.routing.announcedPrefixCount} total)
                </dt>
                <dd className="font-mono text-[11px] text-slate-700 dark:text-slate-300 mt-0.5 break-all">
                  {result.routing.samplePrefixes?.join(', ') || 'None'}
                  {result.routing.announcedPrefixCount > (result.routing.samplePrefixes?.length ?? 0)
                    ? ' …'
                    : ''}
                </dd>
              </div>
            )}
          </dl>
        </div>
      )}

      {/* Live RDAP / WHOIS Registration */}
      {result.rdap && (
        <div className="space-y-1.5">
          <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
            Live WHOIS / RDAP Registration
          </p>
          <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-5 gap-y-2 text-xs">
            {result.rdap.registrar && (
              <div>
                <dt className="text-[11px] text-slate-500 dark:text-slate-400">Registrar</dt>
                <dd className="font-medium text-slate-900 dark:text-slate-100">{result.rdap.registrar}</dd>
              </div>
            )}
            {result.rdap.organization && (
              <div>
                <dt className="text-[11px] text-slate-500 dark:text-slate-400">Organization / Holder</dt>
                <dd className="font-medium text-slate-900 dark:text-slate-100">{result.rdap.organization}</dd>
              </div>
            )}
            {result.rdap.name && (
              <div>
                <dt className="text-[11px] text-slate-500 dark:text-slate-400">Record / Network Name</dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100">{result.rdap.name}</dd>
              </div>
            )}
            {result.rdap.handle && (
              <div>
                <dt className="text-[11px] text-slate-500 dark:text-slate-400">Handle</dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100">{result.rdap.handle}</dd>
              </div>
            )}
            {(result.rdap.cidr || result.rdap.ipRange) && (
              <div>
                <dt className="text-[11px] text-slate-500 dark:text-slate-400">Allocated Range</dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100">
                  {result.rdap.cidr ?? result.rdap.ipRange}
                </dd>
              </div>
            )}
            {result.rdap.country && (
              <div>
                <dt className="text-[11px] text-slate-500 dark:text-slate-400">Country</dt>
                <dd className="font-medium text-slate-900 dark:text-slate-100">{result.rdap.country}</dd>
              </div>
            )}
            {result.rdap.registeredAt && (
              <div>
                <dt className="text-[11px] text-slate-500 dark:text-slate-400">Registered / Created</dt>
                <dd className="tabular-nums text-slate-900 dark:text-slate-100">
                  {formatRdapDate(result.rdap.registeredAt)}
                </dd>
              </div>
            )}
            {result.rdap.expiresAt && (
              <div>
                <dt className="text-[11px] text-slate-500 dark:text-slate-400">Expires</dt>
                <dd className="tabular-nums text-slate-900 dark:text-slate-100">
                  {formatRdapDate(result.rdap.expiresAt)}
                </dd>
              </div>
            )}
            {result.rdap.updatedAt && (
              <div>
                <dt className="text-[11px] text-slate-500 dark:text-slate-400">Last Updated</dt>
                <dd className="tabular-nums text-slate-900 dark:text-slate-100">
                  {formatRdapDate(result.rdap.updatedAt)}
                </dd>
              </div>
            )}
            {typeof result.rdap.dnssecSigned === 'boolean' && (
              <div>
                <dt className="text-[11px] text-slate-500 dark:text-slate-400">DNSSEC</dt>
                <dd className="text-slate-900 dark:text-slate-100">
                  {result.rdap.dnssecSigned ? 'Signed' : 'Unsigned'}
                </dd>
              </div>
            )}
            {result.rdap.abuseEmail && (
              <div className="sm:col-span-2">
                <dt className="text-[11px] text-slate-500 dark:text-slate-400">Abuse Contact</dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100 break-all">
                  {result.rdap.abuseEmail}
                </dd>
              </div>
            )}
            {result.rdap.statuses.length > 0 && (
              <div className="sm:col-span-3">
                <dt className="text-[11px] text-slate-500 dark:text-slate-400">Status</dt>
                <dd className="font-mono text-[11px] text-slate-700 dark:text-slate-300">
                  {result.rdap.statuses.join(' · ')}
                </dd>
              </div>
            )}
            {result.rdap.nameservers.length > 0 && (
              <div className="sm:col-span-3">
                <dt className="text-[11px] text-slate-500 dark:text-slate-400">Authoritative Nameservers</dt>
                <dd className="font-mono text-[11px] text-slate-700 dark:text-slate-300">
                  {result.rdap.nameservers.join(' · ')}
                </dd>
              </div>
            )}
          </dl>
        </div>
      )}

      {/* Live Reverse DNS (PTR) */}
      {result.ptrRecords.length > 0 && (
        <div className="space-y-1">
          <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
            Live Reverse DNS (PTR)
          </p>
          <p className="font-mono text-xs text-slate-900 dark:text-slate-100 break-all">
            {result.ptrRecords.join(' · ')}
          </p>
        </div>
      )}

      {/* Live DNS Records */}
      {result.dnsRecords.length > 0 && (
        <div className="space-y-1.5">
          <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
            Live DNS Records ({result.dnsRecords.length})
          </p>
          <div className="overflow-x-auto border border-slate-200 dark:border-slate-800 rounded-md bg-white dark:bg-slate-900">
            <table className="w-full text-left text-[11px]">
              <thead className="bg-slate-50 dark:bg-slate-950 text-slate-500 dark:text-slate-400">
                <tr>
                  <th className="px-2.5 py-1.5 font-medium">Type</th>
                  <th className="px-2.5 py-1.5 font-medium">Value</th>
                  <th className="px-2.5 py-1.5 font-medium text-right">TTL</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800 font-mono">
                {result.dnsRecords.slice(0, 20).map((rec, idx) => (
                  <tr key={`${rec.type}-${rec.data}-${idx}`}>
                    <td className="px-2.5 py-1.5 font-semibold text-sky-700 dark:text-sky-400 whitespace-nowrap">
                      {rec.type}
                    </td>
                    <td className="px-2.5 py-1.5 text-slate-900 dark:text-slate-100 break-all">
                      {rec.data}
                    </td>
                    <td className="px-2.5 py-1.5 text-right tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {rec.ttl}s
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {result.warnings.length > 0 && (
        <div className="space-y-0.5 text-[11px] text-amber-800 dark:text-amber-300">
          {result.warnings.map((w, i) => (
            <p key={i}>Note: {w}</p>
          ))}
        </div>
      )}
    </div>
  );
}
