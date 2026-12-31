import { useMemo, useState } from 'react';
import { Check, Copy, Network } from 'lucide-react';
import type {
  AnalysisResult,
  ArtifactRelationship,
  BinaryBitDiff,
} from '../types/forensics';

interface CorrelationsViewProps {
  analysis: AnalysisResult | null;
  onGoInvestigate: () => void;
}

type RelFilter = 'all' | 'strong' | 'ip' | 'asn' | 'hostname' | 'user_agent' | 'unrelated';

const TABS: Array<{ id: RelFilter; label: string }> = [
  { id: 'all', label: 'All Pairs' },
  { id: 'strong', label: 'Exact & Strong' },
  { id: 'ip', label: 'IP / Subnet' },
  { id: 'asn', label: 'ASN' },
  { id: 'hostname', label: 'Hostnames' },
  { id: 'user_agent', label: 'User-Agents' },
  { id: 'unrelated', label: 'Unrelated' },
];

export function CorrelationsView({ analysis, onGoInvestigate }: CorrelationsViewProps) {
  const [filter, setFilter] = useState<RelFilter>('all');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [showGraph, setShowGraph] = useState(true);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const filtered = useMemo(() => {
    if (!analysis) return [];
    return analysis.relationships.filter((r) => {
      if (filter === 'all') return true;
      if (filter === 'strong') return r.strength === 'exact' || r.strength === 'strong';
      if (filter === 'ip') {
        return (
          r.pairKind.startsWith('IP') ||
          r.pairKind.includes('CIDR')
        );
      }
      if (filter === 'asn') return r.pairKind.includes('ASN');
      if (filter === 'hostname') return r.pairKind.includes('Hostname');
      if (filter === 'user_agent') return r.pairKind.includes('User-Agent');
      if (filter === 'unrelated') return r.strength === 'unrelated';
      return true;
    });
  }, [analysis, filter]);

  const selected: ArtifactRelationship | null = useMemo(() => {
    if (!filtered.length) return null;
    if (selectedId) {
      const found = filtered.find((r) => r.id === selectedId);
      if (found) return found;
    }
    return filtered[0];
  }, [filtered, selectedId]);

  const handleCopy = (text: string, key: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  if (!analysis || analysis.relationships.length === 0) {
    return (
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-10 text-center max-w-xl mx-auto mt-8">
        <Network className="w-8 h-8 text-slate-400 mx-auto" />
        <h2 className="mt-3 text-lg font-semibold text-slate-900 dark:text-slate-100">
          Need at least two artifacts to compare
        </h2>
        <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
          Paste two or more IP addresses, ASNs, hostnames, User-Agents, or a multi-line log file
          on the Investigate screen to compute subnet overlap, similarities, and caveats.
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

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Relationship & Similarity Lab
          </h2>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            Deterministic comparisons showing why indicators may—or may not—be related.
          </p>
        </div>

        <button
          type="button"
          onClick={() => setShowGraph((v) => !v)}
          className="px-3.5 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          {showGraph ? 'Hide Graph' : 'Show Graph'}
        </button>
      </div>

      {/* Interactive SVG Correlation Graph */}
      {showGraph && analysis.artifacts.length >= 2 && (
        <CorrelationGraph
          analysis={analysis}
          selectedRelId={selected?.id ?? null}
          onSelectRel={(id) => {
            setFilter('all');
            setSelectedId(id);
          }}
        />
      )}

      {/* Subnet Clusters Strip */}
      {analysis.subnetClusters.some((c) => c.members.length > 1) && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Shared Subnet Clusters (/24 IPv4 · /48 IPv6)
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {analysis.subnetClusters
              .filter((c) => c.members.length > 1)
              .map((cluster) => (
                <div
                  key={cluster.cidr}
                  className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                >
                  <p className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
                    {cluster.cidr}
                  </p>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                    {cluster.label} · {cluster.rir}
                  </p>
                  <p className="mt-2 font-mono text-[11px] text-slate-700 dark:text-slate-300 leading-relaxed break-all">
                    {cluster.members.join(', ')}
                  </p>
                </div>
              ))}
          </div>
        </div>
      )}

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg w-fit">
        {TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setFilter(t.id)}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              filter === t.id
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-sm'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* Pair List + Verdict Detail */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden max-h-[680px] overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800">
          {filtered.map((rel) => {
            const active = selected?.id === rel.id;
            return (
              <button
                key={rel.id}
                type="button"
                onClick={() => setSelectedId(rel.id)}
                className={`w-full text-left p-4 transition-colors cursor-pointer ${
                  active
                    ? 'bg-sky-50/80 dark:bg-sky-950/40'
                    : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                }`}
              >
                <div className="flex items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                  <span>
                    {rel.pairKind}
                    <span className="mx-1.5" aria-hidden="true">·</span>
                    <StrengthLabel strength={rel.strength} />
                  </span>
                  {rel.metricBadge && (
                    <span className="font-mono tabular-nums">{rel.metricBadge}</span>
                  )}
                </div>
                <p className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {rel.verdictTitle}
                </p>
                <p className="mt-0.5 font-mono text-xs text-slate-600 dark:text-slate-400 truncate">
                  {rel.sourceValue} ↔ {rel.targetValue}
                </p>
              </button>
            );
          })}
          {filtered.length === 0 && (
            <p className="p-6 text-center text-xs text-slate-500 dark:text-slate-400">
              No relationship pairs match this filter.
            </p>
          )}
        </div>

        {/* Verdict Inspector */}
        <div className="lg:col-span-7 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-6">
          {selected ? (
            <>
              <div className="pb-4 border-b border-slate-100 dark:border-slate-800 space-y-2">
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {selected.pairKind}
                  <span className="mx-1.5" aria-hidden="true">·</span>
                  <StrengthLabel strength={selected.strength} />
                  <span className="mx-1.5" aria-hidden="true">·</span>
                  <span>
                    {selected.sameSubnetOrNetwork
                      ? 'Same subnet, domain root, or operator group'
                      : 'Separate networks or unconfirmed link'}
                  </span>
                </p>
                <h3 className="text-lg font-bold text-slate-900 dark:text-slate-100">
                  {selected.verdictTitle}
                </h3>
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1 font-mono text-xs text-slate-700 dark:text-slate-300">
                  <span className="break-all">{selected.sourceValue}</span>
                  <span className="text-slate-400">↔</span>
                  <span className="break-all">{selected.targetValue}</span>
                </div>
              </div>

              {/* Binary Prefix Diff */}
              {selected.binaryDiff && <BinaryDiffView diff={selected.binaryDiff} />}

              {/* Can Be Related vs Cannot Be Related */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
                <div className="space-y-2">
                  <h4 className="text-xs font-semibold text-emerald-800 dark:text-emerald-400">
                    Evidence for potential relation
                  </h4>
                  <ul className="space-y-2 text-xs leading-relaxed text-slate-700 dark:text-slate-300">
                    {selected.supportingEvidence.map((item, idx) => (
                      <li key={idx} className="pb-2 border-b border-slate-100 dark:border-slate-800 last:border-0">
                        {item}
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="space-y-2">
                  <h4 className="text-xs font-semibold text-amber-800 dark:text-amber-400">
                    Limitations / Why they may NOT be related
                  </h4>
                  <ul className="space-y-2 text-xs leading-relaxed text-slate-700 dark:text-slate-300">
                    {selected.caveatsAgainstRelation.map((item, idx) => (
                      <li key={idx} className="pb-2 border-b border-slate-100 dark:border-slate-800 last:border-0">
                        {item}
                      </li>
                    ))}
                  </ul>
                </div>
              </div>

              {/* Shared Attributes */}
              {selected.sharedAttributes.length > 0 && (
                <div className="pt-4 border-t border-slate-100 dark:border-slate-800 text-xs">
                  <p className="text-slate-500 dark:text-slate-400 mb-1">Shared Characteristics</p>
                  <p className="text-slate-800 dark:text-slate-200 font-medium">
                    {selected.sharedAttributes.join(' · ')}
                  </p>
                </div>
              )}

              {/* Offline Verification Commands */}
              {selected.recommendedChecks.length > 0 && (
                <div className="pt-4 border-t border-slate-100 dark:border-slate-800 space-y-2">
                  <p className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                    Recommended Offline / CLI Verification
                  </p>
                  <div className="space-y-1.5">
                    {selected.recommendedChecks.map((cmd, idx) => {
                      const key = `${selected.id}-${idx}`;
                      return (
                        <div
                          key={key}
                          className="flex items-center justify-between gap-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md px-3 py-2"
                        >
                          <code className="text-[11px] font-mono text-slate-800 dark:text-slate-200 break-all">
                            {cmd}
                          </code>
                          <button
                            type="button"
                            onClick={() => handleCopy(cmd, key)}
                            aria-label="Copy verification command"
                            className="text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 shrink-0 cursor-pointer"
                          >
                            {copiedKey === key ? (
                              <Check className="w-3.5 h-3.5 text-emerald-600" />
                            ) : (
                              <Copy className="w-3.5 h-3.5" />
                            )}
                          </button>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </>
          ) : (
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Select a pair from the list to review the relationship breakdown.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}

function StrengthLabel({ strength }: { strength: ArtifactRelationship['strength'] }) {
  const cls =
    strength === 'exact' || strength === 'strong'
      ? 'text-emerald-700 dark:text-emerald-400 font-semibold'
      : strength === 'moderate'
        ? 'text-amber-700 dark:text-amber-400 font-semibold'
        : strength === 'weak'
          ? 'text-slate-600 dark:text-slate-400 font-medium'
          : 'text-slate-500 dark:text-slate-500';
  const label = strength.charAt(0).toUpperCase() + strength.slice(1);
  return <span className={cls}>{label}</span>;
}

export function BinaryDiffView({ diff }: { diff: BinaryBitDiff }) {
  const groupSize = diff.version === 4 ? 8 : 16;
  const displayShared = Math.min(diff.sharedPrefixBits, diff.bitsA.length);
  const renderRow = (bits: string) => {
    const elements: React.ReactNode[] = [];
    for (let i = 0; i < bits.length; i++) {
      if (i > 0 && i % groupSize === 0) {
        elements.push(
          <span key={`sep-${i}`} className="text-slate-400 dark:text-slate-600 mx-0.5">
            {diff.version === 4 ? '.' : ':'}
          </span>
        );
      }
      const isShared = i < displayShared;
      elements.push(
        <span
          key={i}
          className={
            isShared
              ? 'text-sky-700 dark:text-sky-400 font-semibold'
              : 'text-slate-400 dark:text-slate-600'
          }
        >
          {bits[i]}
        </span>
      );
    }
    return elements;
  };

  return (
    <div className="bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg p-4 space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <span className="font-semibold text-slate-900 dark:text-slate-100">
          Binary Prefix Comparison{diff.version === 6 ? ' (first 64 bits)' : ' (32-bit)'}
        </span>
        <span className="font-mono tabular-nums text-slate-600 dark:text-slate-400">
          Supernet: <strong className="text-slate-900 dark:text-slate-100">{diff.supernetCidr}</strong>
          <span className="mx-1.5" aria-hidden="true">·</span>
          Δ {diff.addressDistance}
        </span>
      </div>
      <div className="space-y-1 font-mono text-[11px] overflow-x-auto">
        <div className="flex items-center gap-3 whitespace-nowrap">
          <span className="w-32 shrink-0 truncate text-slate-500 dark:text-slate-400">
            {diff.labelA}
          </span>
          <span>{renderRow(diff.bitsA)}</span>
        </div>
        <div className="flex items-center gap-3 whitespace-nowrap">
          <span className="w-32 shrink-0 truncate text-slate-500 dark:text-slate-400">
            {diff.labelB}
          </span>
          <span>{renderRow(diff.bitsB)}</span>
        </div>
      </div>
      <p className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
        Blue bits indicate the exact matching leading network prefix ({diff.sharedPrefixBits} of{' '}
        {diff.version === 4 ? 32 : 128} bits).
      </p>
    </div>
  );
}

/* -------------------- Zero-Dependency SVG Correlation Graph -------------------- */

function CorrelationGraph({
  analysis,
  selectedRelId,
  onSelectRel,
}: {
  analysis: AnalysisResult;
  selectedRelId: string | null;
  onSelectRel: (id: string) => void;
}) {
  const nodes = analysis.artifacts.slice(0, 14);
  const nodeIds = new Set(nodes.map((n) => n.id));
  const edges = analysis.relationships.filter(
    (r) =>
      nodeIds.has(r.sourceId) &&
      nodeIds.has(r.targetId) &&
      r.strength !== 'unrelated'
  );

  const width = 820;
  const height = 290;
  const cx = width / 2;
  const cy = height / 2;
  const rx = 310;
  const ry = 104;

  const positions = useMemo(() => {
    const map = new Map<string, { x: number; y: number }>();
    nodes.forEach((n, idx) => {
      const angle = (idx / Math.max(1, nodes.length)) * Math.PI * 2 - Math.PI / 2;
      map.set(n.id, {
        x: cx + Math.cos(angle) * rx,
        y: cy + Math.sin(angle) * ry,
      });
    });
    return map;
  }, [nodes]);

  return (
    <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 pb-2 mb-2 border-b border-slate-100 dark:border-slate-800 text-xs">
        <span className="font-semibold text-slate-900 dark:text-slate-100">
          Correlation Map (top {nodes.length} artifacts · click any link to inspect)
        </span>
        <span className="text-slate-500 dark:text-slate-400">
          Solid dark/blue: exact or strong · Dashed: moderate or weak
        </span>
      </div>
      <div className="overflow-x-auto">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="w-full h-auto max-h-[290px] min-w-[540px]"
          role="img"
          aria-label="Artifact relationship graph"
        >
          {/* Edges */}
          {edges.map((e) => {
            const p1 = positions.get(e.sourceId);
            const p2 = positions.get(e.targetId);
            if (!p1 || !p2) return null;
            const isSelected = e.id === selectedRelId;
            const isStrong = e.strength === 'exact' || e.strength === 'strong';
            return (
              <line
                key={e.id}
                x1={p1.x}
                y1={p1.y}
                x2={p2.x}
                y2={p2.y}
                onClick={() => onSelectRel(e.id)}
                className={`cursor-pointer transition-opacity ${
                  isSelected
                    ? 'stroke-sky-600 dark:stroke-sky-400'
                    : isStrong
                      ? 'stroke-slate-700 dark:stroke-slate-300 opacity-70 hover:opacity-100'
                      : 'stroke-slate-400 dark:stroke-slate-600 opacity-45 hover:opacity-90'
                }`}
                strokeWidth={isSelected ? 2.8 : isStrong ? 1.8 : 1.1}
                strokeDasharray={isStrong ? undefined : '4 4'}
              />
            );
          })}
          {/* Nodes */}
          {nodes.map((n) => {
            const p = positions.get(n.id);
            if (!p) return null;
            const short =
              n.type === 'user_agent'
                ? n.displayLabel.slice(0, 16)
                : n.value.length > 20
                  ? `${n.value.slice(0, 18)}…`
                  : n.value;
            const alignRight = p.x < cx - 30;
            const alignLeft = p.x > cx + 30;
            const dx = alignRight ? -10 : alignLeft ? 10 : 0;
            const dy = Math.abs(p.x - cx) <= 30 ? (p.y < cy ? -12 : 18) : 4;
            const anchor = alignRight ? 'end' : alignLeft ? 'start' : 'middle';
            return (
              <g key={n.id}>
                <circle
                  cx={p.x}
                  cy={p.y}
                  r={5.5}
                  className={
                    n.type === 'ipv4' || n.type === 'ipv6'
                      ? 'fill-sky-600 dark:fill-sky-400'
                      : n.type === 'asn'
                        ? 'fill-slate-900 dark:fill-slate-100'
                        : 'fill-emerald-600 dark:fill-emerald-400'
                  }
                />
                <text
                  x={p.x + dx}
                  y={p.y + dy}
                  textAnchor={anchor}
                  className="fill-slate-700 dark:fill-slate-300 font-mono text-[10px]"
                >
                  {short}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}
