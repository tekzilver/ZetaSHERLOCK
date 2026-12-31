import { useMemo, useState } from 'react';
import {
  analyzeASN,
  analyzeHostname,
  levenshtein,
} from '../engine/analyzer';
import {
  analyzeCIDR,
  analyzeIPv4,
  analyzeIPv6,
  getIPv4SharedPrefix,
  getIPv6SharedPrefix,
  isIpInAnyCIDR,
  isValidIPv4,
  isValidIPv6,
} from '../engine/ipMath';
import { BinaryDiffView } from './CorrelationsView';

export function SubnetLabView() {
  // 1. Direct Pair Comparator (IPv4 / IPv6 / ASN / Hostname)
  const [valA, setValA] = useState('198.51.100.14');
  const [valB, setValB] = useState('198.51.100.19');

  // 2. CIDR Calculator & Membership Check
  const [cidrInput, setCidrInput] = useState('198.51.100.0/24');
  const [testIp, setTestIp] = useState('198.51.100.42');

  const pairComparison = useMemo(() => {
    const a = valA.trim();
    const b = valB.trim();
    if (!a || !b) return null;

    if (isValidIPv4(a) && isValidIPv4(b)) {
      const p = getIPv4SharedPrefix(a, b);
      const da = analyzeIPv4(a);
      const db = analyzeIPv4(b);
      return {
        kind: 'IPv4 Pair',
        headline:
          p.bits >= 24
            ? `Same /24 subnet (${p.supernet})`
            : p.bits >= 16
              ? `Same /16 supernet (${p.supernet})`
              : `Minimal enclosing supernet: ${p.supernet}`,
        same24: p.bits >= 24,
        detail: `Shared prefix: /${p.bits} · Address distance: ${p.distance.toLocaleString('en-US')} · RIRs: ${da.rir} vs ${db.rir}`,
        notes:
          da.knownPrefix && db.knownPrefix && da.knownPrefix.org === db.knownPrefix.org
            ? `Both fall inside published ${da.knownPrefix.org} (AS${da.knownPrefix.asn}) space — note that cloud/CDN providers host unrelated tenants.`
            : !da.isPublic || !db.isPublic
              ? 'At least one address is private, CGNAT, or documentation space (not globally routable).'
              : 'No shared multi-tenant cloud signature detected in local snapshot; confirm via live RIR WHOIS.',
        binaryDiff: {
          labelA: a,
          labelB: b,
          version: 4 as const,
          bitsA: p.bitsA,
          bitsB: p.bitsB,
          sharedPrefixBits: p.bits,
          supernetCidr: p.supernet,
          addressDistance: p.distance.toLocaleString('en-US'),
        },
      };
    }

    if (isValidIPv6(a) && isValidIPv6(b)) {
      const p = getIPv6SharedPrefix(a, b);
      const da = analyzeIPv6(a);
      const db = analyzeIPv6(b);
      return {
        kind: 'IPv6 Pair',
        headline:
          p.bits >= 64
            ? `Same /64 LAN subnet (${p.supernet})`
            : p.bits >= 48
              ? `Same /48 site allocation (${p.supernet})`
              : `Minimal supernet: ${p.supernet}`,
        detail: `Shared prefix: /${p.bits} of 128 bits · RIRs: ${da.rir} vs ${db.rir}`,
        notes:
          da.knownPrefix && db.knownPrefix && da.knownPrefix.org === db.knownPrefix.org
            ? `Both match published ${da.knownPrefix.org} IPv6 space (AS${da.knownPrefix.asn}).`
            : 'IPv6 privacy extensions rotate host bits within the same /64 over time.',
        binaryDiff: {
          labelA: da.normalized,
          labelB: db.normalized,
          version: 6 as const,
          bitsA: p.bitsA.slice(0, 64),
          bitsB: p.bitsB.slice(0, 64),
          sharedPrefixBits: p.bits,
          supernetCidr: p.supernet,
          addressDistance: p.distance,
        },
      };
    }

    const asnMatchA = a.match(/^(?:AS)?(\d{1,10})$/i);
    const asnMatchB = b.match(/^(?:AS)?(\d{1,10})$/i);
    if (asnMatchA && asnMatchB) {
      const da = analyzeASN(Number(asnMatchA[1]));
      const db = analyzeASN(Number(asnMatchB[1]));
      const sameParent = da.parentGroup && db.parentGroup && da.parentGroup === db.parentGroup;
      return {
        kind: 'ASN Pair',
        headline: sameParent
          ? `Same parent organization: ${da.parentGroup}`
          : 'No verified parent link in offline catalog',
        detail: `${da.formatted} (${da.org ?? da.ianaBlock}) vs ${db.formatted} (${db.org ?? db.ianaBlock}) · Numeric Δ ${Math.abs(da.number - db.number).toLocaleString('en-US')}`,
        notes: sameParent
          ? `Both ASNs are operated under ${da.parentGroup}. Cloud/CDN ASNs still serve unrelated tenants.`
          : 'Adjacent or close ASN numbers do NOT imply related ownership. Verify via RIR WHOIS or PeeringDB.',
        binaryDiff: undefined,
      };
    }

    if (a.includes('.') && b.includes('.')) {
      const ha = analyzeHostname(a);
      const hb = analyzeHostname(b);
      const dist = levenshtein(ha.registrableDomain, hb.registrableDomain);
      return {
        kind: 'Hostname Pair',
        headline:
          ha.registrableDomain === hb.registrableDomain
            ? `Same registrable domain (${ha.registrableDomain})`
            : dist <= 2
              ? `Possible lookalike / typosquat (edit distance ${dist})`
              : `Distinct domains (edit distance ${dist})`,
        detail: `Entropy: ${ha.entropy} vs ${hb.entropy} · Roots: ${ha.registrableDomain} / ${hb.registrableDomain}`,
        notes:
          ha.registrableDomain === hb.registrableDomain
            ? 'Check if the root domain is a multi-tenant suffix (e.g., github.io, pages.dev, cloudfront.net).'
            : 'Confirm registrant history and DNS records locally via dig/whois.',
        binaryDiff: undefined,
      };
    }

    return {
      kind: 'Mismatched Types',
      headline: 'Enter two matching indicators (two IPv4, two IPv6, two ASNs, or two hostnames)',
      detail: `Received "${a}" and "${b}".`,
      notes: 'You can also drop mixed logs or indicators together on the Investigate screen for cross-artifact correlation.',
      binaryDiff: undefined,
    };
  }, [valA, valB]);

  const cidrInfo = useMemo(() => analyzeCIDR(cidrInput), [cidrInput]);
  const membership = useMemo(() => {
    if (!cidrInfo || !testIp.trim()) return null;
    if (cidrInfo.version === 4 && !isValidIPv4(testIp.trim())) {
      return { valid: false, inside: false, msg: 'Enter a valid IPv4 address.' };
    }
    if (cidrInfo.version === 6 && !isValidIPv6(testIp.trim())) {
      return { valid: false, inside: false, msg: 'Enter a valid IPv6 address.' };
    }
    const inside = isIpInAnyCIDR(testIp.trim(), cidrInfo.raw);
    return {
      valid: true,
      inside,
      msg: inside
        ? `${testIp.trim()} is INSIDE ${cidrInfo.raw}`
        : `${testIp.trim()} is OUTSIDE ${cidrInfo.raw}`,
    };
  }, [cidrInfo, testIp]);

  return (
    <div className="space-y-8">
      <div>
        <h2 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
          Subnet & Pair Comparator
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
          Offline bitwise math for IPv4/IPv6 CIDR inspection, membership testing, and quick A-vs-B comparison.
        </p>
      </div>

      {/* Section 1: Side-by-side Pair Comparator */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Quick Pair Comparator (IPv4, IPv6, ASN, or Hostname)
          </h3>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            {[
              { label: 'Google DNS', a: '8.8.8.8', b: '8.8.4.4' },
              { label: 'Google ASNs', a: 'AS15169', b: 'AS396982' },
              { label: 'IPv6 DNS', a: '2001:4860:4860::8888', b: '2001:4860:4860::8844' },
              { label: 'Lookalike', a: 'paypal-security.com', b: 'paypa1-security.com' },
            ].map((p) => (
              <button
                key={p.label}
                type="button"
                onClick={() => {
                  setValA(p.a);
                  setValB(p.b);
                }}
                className="px-2.5 py-1 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer"
              >
                {p.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label htmlFor="cmp-a" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1.5">
              Indicator A
            </label>
            <input
              id="cmp-a"
              type="text"
              value={valA}
              onChange={(e) => setValA(e.target.value)}
              className="w-full px-3.5 py-2.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 font-mono text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-600/30"
            />
          </div>
          <div>
            <label htmlFor="cmp-b" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1.5">
              Indicator B
            </label>
            <input
              id="cmp-b"
              type="text"
              value={valB}
              onChange={(e) => setValB(e.target.value)}
              className="w-full px-3.5 py-2.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 font-mono text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-600/30"
            />
          </div>
        </div>

        {pairComparison && (
          <div className="pt-4 border-t border-slate-100 dark:border-slate-800 space-y-4">
            <div>
              <p className="text-xs text-slate-500 dark:text-slate-400">{pairComparison.kind}</p>
              <p className="text-lg font-bold text-slate-900 dark:text-slate-100 mt-0.5">
                {pairComparison.headline}
              </p>
              <p className="text-xs font-mono text-slate-600 dark:text-slate-300 mt-1">
                {pairComparison.detail}
              </p>
              <p className="text-xs text-slate-600 dark:text-slate-400 mt-2 leading-relaxed">
                {pairComparison.notes}
              </p>
            </div>
            {pairComparison.binaryDiff && <BinaryDiffView diff={pairComparison.binaryDiff} />}
          </div>
        )}
      </section>

      {/* Section 2: CIDR Calculator & Membership Tester */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-5">
        <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
          CIDR Block Calculator & Membership Check
        </h3>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label htmlFor="cidr-box" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1.5">
              CIDR Network (IPv4 or IPv6)
            </label>
            <input
              id="cidr-box"
              type="text"
              value={cidrInput}
              onChange={(e) => setCidrInput(e.target.value)}
              placeholder="e.g. 10.0.0.0/22 or 2606:4700::/32"
              className="w-full px-3.5 py-2.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 font-mono text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-600/30"
            />
          </div>
          <div>
            <label htmlFor="ip-check-box" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1.5">
              Test IP Membership (Optional)
            </label>
            <input
              id="ip-check-box"
              type="text"
              value={testIp}
              onChange={(e) => setTestIp(e.target.value)}
              placeholder="e.g. 198.51.100.42"
              className="w-full px-3.5 py-2.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 font-mono text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-600/30"
            />
          </div>
        </div>

        {membership && (
          <p
            className={`text-xs font-semibold ${
              !membership.valid
                ? 'text-slate-500'
                : membership.inside
                  ? 'text-emerald-700 dark:text-emerald-400'
                  : 'text-amber-700 dark:text-amber-400'
            }`}
          >
            {membership.msg}
          </p>
        )}

        {cidrInfo ? (
          <dl className="grid grid-cols-2 md:grid-cols-4 gap-4 pt-4 border-t border-slate-100 dark:border-slate-800 text-xs">
            <div>
              <dt className="text-slate-500 dark:text-slate-400">Canonical Network</dt>
              <dd className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-slate-100">{cidrInfo.raw}</dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-slate-400">Total Addresses</dt>
              <dd className="mt-0.5 font-mono tabular-nums text-slate-900 dark:text-slate-100">{cidrInfo.totalAddresses}</dd>
            </div>
            {cidrInfo.netmask && (
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Subnet Mask</dt>
                <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">{cidrInfo.netmask}</dd>
              </div>
            )}
            {cidrInfo.wildcardMask && (
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Wildcard Mask</dt>
                <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">{cidrInfo.wildcardMask}</dd>
              </div>
            )}
            {cidrInfo.firstUsable && cidrInfo.lastUsable && (
              <div className="col-span-2">
                <dt className="text-slate-500 dark:text-slate-400">Usable Host Range</dt>
                <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                  {cidrInfo.firstUsable} — {cidrInfo.lastUsable} ({cidrInfo.usableAddresses} usable)
                </dd>
              </div>
            )}
            {cidrInfo.broadcastAddress && (
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Broadcast</dt>
                <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">{cidrInfo.broadcastAddress}</dd>
              </div>
            )}
            <div>
              <dt className="text-slate-500 dark:text-slate-400">RIR / Scope</dt>
              <dd className="mt-0.5 text-slate-900 dark:text-slate-100">{cidrInfo.rir}</dd>
            </div>
          </dl>
        ) : (
          <p className="text-xs text-red-700 dark:text-red-400">
            Enter a valid IPv4 (e.g. 192.0.2.0/24) or IPv6 (e.g. 2001:db8::/32) CIDR block.
          </p>
        )}
      </section>
    </div>
  );
}
