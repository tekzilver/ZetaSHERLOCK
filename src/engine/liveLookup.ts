/**
 * ZetaSHERLOCK — Free Open-Source Live Lookup Engine (Zero API Keys, Client-Side)
 *
 * Strictly opt-in (triggered only when the user clicks Live Lookup).
 * Queries ONLY free, open-standard, CORS-enabled public registries directly
 * from the browser (no backend server, no API keys, no persistence):
 * - DNS-over-HTTPS (RFC 8484 JSON): Cloudflare DoH (fallback: Google Public DoH)
 * - Domain WHOIS/RDAP: IANA RDAP Bootstrap Registry (data.iana.org) -> authoritative TLD RDAP
 * - IP & ASN Routing/BGP: RIPEstat Data API (stat.ripe.net — RIPE NCC)
 * - IP & ASN Registration/RDAP: ARIN RDAP (rdap.arin.net, redirects to RIR)
 *
 * All cached results live strictly in volatile RAM and are wiped on session clear
 * or browser close.
 */

import type { ForensicArtifact } from '../types/forensics';

export interface LiveDnsRecord {
  type: string;
  name: string;
  data: string;
  ttl: number;
}

export interface LiveRdapInfo {
  sourceUrl: string;
  handle?: string;
  name?: string;
  registrar?: string;
  organization?: string;
  country?: string;
  cidr?: string;
  ipRange?: string;
  statuses: string[];
  nameservers: string[];
  dnssecSigned?: boolean;
  registeredAt?: string;
  expiresAt?: string;
  updatedAt?: string;
  abuseEmail?: string;
  notices?: string[];
}

export interface LiveRoutingInfo {
  prefix?: string;
  asns: Array<{
    asn: number;
    holder?: string;
    announced?: boolean;
    rirDesc?: string;
  }>;
  announcedPrefixCount?: number;
  samplePrefixes?: string[];
}

export interface LiveLookupResult {
  artifactKey: string;
  artifactType: ForensicArtifact['type'];
  query: string;
  fetchedAt: string;
  sources: string[];
  dnsRecords: LiveDnsRecord[];
  resolvedIps: string[];
  ptrRecords: string[];
  rdap?: LiveRdapInfo;
  routing?: LiveRoutingInfo;
  warnings: string[];
  error?: string;
}

/* -------------------- Volatile In-Memory Cache -------------------- */

const resultCache = new Map<string, LiveLookupResult>();
let ianaDnsBootstrap: Array<[string[], string[]]> | null = null;
let ianaDnsBootstrapPromise: Promise<Array<[string[], string[]]> | null> | null = null;

export function clearLiveLookupCache(): void {
  resultCache.clear();
  ianaDnsBootstrap = null;
  ianaDnsBootstrapPromise = null;
}

export function getCachedLiveLookup(key: string): LiveLookupResult | undefined {
  return resultCache.get(key);
}

/* -------------------- Safe Fetch Helper -------------------- */

async function fetchJsonWithTimeout<T>(
  url: string,
  options: RequestInit = {},
  timeoutMs = 9000
): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      ...options,
      signal: controller.signal,
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    return (await res.json()) as T;
  } finally {
    clearTimeout(timer);
  }
}

/* -------------------- DNS-over-HTTPS (RFC 8484 JSON) -------------------- */

const DNS_TYPE_NUM_TO_NAME: Record<number, string> = {
  1: 'A',
  2: 'NS',
  5: 'CNAME',
  12: 'PTR',
  15: 'MX',
  16: 'TXT',
  28: 'AAAA',
};

interface DohJsonResponse {
  Status?: number;
  Answer?: Array<{ name?: string; type?: number; TTL?: number; data?: string }>;
}

async function queryDoh(
  name: string,
  type: 'A' | 'AAAA' | 'CNAME' | 'NS' | 'MX' | 'TXT' | 'PTR'
): Promise<{ records: LiveDnsRecord[]; provider: string }> {
  const encoded = encodeURIComponent(name);
  const endpoints = [
    {
      provider: 'Cloudflare DoH',
      url: `https://cloudflare-dns.com/dns-query?name=${encoded}&type=${type}`,
      headers: { Accept: 'application/dns-json' },
    },
    {
      provider: 'Google Public DoH',
      url: `https://dns.google/resolve?name=${encoded}&type=${type}`,
      headers: { Accept: 'application/json' },
    },
  ];

  for (const ep of endpoints) {
    try {
      const json = await fetchJsonWithTimeout<DohJsonResponse>(
        ep.url,
        { headers: ep.headers },
        7000
      );
      const records: LiveDnsRecord[] = (json.Answer ?? [])
        .filter((a) => a.data)
        .map((a) => ({
          type: DNS_TYPE_NUM_TO_NAME[a.type ?? 0] ?? type,
          name: (a.name ?? name).replace(/\.$/, ''),
          data: String(a.data ?? '').replace(/^"|"$/g, '').replace(/\.$/, ''),
          ttl: Number(a.TTL ?? 0),
        }));
      return { records, provider: ep.provider };
    } catch {
      // Try next public DoH resolver
    }
  }
  return { records: [], provider: '' };
}

/* -------------------- IANA RDAP Bootstrap -------------------- */

const FALLBACK_TLD_RDAP: Record<string, string> = {
  com: 'https://rdap.verisign.com/com/v1/',
  net: 'https://rdap.verisign.com/net/v1/',
  org: 'https://rdap.publicinterestregistry.org/rdap/',
  info: 'https://rdap.identitydigital.services/rdap/',
  io: 'https://rdap.identitydigital.services/rdap/',
  dev: 'https://rdap.nic.google/',
  app: 'https://rdap.nic.google/',
  ai: 'https://rdap.identitydigital.services/rdap/',
  me: 'https://rdap.identitydigital.services/rdap/',
  co: 'https://rdap.nic.co/',
  xyz: 'https://rdap.centralnic.com/xyz/',
  online: 'https://rdap.centralnic.com/online/',
  site: 'https://rdap.centralnic.com/site/',
  tech: 'https://rdap.centralnic.com/tech/',
};

async function getIanaDnsBootstrap(): Promise<Array<[string[], string[]]> | null> {
  if (ianaDnsBootstrap) return ianaDnsBootstrap;
  if (!ianaDnsBootstrapPromise) {
    ianaDnsBootstrapPromise = fetchJsonWithTimeout<{ services?: Array<[string[], string[]]> }>(
      'https://data.iana.org/rdap/dns.json',
      {},
      8000
    )
      .then((data) => {
        if (Array.isArray(data.services)) {
          ianaDnsBootstrap = data.services;
          return ianaDnsBootstrap;
        }
        return null;
      })
      .catch(() => null);
  }
  return ianaDnsBootstrapPromise;
}

async function resolveRdapBaseForDomain(domain: string): Promise<string | null> {
  const clean = domain.toLowerCase().replace(/\.$/, '');
  const parts = clean.split('.');
  const tld = parts[parts.length - 1] ?? '';

  const services = await getIanaDnsBootstrap();
  if (services) {
    for (const [tlds, urls] of services) {
      if (tlds.some((t) => t.toLowerCase() === tld)) {
        const httpsUrl = urls.find((u) => u.startsWith('https://')) ?? urls[0];
        if (httpsUrl) return httpsUrl.endsWith('/') ? httpsUrl : `${httpsUrl}/`;
      }
    }
  }
  return FALLBACK_TLD_RDAP[tld] ?? null;
}

/* -------------------- RDAP Parser -------------------- */

interface RdapEntity {
  handle?: string;
  roles?: string[];
  vcardArray?: [string, Array<[string, Record<string, unknown>, string, unknown]>];
  entities?: RdapEntity[];
}

interface RdapRaw {
  handle?: string;
  name?: string;
  ldhName?: string;
  country?: string;
  startAddress?: string;
  endAddress?: string;
  cidr0_cidrs?: Array<{ v4prefix?: string; v6prefix?: string; length?: number }>;
  status?: string[];
  nameservers?: Array<{ ldhName?: string }>;
  secureDNS?: { delegationSigned?: boolean };
  events?: Array<{ eventAction?: string; eventDate?: string }>;
  entities?: RdapEntity[];
}

function getVcardField(entity: RdapEntity | undefined, field: string): string | undefined {
  const arr = entity?.vcardArray?.[1];
  if (!Array.isArray(arr)) return undefined;
  const hit = arr.find((entry) => Array.isArray(entry) && entry[0] === field);
  if (!hit) return undefined;
  return typeof hit[3] === 'string' && hit[3].trim() ? hit[3].trim() : undefined;
}

function findAbuseEmail(entities: RdapEntity[] | undefined): string | undefined {
  if (!Array.isArray(entities)) return undefined;
  for (const ent of entities) {
    if (ent.roles?.includes('abuse')) {
      const email = getVcardField(ent, 'email');
      if (email) return email;
    }
    const nested = findAbuseEmail(ent.entities);
    if (nested) return nested;
  }
  return undefined;
}

function parseRdapResponse(raw: RdapRaw, sourceUrl: string): LiveRdapInfo {
  const entities = raw.entities ?? [];
  const registrarEnt = entities.find((e) => e.roles?.includes('registrar'));
  const registrantEnt =
    entities.find((e) => e.roles?.includes('registrant')) ??
    entities.find((e) => e.roles?.includes('administrative')) ??
    entities[0];

  const getEvent = (action: string) =>
    raw.events?.find((ev) => ev.eventAction?.toLowerCase() === action.toLowerCase())?.eventDate;

  const cidrObj = raw.cidr0_cidrs?.[0];
  const cidr = cidrObj
    ? `${cidrObj.v4prefix ?? cidrObj.v6prefix}/${cidrObj.length}`
    : undefined;

  return {
    sourceUrl,
    handle: raw.handle,
    name: raw.name ?? raw.ldhName,
    registrar: getVcardField(registrarEnt, 'fn') ?? registrarEnt?.handle,
    organization: getVcardField(registrantEnt, 'fn') ?? getVcardField(registrantEnt, 'org'),
    country: raw.country,
    cidr,
    ipRange:
      raw.startAddress && raw.endAddress ? `${raw.startAddress} – ${raw.endAddress}` : undefined,
    statuses: raw.status ?? [],
    nameservers: (raw.nameservers ?? [])
      .map((n) => n.ldhName?.toLowerCase())
      .filter((n): n is string => Boolean(n)),
    dnssecSigned: raw.secureDNS?.delegationSigned,
    registeredAt: getEvent('registration'),
    expiresAt: getEvent('expiration'),
    updatedAt: getEvent('last changed') ?? getEvent('last update of RDAP database'),
    abuseEmail: findAbuseEmail(entities),
  };
}

/* -------------------- RIPEstat Open Routing / ASN Lookups -------------------- */

async function fetchRipeStatIpRouting(ip: string): Promise<LiveRoutingInfo | null> {
  try {
    const ni = await fetchJsonWithTimeout<{
      data?: { asns?: string[]; prefix?: string };
    }>(`https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip)}`, {}, 8000);

    const prefix = ni.data?.prefix;
    const rawAsns = (ni.data?.asns ?? [])
      .map((a) => Number(a))
      .filter((n) => Number.isFinite(n) && n > 0)
      .slice(0, 3);

    const asns = await Promise.all(
      rawAsns.map(async (asn) => {
        try {
          const ov = await fetchJsonWithTimeout<{
            data?: { holder?: string; announced?: boolean; block?: { desc?: string } };
          }>(`https://stat.ripe.net/data/as-overview/data.json?resource=AS${asn}`, {}, 7000);
          return {
            asn,
            holder: ov.data?.holder,
            announced: ov.data?.announced,
            rirDesc: ov.data?.block?.desc,
          };
        } catch {
          return { asn };
        }
      })
    );

    if (!prefix && asns.length === 0) return null;
    return { prefix, asns };
  } catch {
    return null;
  }
}

async function fetchRipeStatAsn(asnNum: number): Promise<LiveRoutingInfo | null> {
  try {
    const [ov, pf] = await Promise.all([
      fetchJsonWithTimeout<{
        data?: { holder?: string; announced?: boolean; block?: { desc?: string } };
      }>(`https://stat.ripe.net/data/as-overview/data.json?resource=AS${asnNum}`, {}, 8000),
      fetchJsonWithTimeout<{
        data?: { prefixes?: Array<{ prefix: string }> };
      }>(`https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS${asnNum}`, {}, 8000).catch(
        () => null
      ),
    ]);

    const prefixes = pf?.data?.prefixes?.map((p) => p.prefix) ?? [];
    return {
      asns: [
        {
          asn: asnNum,
          holder: ov.data?.holder,
          announced: ov.data?.announced,
          rirDesc: ov.data?.block?.desc,
        },
      ],
      announcedPrefixCount: prefixes.length,
      samplePrefixes: prefixes.slice(0, 10),
    };
  } catch {
    return null;
  }
}

/* -------------------- Public Lookup Entry Points -------------------- */

export async function lookupArtifactLive(
  art: ForensicArtifact,
  forceRefresh = false
): Promise<LiveLookupResult> {
  const key = art.id;
  if (!forceRefresh) {
    const cached = resultCache.get(key);
    if (cached) return cached;
  }

  const base: LiveLookupResult = {
    artifactKey: key,
    artifactType: art.type,
    query: art.value,
    fetchedAt: new Date().toISOString(),
    sources: [],
    dnsRecords: [],
    resolvedIps: [],
    ptrRecords: [],
    warnings: [],
  };

  try {
    if (art.type === 'hostname' && art.hostname) {
      if (art.hostname.isLocalInternal) {
        base.warnings.push(
          'Local/internal hostname (.local, .lan, .corp, .internal) skipped — not publicly routable.'
        );
        resultCache.set(key, base);
        return base;
      }

      const targetHost = art.hostname.normalized;
      const apexDomain = art.hostname.registrableDomain;

      const [aRes, aaaaRes, cnameRes, nsRes, mxRes, txtRes, rdapBase] = await Promise.all([
        queryDoh(targetHost, 'A'),
        queryDoh(targetHost, 'AAAA'),
        queryDoh(targetHost, 'CNAME'),
        queryDoh(apexDomain, 'NS'),
        queryDoh(apexDomain, 'MX'),
        queryDoh(apexDomain, 'TXT'),
        resolveRdapBaseForDomain(apexDomain),
      ]);

      const providers = new Set(
        [aRes, aaaaRes, cnameRes, nsRes, mxRes, txtRes].map((r) => r.provider).filter(Boolean)
      );
      base.sources.push(...providers);

      base.dnsRecords = [
        ...aRes.records,
        ...aaaaRes.records,
        ...cnameRes.records,
        ...nsRes.records,
        ...mxRes.records,
        ...txtRes.records,
      ];

      base.resolvedIps = Array.from(
        new Set(
          [...aRes.records, ...aaaaRes.records]
            .filter((r) => r.type === 'A' || r.type === 'AAAA')
            .map((r) => r.data)
        )
      );

      // RDAP / WHOIS lookup via authoritative TLD registry
      if (rdapBase) {
        const rdapUrl = `${rdapBase}domain/${encodeURIComponent(apexDomain)}`;
        try {
          const rdapRaw = await fetchJsonWithTimeout<RdapRaw>(
            rdapUrl,
            { headers: { Accept: 'application/rdap+json, application/json' } },
            9000
          );
          base.rdap = parseRdapResponse(rdapRaw, rdapUrl);
          base.sources.push(`RDAP (${new URL(rdapBase).hostname})`);
        } catch {
          base.warnings.push(
            `Authoritative RDAP server (${new URL(rdapBase).hostname}) blocked browser CORS or did not return a record for ${apexDomain}.`
          );
        }
      } else {
        base.warnings.push(`No public RDAP endpoint found in IANA bootstrap for .${art.hostname.tld}.`);
      }

      // Live BGP / Hosting ASN enrichment on the primary resolved IP
      if (base.resolvedIps.length > 0) {
        const primaryIp = base.resolvedIps[0];
        const routing = await fetchRipeStatIpRouting(primaryIp);
        if (routing) {
          base.routing = routing;
          base.sources.push('RIPEstat (BGP/ASN)');
        }
      } else {
        base.warnings.push('No A or AAAA records returned for this hostname.');
      }
    } else if (art.type === 'ipv4' || art.type === 'ipv6') {
      const isPublic = art.ipv4?.isPublic ?? art.ipv6?.isPublic ?? false;
      const ptr = art.ipv4?.ptr ?? art.ipv6?.ptr;
      if (!isPublic) {
        base.warnings.push(
          'Private, loopback, CGNAT, or documentation IP — skipped external lookup to avoid leaking internal addresses.'
        );
        resultCache.set(key, base);
        return base;
      }

      const [ptrRes, routing, arinRdap] = await Promise.all([
        ptr ? queryDoh(ptr, 'PTR') : Promise.resolve({ records: [], provider: '' }),
        fetchRipeStatIpRouting(art.value),
        fetchJsonWithTimeout<RdapRaw>(
          `https://rdap.arin.net/registry/ip/${encodeURIComponent(art.value)}`,
          { headers: { Accept: 'application/rdap+json, application/json' } },
          8000
        ).catch(() => null),
      ]);

      if (ptrRes.provider) base.sources.push(ptrRes.provider);
      base.ptrRecords = ptrRes.records.map((r) => r.data);

      if (routing) {
        base.routing = routing;
        base.sources.push('RIPEstat (BGP/ASN)');
      }

      if (arinRdap) {
        base.rdap = parseRdapResponse(
          arinRdap,
          `https://rdap.arin.net/registry/ip/${encodeURIComponent(art.value)}`
        );
        base.sources.push('ARIN RDAP (WHOIS)');
      } else {
        base.warnings.push(
          'Regional RDAP server rate-limited or restricted browser CORS; showing RIPEstat routing & ASN data.'
        );
      }
    } else if (art.type === 'asn' && art.asn) {
      if (art.asn.isPrivateOrSpecial) {
        base.warnings.push(
          'Private, reserved, or documentation ASN (RFC 6996/5398) — skipped external lookup.'
        );
        resultCache.set(key, base);
        return base;
      }

      const [routing, arinRdap] = await Promise.all([
        fetchRipeStatAsn(art.asn.number),
        fetchJsonWithTimeout<RdapRaw>(
          `https://rdap.arin.net/registry/autnum/${art.asn.number}`,
          { headers: { Accept: 'application/rdap+json, application/json' } },
          8000
        ).catch(() => null),
      ]);

      if (routing) {
        base.routing = routing;
        base.sources.push('RIPEstat (AS Overview & Prefixes)');
      }

      if (arinRdap) {
        base.rdap = parseRdapResponse(
          arinRdap,
          `https://rdap.arin.net/registry/autnum/${art.asn.number}`
        );
        base.sources.push('ARIN RDAP (WHOIS)');
      } else {
        base.warnings.push(
          'Regional RDAP server did not respond to browser request; showing RIPEstat ASN & prefix data.'
        );
      }
    } else {
      base.warnings.push('Live WHOIS/DNS lookup applies to domains, public IPv4/IPv6 addresses, and public ASNs.');
    }
  } catch (err) {
    base.error = err instanceof Error ? err.message : 'Live lookup failed.';
  }

  base.sources = Array.from(new Set(base.sources));
  resultCache.set(key, base);
  return base;
}

export function supportsLiveLookup(art: ForensicArtifact): boolean {
  if (art.type === 'hostname') return Boolean(art.hostname && !art.hostname.isLocalInternal);
  if (art.type === 'ipv4') return Boolean(art.ipv4?.isPublic);
  if (art.type === 'ipv6') return Boolean(art.ipv6?.isPublic);
  if (art.type === 'asn') return Boolean(art.asn && !art.asn.isPrivateOrSpecial);
  return false;
}

export function formatRdapDate(iso?: string): string {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleDateString('en-US', {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
    });
  } catch {
    return iso;
  }
}
