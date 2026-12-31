/**
 * ZetaSHERLOCK — Embedded Open-Source Network & Signature Reference Data
 * Zero external API calls. Every dataset is derived from publicly published
 * IANA registries, RFCs, Regional Internet Registry (RIR) allocations, and
 * documented public prefixes. Always cross-check live BGP/WHOIS state when
 * making high-stakes attribution decisions.
 */

export interface KnownPrefixEntry {
  cidr: string;
  org: string;
  asn: number;
  category: string;
  notes: string;
  source: string;
}

export interface KnownASNEntry {
  asn: number;
  org: string;
  category: string;
  rir: string;
  country: string;
  parentGroup?: string;
  commonServices: string;
  notes: string;
  source: string;
}

/**
 * Complete IANA IPv4 /8 Address Space Registry summary (0..255).
 * Source: IANA IPv4 Address Space Registry (public domain / open standard).
 */
export const IANA_IPV4_SLASH8: Record<number, { rir: string; designation: string }> = (() => {
  const map: Record<number, { rir: string; designation: string }> = {};
  const set = (list: number[], rir: string, designation: string) => {
    for (const n of list) map[n] = { rir, designation };
  };
  const range = (start: number, end: number) =>
    Array.from({ length: end - start + 1 }, (_, i) => start + i);

  // Special / Reserved
  set([0], 'IANA (Reserved)', 'RFC 1122 — "This host on this network"');
  set([10], 'IANA (Private-Use)', 'RFC 1918 — Private-Use 10.0.0.0/8');
  set([127], 'IANA (Loopback)', 'RFC 1122 — Loopback 127.0.0.0/8');
  set(range(224, 239), 'IANA (Multicast)', 'RFC 5771 — IPv4 Multicast');
  set(range(240, 255), 'IANA (Reserved)', 'RFC 1112 — Reserved for Future Use');

  // AFRINIC
  set([41, 102, 105, 154, 196, 197], 'AFRINIC', 'Administered by AFRINIC (Africa)');

  // APNIC
  set(
    [
      1, 14, 27, 36, 39, 42, 43, 49, 58, 59, 60, 61, 101, 103, 106, 110, 111, 112, 113,
      114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 133, 150, 153,
      163, 169, 171, 175, 180, 182, 183, 202, 203, 210, 211, 218, 219, 220, 221, 222, 223,
    ],
    'APNIC',
    'Administered by APNIC (Asia-Pacific)'
  );
  // Note: 169.254.0.0/16 is RFC 3927 Link-Local, handled before /8 lookup.
  // 169 is actually Legacy/ARIN historically; override 169 accurately:
  map[169] = { rir: 'ARIN (Legacy)', designation: 'Historically assigned / ARIN' };

  // RIPE NCC
  set(
    [
      2, 5, 25, 31, 37, 46, 51, 53, 57, 62, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87,
      88, 89, 90, 91, 92, 93, 94, 95, 109, 141, 145, 151, 176, 178, 185, 188, 193, 194,
      195, 212, 213, 217,
    ],
    'RIPE NCC',
    'Administered by RIPE NCC (Europe, Middle East, Central Asia)'
  );

  // LACNIC
  set(
    [177, 179, 181, 186, 187, 189, 190, 191, 200, 201],
    'LACNIC',
    'Administered by LACNIC (Latin America & Caribbean)'
  );

  // ARIN & Legacy USA / North America blocks
  set(
    [
      3, 4, 6, 7, 8, 9, 11, 12, 13, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 26, 28, 29,
      30, 32, 33, 34, 35, 38, 40, 44, 45, 47, 48, 50, 52, 54, 55, 56, 63, 64, 65, 66, 67,
      68, 69, 70, 71, 72, 73, 74, 75, 76, 96, 97, 98, 99, 100, 104, 107, 108, 128, 129,
      130, 131, 132, 134, 135, 136, 137, 138, 139, 140, 142, 143, 144, 146, 147, 148,
      149, 152, 155, 156, 157, 158, 159, 160, 161, 162, 164, 165, 166, 167, 168, 170,
      172, 173, 174, 184, 192, 198, 199, 204, 205, 206, 207, 208, 209, 214, 215, 216,
    ],
    'ARIN',
    'Administered by ARIN / Legacy Early Assignment (North America & global orgs)'
  );

  // Specific legacy refinements
  map[17] = { rir: 'ARIN (Legacy)', designation: 'Legacy /8 (Apple Inc. historic block)' };
  map[18] = { rir: 'ARIN (Legacy)', designation: 'Legacy /8 (MIT historic block)' };
  map[25] = { rir: 'RIPE NCC (Legacy)', designation: 'UK Ministry of Defence historic block' };
  map[44] = { rir: 'ARIN (Legacy)', designation: 'AMPRNet Amateur Packet Radio' };
  map[51] = { rir: 'RIPE NCC (Legacy)', designation: 'UK Department for Work and Pensions / RIPE' };
  map[56] = { rir: 'ARIN (Legacy)', designation: 'US Postal Service historic block' };
  map[214] = { rir: 'ARIN (Legacy)', designation: 'US Department of Defense NIC' };
  map[215] = { rir: 'ARIN (Legacy)', designation: 'US Department of Defense NIC' };
  map[192] = { rir: 'ARIN / Multi-RIR', designation: 'Various allocations & RFC 1918 /16 inside' };
  map[172] = { rir: 'ARIN / Multi-RIR', designation: 'Public ARIN allocations (172.16.0.0/12 private)' };
  map[100] = { rir: 'ARIN / Shared', designation: 'ARIN (100.64.0.0/10 is RFC 6598 CGNAT)' };
  map[198] = { rir: 'ARIN / Special', designation: 'ARIN (198.18.0.0/15 & 198.51.100.0/24 reserved)' };
  map[203] = { rir: 'APNIC / Special', designation: 'APNIC (203.0.113.0/24 is RFC 5737 TEST-NET-3)' };

  return map;
})();

/**
 * RFC Special-Use IPv4 Address Blocks (evaluated most-specific first).
 */
export const IPV4_SPECIAL_RANGES: Array<{
  cidr: string;
  scope: string;
  rfc: string;
  isPublic: boolean;
}> = [
  { cidr: '0.0.0.0/8', scope: 'This host / "This network"', rfc: 'RFC 1122', isPublic: false },
  { cidr: '10.0.0.0/8', scope: 'Private-Use Network (RFC 1918)', rfc: 'RFC 1918', isPublic: false },
  { cidr: '100.64.0.0/10', scope: 'Shared Address Space (CGNAT)', rfc: 'RFC 6598', isPublic: false },
  { cidr: '127.0.0.0/8', scope: 'Loopback Interface', rfc: 'RFC 1122', isPublic: false },
  { cidr: '169.254.0.0/16', scope: 'Link-Local (APIPA)', rfc: 'RFC 3927', isPublic: false },
  { cidr: '172.16.0.0/12', scope: 'Private-Use Network (RFC 1918)', rfc: 'RFC 1918', isPublic: false },
  { cidr: '192.0.0.0/24', scope: 'IETF Protocol Assignments', rfc: 'RFC 6890', isPublic: false },
  { cidr: '192.0.2.0/24', scope: 'Documentation (TEST-NET-1)', rfc: 'RFC 5737', isPublic: false },
  { cidr: '192.88.99.0/24', scope: 'Deprecated 6to4 Relay Anycast', rfc: 'RFC 7526', isPublic: false },
  { cidr: '192.168.0.0/16', scope: 'Private-Use Network (RFC 1918)', rfc: 'RFC 1918', isPublic: false },
  { cidr: '198.18.0.0/15', scope: 'Benchmarking Interconnect Tests', rfc: 'RFC 2544', isPublic: false },
  { cidr: '198.51.100.0/24', scope: 'Documentation (TEST-NET-2)', rfc: 'RFC 5737', isPublic: false },
  { cidr: '203.0.113.0/24', scope: 'Documentation (TEST-NET-3)', rfc: 'RFC 5737', isPublic: false },
  { cidr: '224.0.0.0/4', scope: 'IPv4 Multicast', rfc: 'RFC 5771', isPublic: false },
  { cidr: '240.0.0.0/4', scope: 'Reserved for Future Use', rfc: 'RFC 1112', isPublic: false },
  { cidr: '255.255.255.255/32', scope: 'Limited Broadcast', rfc: 'RFC 919', isPublic: false },
];

/**
 * Curated well-known, publicly published IPv4 CIDR prefixes (Anycast DNS, CDNs,
 * Major Cloud Providers). Open-source published lists — static snapshot reference.
 */
export const KNOWN_IPV4_PREFIXES: KnownPrefixEntry[] = [
  // Public DNS Anycast
  { cidr: '1.1.1.0/24', org: 'Cloudflare', asn: 13335, category: 'Public DNS / Anycast', notes: 'Cloudflare 1.1.1.1 DNS resolver range (APNIC Research partnership).', source: 'Cloudflare Published Prefix' },
  { cidr: '1.0.0.0/24', org: 'Cloudflare', asn: 13335, category: 'Public DNS / Anycast', notes: 'Cloudflare 1.0.0.1 DNS resolver range.', source: 'Cloudflare Published Prefix' },
  { cidr: '8.8.8.0/24', org: 'Google LLC', asn: 15169, category: 'Public DNS / Anycast', notes: 'Google Public DNS (8.8.8.8) anycast resolver.', source: 'Google Public DNS Docs' },
  { cidr: '8.8.4.0/24', org: 'Google LLC', asn: 15169, category: 'Public DNS / Anycast', notes: 'Google Public DNS (8.8.4.4) anycast resolver.', source: 'Google Public DNS Docs' },
  { cidr: '9.9.9.0/24', org: 'Quad9', asn: 19281, category: 'Public DNS / Security', notes: 'Quad9 threat-blocking DNS resolver (anycast).', source: 'Quad9 Published Prefix' },
  { cidr: '149.112.112.0/24', org: 'Quad9', asn: 19281, category: 'Public DNS / Security', notes: 'Quad9 secondary DNS resolver.', source: 'Quad9 Published Prefix' },
  { cidr: '208.67.222.0/24', org: 'Cisco OpenDNS', asn: 36692, category: 'Public DNS / Security', notes: 'OpenDNS primary resolver range.', source: 'OpenDNS Published Docs' },
  { cidr: '208.67.220.0/24', org: 'Cisco OpenDNS', asn: 36692, category: 'Public DNS / Security', notes: 'OpenDNS secondary resolver range.', source: 'OpenDNS Published Docs' },
  // Cloudflare published IPv4 CDN ranges (https://www.cloudflare.com/ips-v4)
  { cidr: '103.21.244.0/22', org: 'Cloudflare', asn: 13335, category: 'CDN / Reverse Proxy', notes: 'Shared multi-tenant CDN/WAF edge; one IP serves thousands of domains.', source: 'Cloudflare IPs-v4' },
  { cidr: '103.22.200.0/22', org: 'Cloudflare', asn: 13335, category: 'CDN / Reverse Proxy', notes: 'Shared multi-tenant CDN/WAF edge.', source: 'Cloudflare IPs-v4' },
  { cidr: '103.31.4.0/22', org: 'Cloudflare', asn: 13335, category: 'CDN / Reverse Proxy', notes: 'Shared multi-tenant CDN/WAF edge.', source: 'Cloudflare IPs-v4' },
  { cidr: '104.16.0.0/13', org: 'Cloudflare', asn: 13335, category: 'CDN / Reverse Proxy', notes: 'Shared multi-tenant CDN/WAF edge.', source: 'Cloudflare IPs-v4' },
  { cidr: '104.24.0.0/14', org: 'Cloudflare', asn: 13335, category: 'CDN / Reverse Proxy', notes: 'Shared multi-tenant CDN/WAF edge.', source: 'Cloudflare IPs-v4' },
  { cidr: '108.162.192.0/18', org: 'Cloudflare', asn: 13335, category: 'CDN / Reverse Proxy', notes: 'Shared multi-tenant CDN/WAF edge.', source: 'Cloudflare IPs-v4' },
  { cidr: '131.0.72.0/22', org: 'Cloudflare', asn: 13335, category: 'CDN / Reverse Proxy', notes: 'Shared multi-tenant CDN/WAF edge.', source: 'Cloudflare IPs-v4' },
  { cidr: '141.101.64.0/18', org: 'Cloudflare', asn: 13335, category: 'CDN / Reverse Proxy', notes: 'Shared multi-tenant CDN/WAF edge.', source: 'Cloudflare IPs-v4' },
  { cidr: '162.158.0.0/15', org: 'Cloudflare', asn: 13335, category: 'CDN / Reverse Proxy', notes: 'Shared multi-tenant CDN/WAF edge.', source: 'Cloudflare IPs-v4' },
  { cidr: '172.64.0.0/13', org: 'Cloudflare', asn: 13335, category: 'CDN / Reverse Proxy', notes: 'Shared multi-tenant CDN/WAF edge.', source: 'Cloudflare IPs-v4' },
  { cidr: '173.245.48.0/20', org: 'Cloudflare', asn: 13335, category: 'CDN / Reverse Proxy', notes: 'Shared multi-tenant CDN/WAF edge.', source: 'Cloudflare IPs-v4' },
  { cidr: '188.114.96.0/20', org: 'Cloudflare', asn: 13335, category: 'CDN / Reverse Proxy', notes: 'Shared multi-tenant CDN/WAF edge.', source: 'Cloudflare IPs-v4' },
  { cidr: '190.93.240.0/20', org: 'Cloudflare', asn: 13335, category: 'CDN / Reverse Proxy', notes: 'Shared multi-tenant CDN/WAF edge.', source: 'Cloudflare IPs-v4' },
  { cidr: '197.234.240.0/22', org: 'Cloudflare', asn: 13335, category: 'CDN / Reverse Proxy', notes: 'Shared multi-tenant CDN/WAF edge.', source: 'Cloudflare IPs-v4' },
  { cidr: '198.41.128.0/17', org: 'Cloudflare', asn: 13335, category: 'CDN / Reverse Proxy', notes: 'Shared multi-tenant CDN/WAF edge.', source: 'Cloudflare IPs-v4' },
  // Fastly published ranges
  { cidr: '151.101.0.0/16', org: 'Fastly', asn: 54113, category: 'CDN / Edge Cloud', notes: 'Shared Fastly anycast CDN range.', source: 'Fastly Public IP List' },
  { cidr: '199.232.0.0/16', org: 'Fastly', asn: 54113, category: 'CDN / Edge Cloud', notes: 'Shared Fastly anycast CDN range.', source: 'Fastly Public IP List' },
  // GitHub
  { cidr: '140.82.112.0/20', org: 'GitHub', asn: 36459, category: 'Developer Platform', notes: 'GitHub core web/git/API infrastructure.', source: 'GitHub Meta Ranges' },
  { cidr: '192.30.252.0/22', org: 'GitHub', asn: 36459, category: 'Developer Platform', notes: 'GitHub web and hook delivery range.', source: 'GitHub Meta Ranges' },
  { cidr: '185.199.108.0/22', org: 'GitHub Pages / Fastly', asn: 54113, category: 'Static Hosting / CDN', notes: 'Shared GitHub Pages anycast hosting.', source: 'GitHub Meta Ranges' },
  // Major Cloud / Hyperscalers (broad well-known blocks — multi-tenant!)
  { cidr: '34.64.0.0/10', org: 'Google Cloud (GCP)', asn: 396982, category: 'Cloud Infrastructure', notes: 'Multi-tenant cloud compute; unrelated customers share adjacent subnets.', source: 'Google Cloud Public Ranges' },
  { cidr: '35.184.0.0/13', org: 'Google Cloud (GCP)', asn: 396982, category: 'Cloud Infrastructure', notes: 'Multi-tenant cloud compute.', source: 'Google Cloud Public Ranges' },
  { cidr: '35.192.0.0/12', org: 'Google Cloud (GCP)', asn: 396982, category: 'Cloud Infrastructure', notes: 'Multi-tenant cloud compute.', source: 'Google Cloud Public Ranges' },
  { cidr: '35.224.0.0/12', org: 'Google Cloud (GCP)', asn: 396982, category: 'Cloud Infrastructure', notes: 'Multi-tenant cloud compute.', source: 'Google Cloud Public Ranges' },
  { cidr: '3.0.0.0/9', org: 'Amazon Web Services (AWS)', asn: 16509, category: 'Cloud Infrastructure', notes: 'Broad AWS multi-tenant space (EC2, Lambda, S3, CloudFront). Verify via ip-ranges.json.', source: 'AWS IP Ranges Snapshot' },
  { cidr: '18.128.0.0/9', org: 'Amazon Web Services (AWS)', asn: 16509, category: 'Cloud Infrastructure', notes: 'Broad AWS multi-tenant space.', source: 'AWS IP Ranges Snapshot' },
  { cidr: '52.0.0.0/10', org: 'Amazon Web Services (AWS)', asn: 16509, category: 'Cloud Infrastructure', notes: 'Broad AWS multi-tenant space.', source: 'AWS IP Ranges Snapshot' },
  { cidr: '54.144.0.0/12', org: 'Amazon Web Services (AWS)', asn: 16509, category: 'Cloud Infrastructure', notes: 'AWS EC2 us-east-1 multi-tenant space.', source: 'AWS IP Ranges Snapshot' },
  { cidr: '54.160.0.0/11', org: 'Amazon Web Services (AWS)', asn: 16509, category: 'Cloud Infrastructure', notes: 'AWS EC2 multi-tenant space.', source: 'AWS IP Ranges Snapshot' },
  { cidr: '54.192.0.0/10', org: 'Amazon Web Services (AWS)', asn: 16509, category: 'Cloud Infrastructure', notes: 'AWS EC2 / CloudFront multi-tenant space.', source: 'AWS IP Ranges Snapshot' },
  { cidr: '13.64.0.0/11', org: 'Microsoft Azure', asn: 8075, category: 'Cloud Infrastructure', notes: 'Microsoft Azure multi-tenant cloud space.', source: 'Azure Service Tags Snapshot' },
  { cidr: '20.0.0.0/10', org: 'Microsoft Azure', asn: 8075, category: 'Cloud Infrastructure', notes: 'Microsoft Azure multi-tenant cloud space.', source: 'Azure Service Tags Snapshot' },
  { cidr: '40.64.0.0/10', org: 'Microsoft Azure', asn: 8075, category: 'Cloud Infrastructure', notes: 'Microsoft Azure / M365 cloud space.', source: 'Azure Service Tags Snapshot' },
  // Well-known VPS / Hosting providers
  { cidr: '104.131.0.0/16', org: 'DigitalOcean', asn: 14061, category: 'VPS / Cloud Hosting', notes: 'Shared VPS hosting; ephemeral droplets reassign IPs frequently.', source: 'ARIN Public Allocation' },
  { cidr: '159.65.0.0/16', org: 'DigitalOcean', asn: 14061, category: 'VPS / Cloud Hosting', notes: 'Shared VPS hosting.', source: 'ARIN Public Allocation' },
  { cidr: '165.227.0.0/16', org: 'DigitalOcean', asn: 14061, category: 'VPS / Cloud Hosting', notes: 'Shared VPS hosting.', source: 'ARIN Public Allocation' },
  { cidr: '138.68.0.0/16', org: 'DigitalOcean', asn: 14061, category: 'VPS / Cloud Hosting', notes: 'Shared VPS hosting.', source: 'ARIN Public Allocation' },
  { cidr: '185.220.100.0/22', org: 'Tor Exit Relay Cluster (Historic)', asn: 205100, category: 'Anonymization Network', notes: 'Frequently assigned to Tor exit nodes (e.g., Stiftelsen DFRI / Artikel 10). Always confirm with Tor Project ExoneraTor.', source: 'Public Tor Relay Registry' },
  { cidr: '185.220.101.0/24', org: 'Tor Exit Relay Cluster (Historic)', asn: 205100, category: 'Anonymization Network', notes: 'Well-known European Tor exit subnet; traffic originates from arbitrary Tor users.', source: 'Public Tor Relay Registry' },
  { cidr: '195.154.0.0/16', org: 'Scaleway / Online SAS', asn: 12876, category: 'Hosting / Dedicated', notes: 'European hosting provider; dedicated servers & cloud instances.', source: 'RIPE NCC Allocation' },
  { cidr: '51.68.0.0/16', org: 'OVHcloud', asn: 16276, category: 'Hosting / Cloud', notes: 'OVHcloud European hosting & VPS.', source: 'RIPE NCC Allocation' },
  { cidr: '149.202.0.0/16', org: 'OVHcloud', asn: 16276, category: 'Hosting / Cloud', notes: 'OVHcloud European hosting & VPS.', source: 'RIPE NCC Allocation' },
  { cidr: '116.202.0.0/15', org: 'Hetzner Online', asn: 24940, category: 'Hosting / Cloud', notes: 'Hetzner European dedicated & cloud hosting.', source: 'RIPE NCC Allocation' },
  { cidr: '65.108.0.0/15', org: 'Hetzner Online', asn: 24940, category: 'Hosting / Cloud', notes: 'Hetzner cloud infrastructure.', source: 'RIPE NCC Allocation' },
];

/**
 * Known IPv6 prefixes (publicly published DNS / CDN / Cloud).
 */
export const KNOWN_IPV6_PREFIXES: KnownPrefixEntry[] = [
  { cidr: '2606:4700:4700::/48', org: 'Cloudflare', asn: 13335, category: 'Public DNS / Anycast', notes: 'Cloudflare 1.1.1.1 IPv6 resolver.', source: 'Cloudflare Published Prefix' },
  { cidr: '2606:4700::/32', org: 'Cloudflare', asn: 13335, category: 'CDN / Reverse Proxy', notes: 'Cloudflare global IPv6 CDN edge.', source: 'Cloudflare IPs-v6' },
  { cidr: '2001:4860:4860::/48', org: 'Google LLC', asn: 15169, category: 'Public DNS / Anycast', notes: 'Google Public DNS IPv6 resolver.', source: 'Google Public DNS Docs' },
  { cidr: '2001:4860::/32', org: 'Google LLC', asn: 15169, category: 'Cloud / Content', notes: 'Google global IPv6 allocation.', source: 'ARIN Public Allocation' },
  { cidr: '2620:fe::/48', org: 'Quad9', asn: 19281, category: 'Public DNS / Security', notes: 'Quad9 IPv6 threat-blocking resolver.', source: 'Quad9 Published Prefix' },
  { cidr: '2620:119:35::/48', org: 'Cisco OpenDNS', asn: 36692, category: 'Public DNS / Security', notes: 'OpenDNS IPv6 resolver.', source: 'OpenDNS Published Docs' },
  { cidr: '2a04:4e40::/32', org: 'Fastly', asn: 54113, category: 'CDN / Edge Cloud', notes: 'Fastly IPv6 CDN edge.', source: 'Fastly Public IP List' },
  { cidr: '2600:1f00::/24', org: 'Amazon Web Services (AWS)', asn: 16509, category: 'Cloud Infrastructure', notes: 'AWS IPv6 multi-tenant space.', source: 'AWS IP Ranges Snapshot' },
  { cidr: '2603:1000::/24', org: 'Microsoft Azure', asn: 8075, category: 'Cloud Infrastructure', notes: 'Microsoft Azure IPv6 cloud space.', source: 'Azure Service Tags Snapshot' },
  { cidr: '2001:41d0::/32', org: 'OVHcloud', asn: 16276, category: 'Hosting / Cloud', notes: 'OVHcloud IPv6 hosting allocation.', source: 'RIPE NCC Allocation' },
  { cidr: '2a01:4f8::/32', org: 'Hetzner Online', asn: 24940, category: 'Hosting / Cloud', notes: 'Hetzner IPv6 hosting allocation.', source: 'RIPE NCC Allocation' },
];

/**
 * Curated Open-Source Catalog of Major Global ASNs.
 * Strictly factual public allocations — never guesses unlisted ASNs.
 */
export const KNOWN_ASNS: Record<number, KnownASNEntry> = {
  174: { asn: 174, org: 'Cogent Communications', category: 'Tier-1 Transit ISP', rir: 'ARIN', country: 'US', commonServices: 'Global IP transit backbone', notes: 'Large Tier-1 carrier; carries traffic for thousands of independent downstream networks.', source: 'PeeringDB / ARIN' },
  701: { asn: 701, org: 'Verizon Business (UUNET)', category: 'Tier-1 Transit ISP', rir: 'ARIN', country: 'US', commonServices: 'Enterprise & broadband transit', notes: 'Historic North American backbone operator.', source: 'PeeringDB / ARIN' },
  1299: { asn: 1299, org: 'Arelion (formerly Telia Carrier)', category: 'Tier-1 Transit ISP', rir: 'RIPE NCC', country: 'SE', commonServices: 'Global backbone transit', notes: 'High-volume international transit provider.', source: 'PeeringDB / RIPE' },
  2914: { asn: 2914, org: 'NTT America / NTT Global', category: 'Tier-1 Transit ISP', rir: 'ARIN', country: 'US/JP', commonServices: 'Global IP transit', notes: 'Major Tier-1 backbone across Asia-Pacific, US, and Europe.', source: 'PeeringDB / ARIN' },
  3320: { asn: 3320, org: 'Deutsche Telekom AG', category: 'Consumer & Enterprise ISP', rir: 'RIPE NCC', country: 'DE', commonServices: 'DSL/Fiber broadband, business lines', notes: 'Large residential ISP in Germany; dynamic IPs & NAT are common.', source: 'RIPE NCC' },
  3356: { asn: 3356, org: 'Lumen Technologies (Level 3)', category: 'Tier-1 Transit ISP', rir: 'ARIN', country: 'US', commonServices: 'Global backbone & enterprise fiber', notes: 'Major global carrier.', source: 'PeeringDB / ARIN' },
  4134: { asn: 4134, org: 'China Telecom (Chinanet)', category: 'National Telecom / ISP', rir: 'APNIC', country: 'CN', commonServices: 'Broadband & enterprise connectivity', notes: 'Massive national ISP with millions of consumer endpoints.', source: 'APNIC' },
  6939: { asn: 6939, org: 'Hurricane Electric', category: 'Transit / IPv6 Tunnel Broker', rir: 'ARIN', country: 'US', commonServices: 'Transit, IPv6 6in4 tunnels (tunnelbroker.net)', notes: 'Tunnel broker endpoints can be registered by arbitrary users worldwide.', source: 'PeeringDB / ARIN' },
  7018: { asn: 7018, org: 'AT&T Enterprises, LLC', category: 'Consumer & Enterprise ISP', rir: 'ARIN', country: 'US', commonServices: 'Broadband, mobile, enterprise MPLS', notes: 'Major US ISP; consumer/mobile IPs frequently rotate.', source: 'ARIN' },
  7922: { asn: 7922, org: 'Comcast Cable Communications', category: 'Consumer ISP', rir: 'ARIN', country: 'US', commonServices: 'Residential & business cable broadband', notes: 'Residential dynamic allocations.', source: 'ARIN' },
  8075: { asn: 8075, org: 'Microsoft Corporation', category: 'Hyperscale Cloud / Enterprise', rir: 'ARIN', country: 'US', parentGroup: 'Microsoft', commonServices: 'Azure, Microsoft 365, Bing', notes: 'Multi-tenant cloud platform; shared ASN does not link tenants.', source: 'PeeringDB / ARIN' },
  12876: { asn: 12876, org: 'Scaleway (Online SAS)', category: 'Hosting / Cloud', rir: 'RIPE NCC', country: 'FR', commonServices: 'Dedicated servers, VPS, cloud', notes: 'Public cloud and bare-metal provider.', source: 'RIPE NCC' },
  13335: { asn: 13335, org: 'Cloudflare, Inc.', category: 'CDN / Security / DNS', rir: 'ARIN', country: 'US', parentGroup: 'Cloudflare', commonServices: '1.1.1.1 DNS, CDN, WAF, WARP', notes: 'Anycast proxy masks origin servers across millions of unrelated domains.', source: 'PeeringDB / ARIN' },
  14061: { asn: 14061, org: 'DigitalOcean, LLC', category: 'VPS / Cloud Hosting', rir: 'ARIN', country: 'US', commonServices: 'Droplets, App Platform, Kubernetes', notes: 'Self-service cloud; IPs rapidly cycle between customers.', source: 'PeeringDB / ARIN' },
  14618: { asn: 14618, org: 'Amazon.com, Inc. (AES)', category: 'Hyperscale Cloud', rir: 'ARIN', country: 'US', parentGroup: 'Amazon / AWS', commonServices: 'AWS us-east-1 EC2 & core services', notes: 'Paired operationally with AS16509 under Amazon/AWS.', source: 'PeeringDB / ARIN' },
  15169: { asn: 15169, org: 'Google LLC', category: 'Content / DNS / Search', rir: 'ARIN', country: 'US', parentGroup: 'Google', commonServices: 'Search, YouTube, Gmail, 8.8.8.8 DNS', notes: 'Paired operationally with Google Cloud AS396982.', source: 'PeeringDB / ARIN' },
  16276: { asn: 16276, org: 'OVH SAS (OVHcloud)', category: 'Hosting / Cloud', rir: 'RIPE NCC', country: 'FR', commonServices: 'Dedicated servers, VPS, Public Cloud', notes: 'High-volume European/global hosting provider.', source: 'RIPE NCC' },
  16509: { asn: 16509, org: 'Amazon.com, Inc. (AWS)', category: 'Hyperscale Cloud', rir: 'ARIN', country: 'US', parentGroup: 'Amazon / AWS', commonServices: 'EC2, S3, CloudFront, Lambda', notes: 'Paired operationally with AS14618. Multi-tenant cloud.', source: 'PeeringDB / ARIN' },
  19281: { asn: 19281, org: 'Quad9', category: 'Public DNS / Security', rir: 'ARIN', country: 'CH/US', commonServices: '9.9.9.9 recursive DNS', notes: 'Non-profit anycast recursive resolver.', source: 'PeeringDB / Quad9' },
  20940: { asn: 20940, org: 'Akamai International B.V.', category: 'CDN / Edge Cloud', rir: 'RIPE NCC', country: 'US/NL', parentGroup: 'Akamai', commonServices: 'Global CDN, edge security', notes: 'Multi-tenant CDN edge. Also owns Linode (AS63949).', source: 'PeeringDB / RIPE' },
  24940: { asn: 24940, org: 'Hetzner Online GmbH', category: 'Hosting / Cloud', rir: 'RIPE NCC', country: 'DE', commonServices: 'Dedicated servers & cloud VMs', notes: 'European hosting provider; independent customer workloads.', source: 'RIPE NCC' },
  31898: { asn: 31898, org: 'Oracle Corporation', category: 'Hyperscale Cloud', rir: 'ARIN', country: 'US', commonServices: 'Oracle Cloud Infrastructure (OCI)', notes: 'Multi-tenant cloud platform.', source: 'PeeringDB / ARIN' },
  32934: { asn: 32934, org: 'Meta Platforms, Inc.', category: 'Content / Social', rir: 'ARIN', country: 'US', commonServices: 'Facebook, Instagram, WhatsApp', notes: 'First-party content network; also crawlers.', source: 'PeeringDB / ARIN' },
  36459: { asn: 36459, org: 'GitHub, Inc.', category: 'Developer Platform', rir: 'ARIN', country: 'US', parentGroup: 'Microsoft', commonServices: 'GitHub web, git, API, Actions', notes: 'Owned by Microsoft; distinct AS from Azure AS8075.', source: 'PeeringDB / ARIN' },
  36692: { asn: 36692, org: 'Cisco OpenDNS, LLC', category: 'Public DNS / Security', rir: 'ARIN', country: 'US', commonServices: 'OpenDNS Umbrella resolvers', notes: 'Shared corporate/consumer recursive DNS.', source: 'PeeringDB / ARIN' },
  45102: { asn: 45102, org: 'Alibaba (US) Technology Co., Ltd.', category: 'Hyperscale Cloud', rir: 'APNIC', country: 'CN/US', commonServices: 'Alibaba Cloud', notes: 'Multi-tenant cloud infrastructure.', source: 'APNIC / PeeringDB' },
  54113: { asn: 54113, org: 'Fastly, Inc.', category: 'CDN / Edge Cloud', rir: 'ARIN', country: 'US', commonServices: 'Fastly CDN, edge compute, GitHub Pages', notes: 'Shared anycast CDN serving thousands of independent sites.', source: 'PeeringDB / ARIN' },
  63949: { asn: 63949, org: 'Akamai Connected Cloud (Linode)', category: 'VPS / Cloud Hosting', rir: 'ARIN', country: 'US', parentGroup: 'Akamai', commonServices: 'Cloud VMs, Object Storage', notes: 'Acquired by Akamai (AS20940). Multi-tenant VPS.', source: 'PeeringDB / ARIN' },
  132203: { asn: 132203, org: 'Tencent Building / Tencent Cloud', category: 'Hyperscale Cloud', rir: 'APNIC', country: 'CN', commonServices: 'Tencent Cloud', notes: 'Multi-tenant cloud infrastructure.', source: 'APNIC / PeeringDB' },
  205100: { asn: 205100, org: 'F3 Netze e.V.', category: 'Privacy / Tor Exit Operator', rir: 'RIPE NCC', country: 'DE', commonServices: 'Tor exit relays', notes: 'Operates public Tor exit relays; traffic represents anonymous relay users.', source: 'RIPE NCC' },
  396982: { asn: 396982, org: 'Google Cloud Platform', category: 'Hyperscale Cloud', rir: 'ARIN', country: 'US', parentGroup: 'Google', commonServices: 'Google Cloud Compute, App Engine, GKE', notes: 'Paired operationally with Google AS15169. Multi-tenant customer workloads.', source: 'PeeringDB / ARIN' },
};

/**
 * Common multi-part public suffixes (subset of Mozilla Public Suffix List)
 * for accurate offline eTLD+1 registrable domain extraction.
 */
export const MULTI_PART_TLDS = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'net.uk', 'me.uk',
  'com.au', 'net.au', 'org.au', 'gov.au', 'edu.au',
  'co.nz', 'org.nz', 'govt.nz', 'net.nz',
  'co.jp', 'or.jp', 'ne.jp', 'ac.jp', 'go.jp',
  'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in',
  'com.br', 'org.br', 'gov.br', 'net.br',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn',
  'co.za', 'org.za', 'gov.za',
  'com.sg', 'gov.sg', 'edu.sg',
  'com.mx', 'gob.mx', 'org.mx',
  'com.ar', 'gov.ar',
  'co.kr', 'or.kr', 'go.kr',
  'co.id', 'go.id', 'ac.id',
  'com.tr', 'gov.tr',
  'com.hk', 'edu.hk', 'gov.hk',
  'com.tw', 'org.tw', 'gov.tw',
  'com.ua', 'gov.ua',
  'co.il', 'org.il', 'gov.il',
  'eu.org', 'github.io', 'gitlab.io', 'cloudfront.net', 'amazonaws.com', 'azurewebsites.net', 'pages.dev', 'workers.dev', 'vercel.app', 'netlify.app',
]);

/**
 * Security scanner, CLI, and automated bot User-Agent signatures (open-source knowledge).
 */
export const UA_SIGNATURES: Array<{
  pattern: RegExp;
  name: string;
  category: string;
  deviceType: 'Bot / Crawler' | 'CLI / Script' | 'Security Scanner';
  notes: string;
}> = [
  { pattern: /sqlmap/i, name: 'sqlmap', category: 'Exploitation / SQLi Scanner', deviceType: 'Security Scanner', notes: 'Automated SQL injection detection and exploitation tool.' },
  { pattern: /nikto/i, name: 'Nikto', category: 'Web Vulnerability Scanner', deviceType: 'Security Scanner', notes: 'Open-source web server scanner checking for outdated software and misconfigurations.' },
  { pattern: /nmap\s*scripting\s*engine|nmap/i, name: 'Nmap', category: 'Network Scanner', deviceType: 'Security Scanner', notes: 'Network discovery / NSE service probing signature.' },
  { pattern: /masscan/i, name: 'Masscan', category: 'Port Scanner', deviceType: 'Security Scanner', notes: 'High-speed asynchronous internet-scale port scanner.' },
  { pattern: /zgrab/i, name: 'ZGrab', category: 'Banner Grabber', deviceType: 'Security Scanner', notes: 'Application-layer scanner used by researchers and internet surveys (e.g., Censys).' },
  { pattern: /nuclei/i, name: 'Nuclei', category: 'Vulnerability Scanner', deviceType: 'Security Scanner', notes: 'Template-based vulnerability scanner (ProjectDiscovery).' },
  { pattern: /gobuster|dirbuster|ffuf|feroxbuster|wpscan/i, name: 'Web Content Discovery Tool', category: 'Enumeration Scanner', deviceType: 'Security Scanner', notes: 'Directory/file brute-forcing or CMS enumeration utility.' },
  { pattern: /acunetix|nessus|openvas|qualys|burpsuite/i, name: 'Commercial/Enterprise Vulnerability Scanner', category: 'Security Assessment', deviceType: 'Security Scanner', notes: 'May indicate authorized VA/pentest or spoofed scan traffic.' },
  { pattern: /shodan/i, name: 'Shodan Crawler', category: 'Internet Measurement', deviceType: 'Bot / Crawler', notes: 'Public internet device indexing service.' },
  { pattern: /censysinspect|censys/i, name: 'Censys Inspector', category: 'Internet Measurement', deviceType: 'Bot / Crawler', notes: 'Public internet attack-surface scanning project.' },
  { pattern: /googlebot/i, name: 'Googlebot', category: 'Search Engine Crawler', deviceType: 'Bot / Crawler', notes: 'Easily spoofed — always verify via forward-confirmed reverse DNS (*.googlebot.com).' },
  { pattern: /bingbot/i, name: 'Bingbot', category: 'Search Engine Crawler', deviceType: 'Bot / Crawler', notes: 'Easily spoofed — verify via FCrDNS (*.search.msn.com).' },
  { pattern: /curl\/([\d.]+)?/i, name: 'cURL', category: 'CLI HTTP Client', deviceType: 'CLI / Script', notes: 'Command-line transfer tool; common in admin scripts, monitoring, and automated payloads.' },
  { pattern: /wget\/([\d.]+)?/i, name: 'Wget', category: 'CLI HTTP Client', deviceType: 'CLI / Script', notes: 'Non-interactive downloader commonly used in scripts and staging.' },
  { pattern: /python-requests|python-urllib|aiohttp|httpx/i, name: 'Python HTTP Library', category: 'Scripting Client', deviceType: 'CLI / Script', notes: 'Programmatic HTTP client (automation, API clients, scrapers, or custom tooling).' },
  { pattern: /go-http-client/i, name: 'Go HTTP Client', category: 'Scripting Client', deviceType: 'CLI / Script', notes: 'Default User-Agent for Go net/http (cloud tooling, crawlers, scanners).' },
  { pattern: /libwww-perl/i, name: 'libwww-perl', category: 'Scripting Client', deviceType: 'CLI / Script', notes: 'Legacy Perl HTTP library often seen in older automated scanners.' },
  { pattern: /powershell/i, name: 'PowerShell', category: 'System Scripting', deviceType: 'CLI / Script', notes: 'Windows PowerShell web request client.' },
  { pattern: /headlesschrome/i, name: 'Headless Chrome', category: 'Browser Automation', deviceType: 'Bot / Crawler', notes: 'Automated browser engine (Puppeteer, Playwright, Selenium, or scraping).' },
];

/**
 * Keywords frequently associated with phishing/credential harvesting/admin impersonation
 * when inspecting suspicious hostnames offline.
 */
export const SUSPICIOUS_HOSTNAME_KEYWORDS = [
  'login', 'signin', 'verify', 'secure', 'account', 'update', 'wallet', 'billing',
  'payroll', 'auth', 'sso', 'mfa', 'reset', 'confirm', 'support', 'helpdesk',
  'webmail', 'vpn', 'portal', 'invoice', 'urgent', 'admin', 'banking',
];

export const RIR_LIST = ['ARIN', 'RIPE NCC', 'APNIC', 'LACNIC', 'AFRINIC'];

export const ZETASHERLOCK_GITHUB_URL = 'https://github.com/tekzilver/ZetaSHERLOCK';
export const ZETASHERLOCK_VERSION = '1.0.0';
