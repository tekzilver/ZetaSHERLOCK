import {
  IANA_IPV4_SLASH8,
  IPV4_SPECIAL_RANGES,
  KNOWN_IPV4_PREFIXES,
  KNOWN_IPV6_PREFIXES,
} from '../data/openSourceData';
import type { CIDRDetails, IPv4Details, IPv6Details } from '../types/forensics';

/* -------------------- IPv4 Utilities -------------------- */

export function isValidIPv4(ip: string): boolean {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false;
    const n = Number(part);
    if (n < 0 || n > 255) return false;
    if (part.length > 1 && part.startsWith('0')) return false;
  }
  return true;
}

export function ipv4ToInt(ip: string): number {
  const [a, b, c, d] = ip.trim().split('.').map(Number);
  return (((a << 24) | (b << 16) | (c << 8) | d) >>> 0);
}

export function intToIPv4(n: number): string {
  const u = n >>> 0;
  return [
    (u >>> 24) & 0xff,
    (u >>> 16) & 0xff,
    (u >>> 8) & 0xff,
    u & 0xff,
  ].join('.');
}

export function ipv4ToBinaryOctets(ip: string): string[] {
  return ip
    .trim()
    .split('.')
    .map((o) => Number(o).toString(2).padStart(8, '0'));
}

export function prefixToIPv4Mask(prefixLen: number): number {
  if (prefixLen <= 0) return 0;
  if (prefixLen >= 32) return 0xffffffff;
  return ((0xffffffff << (32 - prefixLen)) >>> 0);
}

export function isIPv4InCIDR(ip: string, cidr: string): boolean {
  const [base, lenStr] = cidr.split('/');
  if (!base || lenStr === undefined || !isValidIPv4(ip) || !isValidIPv4(base)) return false;
  const len = Number(lenStr);
  if (!Number.isInteger(len) || len < 0 || len > 32) return false;
  const mask = prefixToIPv4Mask(len);
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(base) & mask);
}

export function getIPv4SharedPrefix(ipA: string, ipB: string): {
  bits: number;
  supernet: string;
  distance: number;
  bitsA: string;
  bitsB: string;
} {
  const a = ipv4ToInt(ipA);
  const b = ipv4ToInt(ipB);
  const xor = (a ^ b) >>> 0;
  let bits = 0;
  for (let i = 31; i >= 0; i--) {
    if (((xor >>> i) & 1) === 0) bits++;
    else break;
  }
  const mask = prefixToIPv4Mask(bits);
  const net = intToIPv4((a & mask) >>> 0);
  const distance = Math.abs(a - b);
  return {
    bits,
    supernet: `${net}/${bits}`,
    distance,
    bitsA: ipv4ToBinaryOctets(ipA).join(''),
    bitsB: ipv4ToBinaryOctets(ipB).join(''),
  };
}

export function analyzeIPv4(rawIp: string): IPv4Details {
  const normalized = rawIp.trim();
  const decimal = ipv4ToInt(normalized);
  const octets = normalized.split('.').map(Number);
  const firstOctet = octets[0];
  const binaryOctets = ipv4ToBinaryOctets(normalized);
  const hex = '0x' + decimal.toString(16).toUpperCase().padStart(8, '0');

  let ipClass: IPv4Details['ipClass'] = 'A';
  let defaultMask = '255.0.0.0 (/8)';
  if (firstOctet <= 127) {
    ipClass = 'A';
    defaultMask = '255.0.0.0 (/8)';
  } else if (firstOctet <= 191) {
    ipClass = 'B';
    defaultMask = '255.255.0.0 (/16)';
  } else if (firstOctet <= 223) {
    ipClass = 'C';
    defaultMask = '255.255.255.0 (/24)';
  } else if (firstOctet <= 239) {
    ipClass = 'D';
    defaultMask = 'Multicast (no host mask)';
  } else {
    ipClass = 'E';
    defaultMask = 'Reserved (experimental)';
  }

  let rfcScope = 'Global Unicast (Public Internet)';
  let rfcRef = 'IANA / RFC 791';
  let isPublic = true;
  let isSpecialUse = false;

  for (const range of IPV4_SPECIAL_RANGES) {
    if (isIPv4InCIDR(normalized, range.cidr)) {
      rfcScope = range.scope;
      rfcRef = range.rfc;
      isPublic = range.isPublic;
      isSpecialUse = true;
      break;
    }
  }

  const rirInfo = IANA_IPV4_SLASH8[firstOctet] || {
    rir: 'Unknown',
    designation: 'Unlisted first octet',
  };

  let rir = isPublic ? rirInfo.rir : 'IANA (Special-Use)';
  let rirDesignation = isPublic ? rirInfo.designation : `${rfcScope} (${rfcRef})`;

  // Longest prefix match in published open-source prefix snapshot
  let bestPrefix: IPv4Details['knownPrefix'];
  let bestLen = -1;
  for (const entry of KNOWN_IPV4_PREFIXES) {
    if (isIPv4InCIDR(normalized, entry.cidr)) {
      const len = Number(entry.cidr.split('/')[1]);
      if (len > bestLen) {
        bestLen = len;
        bestPrefix = {
          cidr: entry.cidr,
          org: entry.org,
          asn: entry.asn,
          category: entry.category,
          notes: entry.notes,
          source: entry.source,
        };
      }
    }
  }

  // Refine RIR display if a public prefix sits inside a multi-RIR /8
  if (isPublic && firstOctet === 192 && rir.includes('Multi-RIR')) {
    rir = 'ARIN / Multi-RIR';
  }

  const ptr = `${[...octets].reverse().join('.')}.in-addr.arpa`;

  return {
    version: 4,
    normalized,
    decimal,
    hex,
    binaryOctets,
    binaryFull: binaryOctets.join('.'),
    ipClass,
    rfcScope,
    rfcRef,
    isPublic,
    isSpecialUse,
    rir,
    rirDesignation,
    ptr,
    defaultMask,
    knownPrefix: bestPrefix,
  };
}

/* -------------------- IPv6 Utilities -------------------- */

export function expandIPv6(input: string): string | null {
  let addr = input.trim().toLowerCase();
  // Strip zone ID if present (e.g., %eth0)
  const zoneIdx = addr.indexOf('%');
  if (zoneIdx !== -1) addr = addr.slice(0, zoneIdx);
  if (!addr.includes(':')) return null;

  // Handle IPv4-mapped suffix like ::ffff:192.0.2.1
  let embeddedV4Tail: string[] = [];
  if (addr.includes('.')) {
    const lastColon = addr.lastIndexOf(':');
    const v4Part = addr.slice(lastColon + 1);
    if (!isValidIPv4(v4Part)) return null;
    const o = v4Part.split('.').map(Number);
    embeddedV4Tail = [
      ((o[0] << 8) | o[1]).toString(16).padStart(4, '0'),
      ((o[2] << 8) | o[3]).toString(16).padStart(4, '0'),
    ];
    addr = addr.slice(0, lastColon);
    if (addr.endsWith(':')) addr += ':'; // preserve ::
  }

  const halves = addr.split('::');
  if (halves.length > 2) return null;

  const parseSide = (s: string) => (s === '' ? [] : s.split(':').filter(Boolean));
  const left = parseSide(halves[0]);
  const right = halves.length === 2 ? parseSide(halves[1]) : [];
  const targetGroups = 8 - embeddedV4Tail.length;

  for (const g of [...left, ...right]) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
  }

  let full: string[] = [];
  if (halves.length === 2) {
    const missing = targetGroups - (left.length + right.length);
    if (missing < 1) return null;
    full = [...left, ...Array(missing).fill('0'), ...right, ...embeddedV4Tail];
  } else {
    if (left.length !== targetGroups) return null;
    full = [...left, ...embeddedV4Tail];
  }

  if (full.length !== 8) return null;
  return full.map((g) => g.padStart(4, '0')).join(':');
}

export function compressIPv6(expanded: string): string {
  const groups = expanded.split(':').map((g) => g.replace(/^0+/, '') || '0');
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;

  for (let i = 0; i < 8; i++) {
    if (groups[i] === '0') {
      if (curStart === -1) {
        curStart = i;
        curLen = 1;
      } else {
        curLen++;
      }
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }

  if (bestLen >= 2) {
    const before = groups.slice(0, bestStart).join(':');
    const after = groups.slice(bestStart + bestLen).join(':');
    return `${before}::${after}`;
  }
  return groups.join(':');
}

export function isValidIPv6(input: string): boolean {
  return expandIPv6(input) !== null;
}

export function ipv6ToBigInt(ip: string): bigint | null {
  const exp = expandIPv6(ip);
  if (!exp) return null;
  return BigInt('0x' + exp.replace(/:/g, ''));
}

export function bigIntToExpandedIPv6(val: bigint): string {
  const hex = val.toString(16).padStart(32, '0');
  const groups: string[] = [];
  for (let i = 0; i < 32; i += 4) {
    groups.push(hex.slice(i, i + 4));
  }
  return groups.join(':');
}

const ALL_128_BITS = (1n << 128n) - 1n;

export function prefixToIPv6Mask(prefixLen: number): bigint {
  if (prefixLen <= 0) return 0n;
  if (prefixLen >= 128) return ALL_128_BITS;
  return (ALL_128_BITS << BigInt(128 - prefixLen)) & ALL_128_BITS;
}

export function isIPv6InCIDR(ip: string, cidr: string): boolean {
  const [base, lenStr] = cidr.split('/');
  if (!base || lenStr === undefined) return false;
  const len = Number(lenStr);
  if (!Number.isInteger(len) || len < 0 || len > 128) return false;
  const a = ipv6ToBigInt(ip);
  const b = ipv6ToBigInt(base);
  if (a === null || b === null) return false;
  const mask = prefixToIPv6Mask(len);
  return (a & mask) === (b & mask);
}

export function getIPv6SharedPrefix(ipA: string, ipB: string): {
  bits: number;
  supernet: string;
  distance: string;
  bitsA: string;
  bitsB: string;
} {
  const a = ipv6ToBigInt(ipA) ?? 0n;
  const b = ipv6ToBigInt(ipB) ?? 0n;
  const xor = a ^ b;
  let bits = 0;
  for (let i = 127; i >= 0; i--) {
    if (((xor >> BigInt(i)) & 1n) === 0n) bits++;
    else break;
  }
  const mask = prefixToIPv6Mask(bits);
  const net = compressIPv6(bigIntToExpandedIPv6(a & mask));
  const dist = a >= b ? a - b : b - a;
  const bitsA = a.toString(2).padStart(128, '0');
  const bitsB = b.toString(2).padStart(128, '0');
  return {
    bits,
    supernet: `${net}/${bits}`,
    distance: dist.toString(),
    bitsA,
    bitsB,
  };
}

function getIPv6Rir(addr: string): string {
  const checks: Array<[string, string]> = [
    ['2001:0200::/23', 'APNIC'],
    ['2001:0400::/23', 'ARIN'],
    ['2001:0600::/23', 'RIPE NCC'],
    ['2001:0c00::/23', 'APNIC'],
    ['2001:0e00::/23', 'APNIC'],
    ['2001:1200::/23', 'LACNIC'],
    ['2001:1400::/22', 'RIPE NCC'],
    ['2001:1800::/22', 'ARIN'],
    ['2001:1c00::/22', 'RIPE NCC'],
    ['2001:2000::/19', 'RIPE NCC'],
    ['2001:4000::/23', 'RIPE NCC'],
    ['2001:4200::/23', 'AFRINIC'],
    ['2001:4400::/23', 'APNIC'],
    ['2001:4600::/23', 'RIPE NCC'],
    ['2001:4800::/23', 'ARIN'],
    ['2001:4c00::/23', 'RIPE NCC'],
    ['2001:5000::/20', 'RIPE NCC'],
    ['2001:8000::/19', 'APNIC'],
    ['2001:a000::/20', 'APNIC'],
    ['2001:b000::/20', 'APNIC'],
    ['2400::/12', 'APNIC'],
    ['2600::/12', 'ARIN'],
    ['2610::/23', 'ARIN'],
    ['2620::/23', 'ARIN'],
    ['2800::/12', 'LACNIC'],
    ['2a00::/12', 'RIPE NCC'],
    ['2c00::/12', 'AFRINIC'],
  ];
  for (const [cidr, rir] of checks) {
    if (isIPv6InCIDR(addr, cidr)) return rir;
  }
  return 'IANA / Other Global';
}

export function analyzeIPv6(rawIp: string): IPv6Details {
  const expanded = expandIPv6(rawIp) ?? '0000:0000:0000:0000:0000:0000:0000:0000';
  const normalized = compressIPv6(expanded);
  const groups = expanded.split(':');
  const binaryGroups = groups.map((g) => parseInt(g, 16).toString(2).padStart(16, '0'));
  const bigVal = ipv6ToBigInt(expanded) ?? 0n;

  const prefix32 = `${compressIPv6(bigIntToExpandedIPv6(bigVal & prefixToIPv6Mask(32)))}/32`;
  const prefix48 = `${compressIPv6(bigIntToExpandedIPv6(bigVal & prefixToIPv6Mask(48)))}/48`;
  const prefix64 = `${compressIPv6(bigIntToExpandedIPv6(bigVal & prefixToIPv6Mask(64)))}/64`;

  let rfcScope = 'Global Unicast Address (2000::/3)';
  let rfcRef = 'RFC 4291 / RFC 3587';
  let isPublic = true;
  let isSpecialUse = false;
  let embeddedIpv4: string | undefined;

  if (normalized === '::1') {
    rfcScope = 'Loopback Address';
    rfcRef = 'RFC 4291';
    isPublic = false;
    isSpecialUse = true;
  } else if (normalized === '::') {
    rfcScope = 'Unspecified Address';
    rfcRef = 'RFC 4291';
    isPublic = false;
    isSpecialUse = true;
  } else if (isIPv6InCIDR(normalized, '::ffff:0:0/96')) {
    rfcScope = 'IPv4-Mapped IPv6 Address';
    rfcRef = 'RFC 4291';
    isPublic = false;
    isSpecialUse = true;
    const v4Int = Number(bigVal & 0xffffffffn);
    embeddedIpv4 = intToIPv4(v4Int);
  } else if (isIPv6InCIDR(normalized, '2001:db8::/32')) {
    rfcScope = 'Documentation Prefix';
    rfcRef = 'RFC 3849';
    isPublic = false;
    isSpecialUse = true;
  } else if (isIPv6InCIDR(normalized, 'fc00::/7')) {
    rfcScope = 'Unique Local Address (ULA / Private)';
    rfcRef = 'RFC 4193';
    isPublic = false;
    isSpecialUse = true;
  } else if (isIPv6InCIDR(normalized, 'fe80::/10')) {
    rfcScope = 'Link-Local Unicast';
    rfcRef = 'RFC 4291';
    isPublic = false;
    isSpecialUse = true;
  } else if (isIPv6InCIDR(normalized, 'ff00::/8')) {
    rfcScope = 'Multicast';
    rfcRef = 'RFC 4291';
    isPublic = false;
    isSpecialUse = true;
  } else if (isIPv6InCIDR(normalized, '2002::/16')) {
    rfcScope = '6to4 Transition Address (Deprecated)';
    rfcRef = 'RFC 3056 / RFC 7526';
    isPublic = true;
    isSpecialUse = true;
    const v4Int = Number((bigVal >> 80n) & 0xffffffffn);
    embeddedIpv4 = intToIPv4(v4Int);
  } else if (isIPv6InCIDR(normalized, '64:ff9b::/96')) {
    rfcScope = 'NAT64 Well-Known Prefix';
    rfcRef = 'RFC 6052';
    isPublic = false;
    isSpecialUse = true;
    embeddedIpv4 = intToIPv4(Number(bigVal & 0xffffffffn));
  } else if (isIPv6InCIDR(normalized, '2001::/32')) {
    rfcScope = 'Teredo Tunneling';
    rfcRef = 'RFC 4380';
    isPublic = true;
    isSpecialUse = true;
  } else if (!isIPv6InCIDR(normalized, '2000::/3')) {
    rfcScope = 'Reserved / Non-Global Space';
    rfcRef = 'IANA IPv6 Registry';
    isPublic = false;
    isSpecialUse = true;
  }

  let bestPrefix: IPv6Details['knownPrefix'];
  let bestLen = -1;
  for (const entry of KNOWN_IPV6_PREFIXES) {
    if (isIPv6InCIDR(normalized, entry.cidr)) {
      const len = Number(entry.cidr.split('/')[1]);
      if (len > bestLen) {
        bestLen = len;
        bestPrefix = {
          cidr: entry.cidr,
          org: entry.org,
          asn: entry.asn,
          category: entry.category,
          notes: entry.notes,
          source: entry.source,
        };
      }
    }
  }

  const ptr = expanded.replace(/:/g, '').split('').reverse().join('.') + '.ip6.arpa';
  const rir = isPublic ? getIPv6Rir(normalized) : 'IANA (Special-Use)';

  return {
    version: 6,
    normalized,
    expanded,
    binaryGroups,
    prefix32,
    prefix48,
    prefix64,
    rfcScope,
    rfcRef,
    isPublic,
    isSpecialUse,
    rir,
    ptr,
    embeddedIpv4,
    knownPrefix: bestPrefix,
  };
}

/* -------------------- CIDR Calculator -------------------- */

export function analyzeCIDR(raw: string): CIDRDetails | null {
  const parts = raw.trim().split('/');
  if (parts.length !== 2) return null;
  const [ipPart, lenStr] = parts;
  if (!/^\d+$/.test(lenStr)) return null;
  const prefixLength = Number(lenStr);

  if (isValidIPv4(ipPart) && prefixLength >= 0 && prefixLength <= 32) {
    const mask = prefixToIPv4Mask(prefixLength);
    const wildcard = (~mask) >>> 0;
    const netInt = (ipv4ToInt(ipPart) & mask) >>> 0;
    const bcastInt = (netInt | wildcard) >>> 0;
    const total = Math.pow(2, 32 - prefixLength);
    const usable =
      prefixLength === 32 ? 1 : prefixLength === 31 ? 2 : Math.max(0, total - 2);
    const firstUsable =
      prefixLength >= 31 ? intToIPv4(netInt) : intToIPv4((netInt + 1) >>> 0);
    const lastUsable =
      prefixLength >= 31 ? intToIPv4(bcastInt) : intToIPv4((bcastInt - 1) >>> 0);
    const info = analyzeIPv4(intToIPv4(netInt));

    return {
      raw: `${intToIPv4(netInt)}/${prefixLength}`,
      version: 4,
      networkAddress: intToIPv4(netInt),
      broadcastAddress: intToIPv4(bcastInt),
      prefixLength,
      netmask: intToIPv4(mask),
      wildcardMask: intToIPv4(wildcard),
      firstUsable,
      lastUsable,
      totalAddresses: total.toLocaleString('en-US'),
      usableAddresses: usable.toLocaleString('en-US'),
      rir: info.rir,
      rfcScope: info.rfcScope,
    };
  }

  if (isValidIPv6(ipPart) && prefixLength >= 0 && prefixLength <= 128) {
    const mask = prefixToIPv6Mask(prefixLength);
    const val = ipv6ToBigInt(ipPart)!;
    const netVal = val & mask;
    const netAddr = compressIPv6(bigIntToExpandedIPv6(netVal));
    const hostBits = 128 - prefixLength;
    const totalStr =
      hostBits <= 53
        ? (2 ** hostBits).toLocaleString('en-US')
        : `2^${hostBits} (~${(1n << BigInt(hostBits)).toString().slice(0, 6)}e${(1n << BigInt(hostBits)).toString().length - 1})`;
    const info = analyzeIPv6(netAddr);

    return {
      raw: `${netAddr}/${prefixLength}`,
      version: 6,
      networkAddress: netAddr,
      prefixLength,
      totalAddresses: totalStr,
      usableAddresses: totalStr,
      rir: info.rir,
      rfcScope: info.rfcScope,
    };
  }

  return null;
}

export function isIpInAnyCIDR(ip: string, cidr: string): boolean {
  if (isValidIPv4(ip)) return isIPv4InCIDR(ip, cidr);
  if (isValidIPv6(ip)) return isIPv6InCIDR(ip, cidr);
  return false;
}
