import {
  KNOWN_ASNS,
  MULTI_PART_TLDS,
  SUSPICIOUS_HOSTNAME_KEYWORDS,
  UA_SIGNATURES,
} from '../data/openSourceData';
import type {
  ASNDetails,
  AnalysisResult,
  ArtifactRelationship,
  ArtifactType,
  ForensicArtifact,
  HashDetails,
  HostnameDetails,
  LogFormatType,
  ParsedLogEntry,
  RelationshipStrength,
  UserAgentDetails,
} from '../types/forensics';
import {
  analyzeCIDR,
  analyzeIPv4,
  analyzeIPv6,
  getIPv4SharedPrefix,
  getIPv6SharedPrefix,
  isValidIPv4,
  isValidIPv6,
} from './ipMath';
import { scanLogLinesForPayloads } from './payloadDecoder';

/* -------------------- Entropy & String Similarity -------------------- */

export function shannonEntropy(input: string): number {
  if (!input) return 0;
  const freq = new Map<string, number>();
  for (const ch of input) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let h = 0;
  const len = input.length;
  for (const count of freq.values()) {
    const p = count / len;
    h -= p * Math.log2(p);
  }
  return Number(h.toFixed(2));
}

export function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  const dp: number[] = Array.from({ length: n + 1 }, (_, i) => i);
  for (let i = 1; i <= m; i++) {
    let prev = dp[0];
    dp[0] = i;
    for (let j = 1; j <= n; j++) {
      const temp = dp[j];
      if (a[i - 1] === b[j - 1]) dp[j] = prev;
      else dp[j] = 1 + Math.min(prev, dp[j], dp[j - 1]);
      prev = temp;
    }
  }
  return dp[n];
}

/**
 * Folds common homoglyph / visual lookalike substitutions (e.g., 1/I/l, 0/O, rn/m)
 * for offline typosquatting detection.
 */
function visualSkeleton(str: string): string {
  return str
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/cl/g, 'd')
    .replace(/[1I|]/g, 'l')
    .replace(/0/g, 'o')
    .replace(/5/g, 's')
    .replace(/3/g, 'e')
    .replace(/@/g, 'a')
    .toLowerCase();
}

function jaccardSimilarity(a: string[], b: string[]): { score: number; shared: string[] } {
  const setA = new Set(a.map((s) => s.toLowerCase()));
  const setB = new Set(b.map((s) => s.toLowerCase()));
  const shared: string[] = [];
  for (const item of setA) {
    if (setB.has(item)) shared.push(item);
  }
  const unionSize = setA.size + setB.size - shared.length;
  return {
    score: unionSize === 0 ? 0 : Number((shared.length / unionSize).toFixed(2)),
    shared,
  };
}

/* -------------------- ASN Analysis -------------------- */

export function analyzeASN(rawNum: number): ASNDetails {
  const is16Bit = rawNum <= 65535;
  const bitSize: ASNDetails['bitSize'] = is16Bit ? '16-bit (2-byte)' : '32-bit (4-byte)';
  let ianaBlock = 'Publicly Assigned Range';
  let rir = 'Check live IANA/RIR WHOIS';
  let isPrivateOrSpecial = false;
  let rfcRef: string | undefined;

  if (rawNum === 0) {
    ianaBlock = 'Reserved (0)';
    rir = 'IANA (Reserved)';
    isPrivateOrSpecial = true;
    rfcRef = 'RFC 7607';
  } else if (rawNum === 23456) {
    ianaBlock = 'AS_TRANS (4-byte transition placeholder)';
    rir = 'IANA (Reserved)';
    isPrivateOrSpecial = true;
    rfcRef = 'RFC 6793';
  } else if (rawNum >= 64496 && rawNum <= 64511) {
    ianaBlock = 'Documentation / Sample Use (16-bit)';
    rir = 'IANA (Documentation)';
    isPrivateOrSpecial = true;
    rfcRef = 'RFC 5398';
  } else if (rawNum >= 64512 && rawNum <= 65534) {
    ianaBlock = 'Private Use AS (16-bit)';
    rir = 'IANA (Private-Use)';
    isPrivateOrSpecial = true;
    rfcRef = 'RFC 6996';
  } else if (rawNum === 65535) {
    ianaBlock = 'Reserved (last 16-bit AS)';
    rir = 'IANA (Reserved)';
    isPrivateOrSpecial = true;
    rfcRef = 'RFC 7300';
  } else if (rawNum >= 65536 && rawNum <= 65551) {
    ianaBlock = 'Documentation / Sample Use (32-bit)';
    rir = 'IANA (Documentation)';
    isPrivateOrSpecial = true;
    rfcRef = 'RFC 5398';
  } else if (rawNum >= 4200000000 && rawNum <= 4294967294) {
    ianaBlock = 'Private Use AS (32-bit)';
    rir = 'IANA (Private-Use)';
    isPrivateOrSpecial = true;
    rfcRef = 'RFC 6996';
  } else if (rawNum === 4294967295) {
    ianaBlock = 'Reserved (last 32-bit AS)';
    rir = 'IANA (Reserved)';
    isPrivateOrSpecial = true;
    rfcRef = 'RFC 7300';
  } else if (rawNum >= 1 && rawNum <= 64495) {
    ianaBlock = 'IANA 16-bit Public Allocation Pool';
    rir = 'Distributed across ARIN / RIPE / APNIC / LACNIC / AFRINIC';
  } else if (rawNum >= 131072 && rawNum <= 4199999999) {
    ianaBlock = 'IANA 32-bit Public Allocation Pool';
    if (rawNum >= 131072 && rawNum <= 139999) rir = 'APNIC (likely block)';
    else if (rawNum >= 196608 && rawNum <= 216000) rir = 'RIPE NCC (likely block)';
    else if (rawNum >= 262144 && rawNum <= 274000) rir = 'LACNIC (likely block)';
    else if (rawNum >= 327680 && rawNum <= 331000) rir = 'AFRINIC (likely block)';
    else if (rawNum >= 393216 && rawNum <= 401000) rir = 'ARIN (likely block)';
  } else {
    ianaBlock = 'Unallocated / Reserved 32-bit Range';
    rir = 'IANA (Reserved/Unassigned)';
    isPrivateOrSpecial = true;
  }

  const known = KNOWN_ASNS[rawNum];
  if (known) {
    return {
      number: rawNum,
      formatted: `AS${rawNum}`,
      bitSize,
      ianaBlock,
      rir: known.rir,
      isPrivateOrSpecial,
      rfcRef,
      inLocalCatalog: true,
      org: known.org,
      category: known.category,
      country: known.country,
      parentGroup: known.parentGroup,
      commonServices: known.commonServices,
      notes: known.notes,
      source: known.source,
    };
  }

  return {
    number: rawNum,
    formatted: `AS${rawNum}`,
    bitSize,
    ianaBlock,
    rir,
    isPrivateOrSpecial,
    rfcRef,
    inLocalCatalog: false,
  };
}

/* -------------------- Hostname Analysis -------------------- */

export function analyzeHostname(raw: string): HostnameDetails {
  const cleaned = raw.trim().replace(/\.$/, '');
  const normalized = cleaned.toLowerCase();
  const labels = normalized.split('.').filter(Boolean);
  const depth = labels.length;

  let tld = labels[labels.length - 1] ?? '';
  let registrableDomain = normalized;
  let subdomain = '';

  if (labels.length >= 2) {
    const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
    if (MULTI_PART_TLDS.has(lastTwo) && labels.length >= 3) {
      tld = lastTwo;
      registrableDomain = labels.slice(-3).join('.');
      subdomain = labels.slice(0, -3).join('.');
    } else {
      tld = labels[labels.length - 1];
      registrableDomain = labels.slice(-2).join('.');
      subdomain = labels.slice(0, -2).join('.');
    }
  }

  const rootLabel = registrableDomain.split('.')[0] ?? '';
  const isPunycode = normalized.includes('xn--');
  const hasNonAscii = /[^\x00-\x7F]/.test(raw);
  const hasDigitsInRoot = /\d/.test(rootLabel);
  const entropy = shannonEntropy(rootLabel.replace(/-/g, ''));

  let entropyAssessment: HostnameDetails['entropyAssessment'] = 'Typical lexical';
  if (rootLabel.length >= 10 && entropy >= 3.55) {
    entropyAssessment = 'High randomness (DGA-like)';
  } else if (rootLabel.length >= 7 && entropy >= 3.1) {
    entropyAssessment = 'Moderately mixed';
  }

  const suspiciousKeywords = SUSPICIOUS_HOSTNAME_KEYWORDS.filter((kw) =>
    normalized.includes(kw)
  );
  const isLocalInternal = ['local', 'internal', 'lan', 'home', 'corp', 'localhost'].includes(
    tld
  );
  const isIpLiteral = isValidIPv4(normalized);

  // Note mixed uppercase "I" inside lowercase letters (classic homoglyph)
  const hasSuspiciousCapitalI = /[a-z]I[a-z]|[a-z]I\.|I[a-z]{2,}\./.test(cleaned) && /[a-z]/.test(cleaned);
  if (hasSuspiciousCapitalI && !suspiciousKeywords.includes('mixed-case-I')) {
    suspiciousKeywords.push('mixed-case-I-lookalike');
  }

  return {
    normalized,
    tld,
    registrableDomain,
    subdomain,
    labels,
    depth,
    isPunycode,
    hasNonAscii,
    hasDigitsInRoot,
    entropy,
    entropyAssessment,
    suspiciousKeywords,
    isIpLiteral,
    isLocalInternal,
  };
}

/* -------------------- User-Agent Analysis -------------------- */

export function analyzeUserAgent(raw: string): UserAgentDetails {
  const ua = raw.trim();
  let browser = 'Unknown';
  let browserVersion = '—';
  let engine = 'Unknown';
  let os = 'Unknown';
  let deviceType: UserAgentDetails['deviceType'] = 'Unknown';
  let isAutomated = false;
  let signatureMatch: UserAgentDetails['signatureMatch'];
  const anomalies: string[] = [];

  for (const sig of UA_SIGNATURES) {
    if (sig.pattern.test(ua)) {
      signatureMatch = {
        name: sig.name,
        category: sig.category,
        notes: sig.notes,
      };
      deviceType = sig.deviceType;
      isAutomated = true;
      browser = sig.name;
      const verMatch = ua.match(new RegExp(`${sig.name.split(' ')[0]}\\/([\\d.]+)`, 'i'));
      if (verMatch?.[1]) browserVersion = verMatch[1];
      break;
    }
  }

  if (!isAutomated) {
    // Engine detection
    if (/AppleWebKit\/([\d.]+)/i.test(ua)) engine = 'WebKit / Blink';
    else if (/Gecko\/([\d.]+)/i.test(ua)) engine = 'Gecko';
    else if (/Trident\/([\d.]+)/i.test(ua)) engine = 'Trident (Legacy IE)';

    // Browser detection (order matters: Edge/Opera/Chrome/Safari/Firefox)
    let m: RegExpMatchArray | null;
    if ((m = ua.match(/Edg\/([\d.]+)/))) {
      browser = 'Microsoft Edge';
      browserVersion = m[1];
      engine = 'Blink';
    } else if ((m = ua.match(/OPR\/([\d.]+)/))) {
      browser = 'Opera';
      browserVersion = m[1];
      engine = 'Blink';
    } else if ((m = ua.match(/Chrome\/([\d.]+)/))) {
      browser = 'Google Chrome';
      browserVersion = m[1];
      engine = 'Blink';
    } else if ((m = ua.match(/Firefox\/([\d.]+)/))) {
      browser = 'Mozilla Firefox';
      browserVersion = m[1];
      engine = 'Gecko';
    } else if ((m = ua.match(/Version\/([\d.]+).*Safari/))) {
      browser = 'Safari';
      browserVersion = m[1];
      engine = 'WebKit';
    } else if ((m = ua.match(/MSIE\s([\d.]+)/)) || ua.includes('Trident/7.0')) {
      browser = 'Internet Explorer';
      browserVersion = m?.[1] ?? '11.0';
    }

    // OS detection
    if (/Windows NT 10\.0/i.test(ua)) os = 'Windows 10/11';
    else if (/Windows NT 6\.3/i.test(ua)) os = 'Windows 8.1';
    else if (/Windows NT 6\.1/i.test(ua)) os = 'Windows 7';
    else if ((m = ua.match(/Mac OS X ([\d_]+)/i))) os = `macOS ${m[1].replace(/_/g, '.')}`;
    else if ((m = ua.match(/iPhone OS ([\d_]+)/i))) os = `iOS ${m[1].replace(/_/g, '.')}`;
    else if ((m = ua.match(/iPad.*OS ([\d_]+)/i))) os = `iPadOS ${m[1].replace(/_/g, '.')}`;
    else if ((m = ua.match(/Android ([\d.]+)/i))) os = `Android ${m[1]}`;
    else if (/Linux x86_64/i.test(ua)) os = 'Linux (x86_64)';
    else if (/Linux/i.test(ua)) os = 'Linux';

    // Device class
    if (/iPad|Tablet/i.test(ua)) deviceType = 'Tablet';
    else if (/Mobile|iPhone|Android/i.test(ua)) deviceType = 'Mobile';
    else if (os !== 'Unknown' || browser !== 'Unknown') deviceType = 'Desktop';
  }

  // Anomaly checks
  if (ua.length < 12 && !isAutomated) {
    anomalies.push('Unusually short User-Agent string (often custom script or stripped header).');
  }
  if (/Chrome\//i.test(ua) && !/Safari\//i.test(ua)) {
    anomalies.push('Declares Chrome/ without standard Safari/ compatibility token (common in spoofed headers).');
  }
  if (/Mozilla\/4\.0/i.test(ua) && /Chrome|Firefox|Safari/i.test(ua)) {
    anomalies.push('Outdated Mozilla/4.0 prefix combined with modern browser token.');
  }
  if (/Windows NT 6\.1|Windows NT 5\.1|MSIE [6-8]\./i.test(ua)) {
    anomalies.push('Legacy Windows/IE version token (frequently used by bots or outdated enterprise hosts).');
  }
  if (/Gecko\/20100101/i.test(ua) && /Chrome\//i.test(ua)) {
    anomalies.push('Firefox Gecko date stamp paired with Chrome token (indicates synthetic or spoofed UA).');
  }

  const tokens = ua
    .split(/[\s();,]+/)
    .map((t) => t.trim())
    .filter((t) => t.length >= 2 && t !== '-');

  let riskHint: UserAgentDetails['riskHint'] = 'Standard client pattern';
  if (deviceType === 'Security Scanner') {
    riskHint = 'Active reconnaissance / Scanner signature';
  } else if (anomalies.length > 0) {
    riskHint = 'Anomalous / Potentially spoofed';
  } else if (isAutomated) {
    riskHint = 'Automated / Scripting client';
  }

  return {
    raw: ua,
    browser,
    browserVersion,
    engine,
    os,
    deviceType,
    isAutomated,
    signatureMatch,
    tokens,
    anomalies,
    riskHint,
  };
}

/* -------------------- Hash Detection -------------------- */

function analyzeHash(raw: string): HashDetails {
  const normalized = raw.toLowerCase();
  const algorithm: HashDetails['algorithm'] =
    normalized.length === 32
      ? 'MD5 (128-bit)'
      : normalized.length === 40
        ? 'SHA-1 (160-bit)'
        : 'SHA-256 (256-bit)';
  return {
    normalized,
    algorithm,
    length: normalized.length,
    entropy: shannonEntropy(normalized),
  };
}

/* -------------------- Log Format Parser -------------------- */

const APACHE_COMBINED_RE =
  /^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)\s+HTTP\/[\d.]+"\s+(\d{3})\s+(\d+|-)(?:\s+"([^"]*)"\s+"([^"]*)")?/;

const SYSLOG_RE = /^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:]+):\s*(.*)$/;

function detectAndParseLine(raw: string, lineNumber: number): {
  entry: ParsedLogEntry;
  explicitUserAgents: string[];
  explicitHostnames: string[];
  explicitIps: string[];
} {
  const explicitUserAgents: string[] = [];
  const explicitHostnames: string[] = [];
  const explicitIps: string[] = [];

  const trimmed = raw.trim();
  const entry: ParsedLogEntry = {
    id: `line-${lineNumber}`,
    lineNumber,
    raw: trimmed,
    format: 'freeform',
    artifactIds: [],
  };

  // 1. JSON log line
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    try {
      const obj = JSON.parse(trimmed) as Record<string, unknown>;
      entry.format = 'json';
      const ts = obj.timestamp ?? obj.time ?? obj.ts ?? obj['@timestamp'];
      if (typeof ts === 'string') entry.timestamp = ts;
      const src = obj.src_ip ?? obj.source_ip ?? obj.client_ip ?? obj.ip ?? obj.remote_addr;
      if (typeof src === 'string') {
        entry.sourceIp = src;
        explicitIps.push(src);
      }
      const dst = obj.dst_ip ?? obj.dest_ip ?? obj.destination_ip;
      if (typeof dst === 'string') {
        entry.destIp = dst;
        explicitIps.push(dst);
      }
      const ua = obj.user_agent ?? obj.userAgent ?? obj.ua ?? obj.agent;
      if (typeof ua === 'string' && ua.trim() && ua !== '-') {
        entry.userAgent = ua.trim();
        explicitUserAgents.push(ua.trim());
      }
      const host = obj.hostname ?? obj.host ?? obj.domain ?? obj.query ?? obj.sni;
      if (typeof host === 'string' && host.trim()) {
        entry.hostname = host.trim();
        explicitHostnames.push(host.trim());
      }
      if (typeof obj.method === 'string') entry.method = obj.method;
      if (typeof obj.path === 'string' || typeof obj.uri === 'string') {
        entry.path = String(obj.path ?? obj.uri);
      }
      if (typeof obj.status === 'number' || typeof obj.status_code === 'number') {
        entry.statusCode = Number(obj.status ?? obj.status_code);
      }
      return { entry, explicitUserAgents, explicitHostnames, explicitIps };
    } catch {
      // Fallback to regex extraction
    }
  }

  // 2. Apache / Nginx Common & Combined Log Format
  const apacheMatch = trimmed.match(APACHE_COMBINED_RE);
  if (apacheMatch) {
    entry.format = 'apache_nginx';
    entry.sourceIp = apacheMatch[1];
    explicitIps.push(apacheMatch[1]);
    entry.timestamp = apacheMatch[2];
    entry.method = apacheMatch[3];
    entry.path = apacheMatch[4];
    entry.statusCode = Number(apacheMatch[5]);
    entry.bytes = apacheMatch[6] === '-' ? 0 : Number(apacheMatch[6]);
    if (apacheMatch[8] && apacheMatch[8] !== '-') {
      entry.userAgent = apacheMatch[8];
      explicitUserAgents.push(apacheMatch[8]);
    }
    return { entry, explicitUserAgents, explicitHostnames, explicitIps };
  }

  // 3. Key=Value Firewall / CEF-like log
  if (/\b(?:src|srcip|dst|dstip|user_agent|host|hostname)=/i.test(trimmed)) {
    entry.format = 'kv_firewall';
    const srcM = trimmed.match(/\b(?:src|srcip|src_ip)=([^\s"]+)/i);
    if (srcM?.[1]) {
      entry.sourceIp = srcM[1];
      explicitIps.push(srcM[1]);
    }
    const dstM = trimmed.match(/\b(?:dst|dstip|dst_ip)=([^\s"]+)/i);
    if (dstM?.[1]) {
      entry.destIp = dstM[1];
      explicitIps.push(dstM[1]);
    }
    const uaM = trimmed.match(/\b(?:user_agent|ua)="([^"]+)"/i);
    if (uaM?.[1]) {
      entry.userAgent = uaM[1];
      explicitUserAgents.push(uaM[1]);
    }
    const hostM = trimmed.match(/\b(?:host|hostname|domain)="?([^\s"]+)"?/i);
    if (hostM?.[1]) {
      entry.hostname = hostM[1];
      explicitHostnames.push(hostM[1]);
    }
    return { entry, explicitUserAgents, explicitHostnames, explicitIps };
  }

  // 4. Syslog RFC 3164
  const syslogMatch = trimmed.match(SYSLOG_RE);
  if (syslogMatch) {
    entry.format = 'syslog';
    entry.timestamp = syslogMatch[1];
    entry.hostname = syslogMatch[2];
    return { entry, explicitUserAgents, explicitHostnames, explicitIps };
  }

  // 5. CSV / TSV detection
  if (trimmed.includes('\t') || (trimmed.split(',').length >= 4 && !trimmed.includes('Mozilla/'))) {
    entry.format = 'csv_tsv';
  }

  // 6. Standalone User-Agent line detection
  if (
    /^(Mozilla\/|curl\/|Wget\/|python-requests|python-urllib|Go-http-client|sqlmap|Nikto|Nmap|Masscan|ZGrab|Nuclei|Shodan|Censys|Googlebot|Bingbot|HeadlessChrome|PowerShell|libwww-perl)/i.test(
      trimmed
    ) &&
    trimmed.length < 400
  ) {
    entry.userAgent = trimmed;
    explicitUserAgents.push(trimmed);
  }

  return { entry, explicitUserAgents, explicitHostnames, explicitIps };
}

/* -------------------- Extraction Regexes -------------------- */

const CIDR_V4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\/(?:[0-9]|[12][0-9]|3[0-2])\b/g;
const IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const IPV6_CANDIDATE_RE = /(?:^|[\s,;"'()[\]{}=])((?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:\/\d{1,3})?)(?=$|[\s,;"'()[\]{}])/g;
const ASN_RE = /\bAS(\d{1,10})\b/gi;
const HOSTNAME_RE = /\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b/g;
const HASH_RE = /\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{32}\b/g;

// Filter out file extensions and non-domain strings mistakenly matching hostname regex
const IGNORED_PSEUDO_TLDS = new Set([
  'php', 'html', 'htm', 'css', 'js', 'json', 'jsonl', 'log', 'txt', 'csv', 'xml',
  'png', 'jpg', 'jpeg', 'gif', 'svg', 'ico', 'pdf', 'zip', 'tar', 'gz', 'exe',
  'dll', 'bat', 'ps1', 'sh', 'py', 'env', 'conf', 'ini', 'bak', 'sql', 'db',
  'woff', 'ttf', 'webp', 'mp4', 'aspx', 'jsp', 'cgi',
]);

/* -------------------- Core Investigation Engine -------------------- */

export function runForensicAnalysis(
  rawInput: string,
  options?: { fileName?: string; notes?: string }
): AnalysisResult {
  const lines = rawInput.split(/\r?\n/);
  const formatSet = new Set<LogFormatType>();
  const logEntries: ParsedLogEntry[] = [];

  // Map key `${type}:${normalized}` -> artifact builder
  const artifactMap = new Map<
    string,
    {
      type: ArtifactType;
      value: string;
      rawValue: string;
      count: number;
      lineNumbers: Set<number>;
      contexts: Set<string>;
    }
  >();

  const register = (
    type: ArtifactType,
    normValue: string,
    rawValue: string,
    lineNo: number,
    context?: string
  ): string => {
    const key = `${type}::${normValue}`;
    let existing = artifactMap.get(key);
    if (!existing) {
      existing = {
        type,
        value: normValue,
        rawValue,
        count: 0,
        lineNumbers: new Set(),
        contexts: new Set(),
      };
      artifactMap.set(key, existing);
    }
    existing.count += 1;
    existing.lineNumbers.add(lineNo);
    if (context && existing.contexts.size < 4) existing.contexts.add(context);
    return key;
  };

  lines.forEach((rawLine, idx) => {
    const lineNo = idx + 1;
    const trimmed = rawLine.trim();
    if (!trimmed) return;

    const { entry, explicitUserAgents, explicitHostnames, explicitIps } =
      detectAndParseLine(trimmed, lineNo);
    formatSet.add(entry.format);

    const lineArtifactIds = new Set<string>();
    const contextSnippet = trimmed.length > 140 ? `${trimmed.slice(0, 140)}…` : trimmed;

    // 1. Bare integer ASN line (e.g. user enters "15169")
    if (/^\d{1,10}$/.test(trimmed)) {
      const n = Number(trimmed);
      if (n >= 0 && n <= 4294967295) {
        lineArtifactIds.add(register('asn', `AS${n}`, `AS${n}`, lineNo, contextSnippet));
        entry.artifactIds = Array.from(lineArtifactIds);
        logEntries.push(entry);
        return;
      }
    }

    // 2. CIDRs (IPv4)
    const cidrV4Matches = trimmed.match(CIDR_V4_RE) ?? [];
    for (const c of cidrV4Matches) {
      const parsed = analyzeCIDR(c);
      if (parsed) {
        lineArtifactIds.add(register('cidr', parsed.raw, c, lineNo, contextSnippet));
      }
    }

    // 3. Explicit IPs & Regex IPv4 (avoid duplicating CIDR bases)
    const cidrBases = new Set(cidrV4Matches.map((c) => c.split('/')[0]));
    const ipv4Candidates = [...explicitIps, ...(trimmed.match(IPV4_RE) ?? [])];
    for (const ip of ipv4Candidates) {
      if (isValidIPv4(ip) && !cidrBases.has(ip)) {
        lineArtifactIds.add(register('ipv4', ip, ip, lineNo, contextSnippet));
      }
    }

    // 4. IPv6 & IPv6 CIDRs
    let v6Match: RegExpExecArray | null;
    IPV6_CANDIDATE_RE.lastIndex = 0;
    while ((v6Match = IPV6_CANDIDATE_RE.exec(trimmed)) !== null) {
      const token = v6Match[1];
      if (!token || !token.includes(':')) continue;
      // Ignore pure HH:MM:SS timestamps
      if (/^\d{1,2}:\d{2}(:\d{2})?$/.test(token)) continue;
      if (token.includes('/')) {
        const parsed = analyzeCIDR(token);
        if (parsed && parsed.version === 6) {
          lineArtifactIds.add(register('cidr', parsed.raw, token, lineNo, contextSnippet));
        }
      } else if (isValidIPv6(token)) {
        const info = analyzeIPv6(token);
        lineArtifactIds.add(register('ipv6', info.normalized, token, lineNo, contextSnippet));
      }
    }
    // Check standalone IPv6 explicit strings (from JSON fields)
    for (const ip of explicitIps) {
      if (ip.includes(':') && isValidIPv6(ip)) {
        const info = analyzeIPv6(ip);
        lineArtifactIds.add(register('ipv6', info.normalized, ip, lineNo, contextSnippet));
      }
    }

    // 5. ASNs
    let asnMatch: RegExpExecArray | null;
    ASN_RE.lastIndex = 0;
    while ((asnMatch = ASN_RE.exec(trimmed)) !== null) {
      const n = Number(asnMatch[1]);
      if (n >= 0 && n <= 4294967295) {
        lineArtifactIds.add(register('asn', `AS${n}`, asnMatch[0].toUpperCase(), lineNo, contextSnippet));
      }
    }

    // 6. Explicit User-Agents
    for (const ua of explicitUserAgents) {
      lineArtifactIds.add(register('user_agent', ua, ua, lineNo, contextSnippet));
    }

    // 7. Hostnames (skip inside pure UA string lines)
    const isStandaloneUA = explicitUserAgents.includes(trimmed);
    if (!isStandaloneUA) {
      const hostSearchTarget = explicitUserAgents.reduce(
        (acc, ua) => acc.replace(ua, ' '),
        trimmed
      );
      const candidates = [
        ...explicitHostnames,
        ...(hostSearchTarget.match(HOSTNAME_RE) ?? []),
      ];
      for (const h of candidates) {
        const clean = h.trim().replace(/^\.+|\.+$/g, '');
        if (!clean || isValidIPv4(clean)) continue;
        const parts = clean.toLowerCase().split('.');
        const tld = parts[parts.length - 1];
        if (IGNORED_PSEUDO_TLDS.has(tld)) continue;
        // Skip HTTP versions or software version numbers
        if (/^\d+(\.\d+)+$/.test(clean)) continue;
        lineArtifactIds.add(
          register('hostname', clean.toLowerCase(), clean, lineNo, contextSnippet)
        );
      }
    }

    // 8. Cryptographic Hashes (MD5/SHA-1/SHA-256)
    const hashMatches = trimmed.match(HASH_RE) ?? [];
    for (const h of hashMatches) {
      // Avoid matching pure numeric strings
      if (/^\d+$/.test(h)) continue;
      lineArtifactIds.add(register('hash', h.toLowerCase(), h, lineNo, contextSnippet));
    }

    entry.artifactIds = Array.from(lineArtifactIds);
    logEntries.push(entry);
  });

  // Build rich ForensicArtifact objects
  const artifacts: ForensicArtifact[] = [];
  const summaryCounts: Record<ArtifactType, number> = {
    ipv4: 0,
    ipv6: 0,
    cidr: 0,
    asn: 0,
    hostname: 0,
    user_agent: 0,
    hash: 0,
  };

  for (const [key, item] of artifactMap.entries()) {
    summaryCounts[item.type] += 1;
    const base: ForensicArtifact = {
      id: key,
      type: item.type,
      value: item.value,
      displayLabel: item.value,
      count: item.count,
      lineNumbers: Array.from(item.lineNumbers).sort((a, b) => a - b),
      sourceContext: Array.from(item.contexts),
      summary: '',
      tags: [],
    };

    if (item.type === 'ipv4') {
      const d = analyzeIPv4(item.value);
      base.ipv4 = d;
      base.summary = d.knownPrefix
        ? `${d.knownPrefix.org} · ${d.knownPrefix.category} · ${d.rir}`
        : `${d.rfcScope} · ${d.rir}`;
      if (!d.isPublic) base.tags.push(d.rfcRef);
      if (d.knownPrefix) base.tags.push(d.knownPrefix.org, `AS${d.knownPrefix.asn}`);
      base.tags.push(d.rir);
    } else if (item.type === 'ipv6') {
      const d = analyzeIPv6(item.value);
      base.ipv6 = d;
      base.summary = d.knownPrefix
        ? `${d.knownPrefix.org} · ${d.knownPrefix.category} · ${d.rir}`
        : `${d.rfcScope} · ${d.rir}`;
      if (!d.isPublic) base.tags.push(d.rfcRef);
      if (d.knownPrefix) base.tags.push(d.knownPrefix.org, `AS${d.knownPrefix.asn}`);
      base.tags.push(d.rir);
    } else if (item.type === 'cidr') {
      const d = analyzeCIDR(item.value);
      if (d) {
        base.cidr = d;
        base.summary = `IPv${d.version} block · ${d.totalAddresses} addresses · ${d.rir}`;
        base.tags.push(`IPv${d.version}`, d.rir);
      }
    } else if (item.type === 'asn') {
      const num = Number(item.value.replace(/^AS/i, ''));
      const d = analyzeASN(num);
      base.asn = d;
      base.summary = d.inLocalCatalog
        ? `${d.org} · ${d.category} · ${d.rir}`
        : `${d.bitSize} · ${d.ianaBlock}`;
      base.tags.push(d.bitSize.split(' ')[0]);
      if (d.inLocalCatalog && d.category) base.tags.push(d.category);
      else if (d.isPrivateOrSpecial && d.rfcRef) base.tags.push(d.rfcRef);
    } else if (item.type === 'hostname') {
      const d = analyzeHostname(item.rawValue);
      base.hostname = d;
      base.displayLabel = item.rawValue;
      base.summary = `Root: ${d.registrableDomain} · Entropy ${d.entropy} (${d.entropyAssessment})`;
      if (d.isPunycode || d.hasNonAscii) base.tags.push('IDN / Punycode');
      if (d.entropyAssessment.startsWith('High')) base.tags.push('High Entropy');
      if (d.suspiciousKeywords.length > 0) base.tags.push('Sensitive Keyword');
    } else if (item.type === 'user_agent') {
      const d = analyzeUserAgent(item.value);
      base.userAgent = d;
      base.displayLabel =
        d.browser !== 'Unknown'
          ? `${d.browser}${d.browserVersion !== '—' ? ` ${d.browserVersion}` : ''}${d.os !== 'Unknown' ? ` · ${d.os}` : ''}`
          : d.raw.slice(0, 52);
      base.summary = d.riskHint;
      base.tags.push(d.deviceType);
      if (d.anomalies.length > 0) base.tags.push('Anomaly');
    } else if (item.type === 'hash') {
      const d = analyzeHash(item.value);
      base.hash = d;
      base.displayLabel = `${item.value.slice(0, 12)}…${item.value.slice(-6)}`;
      base.summary = `${d.algorithm} digest`;
      base.tags.push(d.algorithm.split(' ')[0]);
    }

    artifacts.push(base);
  }

  // Sort artifacts cleanly: IPs, CIDRs, ASNs, Hostnames, UAs, Hashes
  const order: Record<ArtifactType, number> = {
    ipv4: 0,
    ipv6: 1,
    cidr: 2,
    asn: 3,
    hostname: 4,
    user_agent: 5,
    hash: 6,
  };
  artifacts.sort((a, b) => {
    const diff = order[a.type] - order[b.type];
    if (diff !== 0) return diff;
    return b.count - a.count || a.value.localeCompare(b.value);
  });

  // Compute pairwise relationships (cap to 45 artifacts for instant browser responsiveness)
  const relationships = computeRelationships(artifacts, logEntries);

  // Build subnet clusters (IPv4 /24 & IPv6 /48 grouping)
  const subnetClusters = buildSubnetClusters(artifacts);

  // Safely detect and statically decode embedded encoded payloads in log lines
  const decodedPayloads = scanLogLinesForPayloads(lines);

  return {
    id: `case-${Date.now()}`,
    createdAt: new Date().toISOString(),
    inputPreview: rawInput.slice(0, 220),
    fileName: options?.fileName,
    totalLines: lines.filter((l) => l.trim().length > 0).length,
    detectedFormats: Array.from(formatSet),
    logEntries,
    artifacts,
    relationships,
    subnetClusters,
    summaryCounts,
    decodedPayloads,
    notes: options?.notes ?? '',
  };
}

/* -------------------- Subnet Cluster Builder -------------------- */

function buildSubnetClusters(artifacts: ForensicArtifact[]) {
  const groups = new Map<string, { version: 4 | 6; rir: string; members: Set<string>; label: string }>();

  for (const a of artifacts) {
    if (a.type === 'ipv4' && a.ipv4) {
      const octs = a.value.split('.');
      const cidr = `${octs[0]}.${octs[1]}.${octs[2]}.0/24`;
      const existing = groups.get(cidr);
      const label = a.ipv4.knownPrefix
        ? `${a.ipv4.knownPrefix.org} (${a.ipv4.knownPrefix.category})`
        : a.ipv4.rfcScope;
      if (existing) existing.members.add(a.value);
      else groups.set(cidr, { version: 4, rir: a.ipv4.rir, members: new Set([a.value]), label });
    } else if (a.type === 'ipv6' && a.ipv6) {
      const cidr = a.ipv6.prefix48;
      const existing = groups.get(cidr);
      const label = a.ipv6.knownPrefix
        ? `${a.ipv6.knownPrefix.org} (${a.ipv6.knownPrefix.category})`
        : a.ipv6.rfcScope;
      if (existing) existing.members.add(a.value);
      else groups.set(cidr, { version: 6, rir: a.ipv6.rir, members: new Set([a.value]), label });
    }
  }

  return Array.from(groups.entries())
    .map(([cidr, g]) => ({
      cidr,
      version: g.version,
      label: g.label,
      rir: g.rir,
      members: Array.from(g.members),
    }))
    .sort((a, b) => b.members.length - a.members.length || a.cidr.localeCompare(b.cidr));
}

/* -------------------- Pairwise Relationship Engine -------------------- */

function computeRelationships(
  artifacts: ForensicArtifact[],
  logEntries: ParsedLogEntry[]
): ArtifactRelationship[] {
  const results: ArtifactRelationship[] = [];
  const cap = Math.min(artifacts.length, 40);
  const subset = artifacts.slice(0, cap);

  // Build quick line co-occurrence lookup
  const lineIndex = new Map<string, Set<number>>();
  for (const e of logEntries) {
    for (const id of e.artifactIds) {
      let s = lineIndex.get(id);
      if (!s) {
        s = new Set();
        lineIndex.set(id, s);
      }
      s.add(e.lineNumber);
    }
  }

  const getCoLines = (idA: string, idB: string): number[] => {
    const a = lineIndex.get(idA);
    const b = lineIndex.get(idB);
    if (!a || !b) return [];
    const common: number[] = [];
    for (const ln of a) if (b.has(ln)) common.push(ln);
    return common.sort((x, y) => x - y);
  };

  for (let i = 0; i < subset.length; i++) {
    for (let j = i + 1; j < subset.length; j++) {
      const a = subset[i];
      const b = subset[j];
      const coLines = getCoLines(a.id, b.id);

      let rel: ArtifactRelationship | null = null;

      if (a.type === 'ipv4' && b.type === 'ipv4' && a.ipv4 && b.ipv4) {
        rel = compareIPv4Pair(a, b, coLines);
      } else if (a.type === 'ipv6' && b.type === 'ipv6' && a.ipv6 && b.ipv6) {
        rel = compareIPv6Pair(a, b, coLines);
      } else if (a.type === 'asn' && b.type === 'asn' && a.asn && b.asn) {
        rel = compareASNPair(a, b, coLines);
      } else if (
        (a.type === 'ipv4' || a.type === 'ipv6') &&
        b.type === 'asn' &&
        b.asn
      ) {
        rel = compareIpAndAsn(a, b, coLines);
      } else if (a.type === 'asn' && (b.type === 'ipv4' || b.type === 'ipv6')) {
        rel = compareIpAndAsn(b, a, coLines);
      } else if (a.type === 'hostname' && b.type === 'hostname' && a.hostname && b.hostname) {
        rel = compareHostnamePair(a, b, coLines);
      } else if (a.type === 'user_agent' && b.type === 'user_agent' && a.userAgent && b.userAgent) {
        rel = compareUAPair(a, b, coLines);
      } else if ((a.type === 'ipv4' || a.type === 'ipv6') && b.type === 'cidr' && b.cidr) {
        rel = compareIpAndCidr(a, b, coLines);
      } else if (coLines.length > 0) {
        // Cross-artifact co-occurrence in same log entries
        rel = compareCoOccurrence(a, b, coLines);
      }

      if (rel) results.push(rel);
    }
  }

  const strengthWeight: Record<RelationshipStrength, number> = {
    exact: 5,
    strong: 4,
    moderate: 3,
    weak: 2,
    unrelated: 1,
  };
  results.sort(
    (x, y) =>
      strengthWeight[y.strength] - strengthWeight[x.strength] ||
      (y.sharedPrefixBits ?? 0) - (x.sharedPrefixBits ?? 0) ||
      y.coOccurrenceLines.length - x.coOccurrenceLines.length
  );

  return results;
}

function compareIPv4Pair(
  a: ForensicArtifact,
  b: ForensicArtifact,
  coLines: number[]
): ArtifactRelationship {
  const da = a.ipv4!;
  const db = b.ipv4!;
  const p = getIPv4SharedPrefix(a.value, b.value);

  const sharedAttributes: string[] = [];
  const supportingEvidence: string[] = [];
  const caveatsAgainstRelation: string[] = [];

  const sameKnownOrg =
    da.knownPrefix && db.knownPrefix && da.knownPrefix.org === db.knownPrefix.org;
  const sameKnownAsn =
    da.knownPrefix && db.knownPrefix && da.knownPrefix.asn === db.knownPrefix.asn;
  const sameRir = da.rir === db.rir;
  const same24 = p.bits >= 24;
  const same16 = p.bits >= 16;

  if (same24) {
    sharedAttributes.push('Same /24 subnet');
    supportingEvidence.push(`Both addresses fall inside ${p.supernet} (share ${p.bits} of 32 bits, host distance: ${p.distance.toLocaleString('en-US')}).`);
  } else if (same16) {
    sharedAttributes.push('Same /16 network block');
    supportingEvidence.push(`Share ${p.bits} leading bits inside minimal supernet ${p.supernet} (distance: ${p.distance.toLocaleString('en-US')} addresses).`);
  } else if (p.bits >= 8) {
    sharedAttributes.push(`Shared /${p.bits} prefix`);
    supportingEvidence.push(`Share first ${p.bits} bits (${p.supernet}), though separated by ${p.distance.toLocaleString('en-US')} addresses.`);
  }

  if (sameKnownOrg) {
    sharedAttributes.push(`Same provider: ${da.knownPrefix!.org}`);
    supportingEvidence.push(`Both match published open-source prefixes for ${da.knownPrefix!.org} (AS${da.knownPrefix!.asn}).`);
  }
  if (sameRir && da.isPublic && db.isPublic) {
    sharedAttributes.push(`Same RIR: ${da.rir}`);
    supportingEvidence.push(`Both belong to ${da.rir} IANA /8 space.`);
  }
  if (!da.isPublic && !db.isPublic && da.rfcRef === db.rfcRef) {
    sharedAttributes.push(`Both ${da.rfcRef}`);
    supportingEvidence.push(`Both are non-routable ${da.rfcScope}.`);
  }
  if (coLines.length > 0) {
    sharedAttributes.push(`Co-occurred (${coLines.length} line${coLines.length > 1 ? 's' : ''})`);
    supportingEvidence.push(`Observed together on log line(s): ${coLines.slice(0, 6).join(', ')}.`);
  }

  // Honest forensic caveats
  if (sameKnownOrg && /CDN|Cloud|VPS|DNS|Anonymization|Tor/i.test(da.knownPrefix!.category)) {
    caveatsAgainstRelation.push(
      `${da.knownPrefix!.org} is a ${da.knownPrefix!.category}. Thousands of unrelated customers, domains, or users share adjacent IPs in this space.`
    );
  }
  if (same24 && da.isPublic && !sameKnownOrg) {
    caveatsAgainstRelation.push(
      'Even within the same /24 subnet, residential ISPs, mobile carriers, and VPS hosts reassign IPs dynamically to unrelated users.'
    );
  }
  if (!same16 && !sameKnownOrg && da.isPublic && db.isPublic) {
    caveatsAgainstRelation.push(
      `Only ${p.bits} bits match (${p.supernet}). Sharing an RIR or /8 block covers tens of millions of unrelated networks.`
    );
  }
  if (!da.isPublic || !db.isPublic) {
    caveatsAgainstRelation.push(
      'Private/documentation/reserved IP addresses (RFC 1918 / RFC 5737 / RFC 6598) are reused locally across organizations worldwide and cannot be globally attributed.'
    );
  }
  if (caveatsAgainstRelation.length === 0) {
    caveatsAgainstRelation.push('No live BGP routing or WHOIS data is queried offline; confirm current netblock ownership via RIR WHOIS before attribution.');
  }

  let strength: RelationshipStrength = 'unrelated';
  let verdictTitle = 'No direct subnet or provider link';
  let sameSubnetOrNetwork = false;

  if (same24 || sameKnownAsn) {
    strength = 'strong';
    sameSubnetOrNetwork = true;
    verdictTitle = same24
      ? `Same /24 subnet (${p.supernet})`
      : `Same known network operator (AS${da.knownPrefix!.asn})`;
  } else if (same16 || sameKnownOrg) {
    strength = 'moderate';
    sameSubnetOrNetwork = same16;
    verdictTitle = same16
      ? `Same /16 supernet (${p.supernet})`
      : `Same published provider (${da.knownPrefix!.org})`;
  } else if (p.bits >= 8 || sameRir || coLines.length > 0) {
    strength = 'weak';
    verdictTitle = sameRir ? `Same RIR region (${da.rir}), distinct subnets` : 'Shared log context only';
  }

  return {
    id: `rel::${a.id}::${b.id}`,
    sourceId: a.id,
    targetId: b.id,
    sourceValue: a.value,
    targetValue: b.value,
    sourceType: 'ipv4',
    targetType: 'ipv4',
    pairKind: 'IPv4 ↔ IPv4',
    strength,
    verdictTitle,
    sameSubnetOrNetwork,
    sharedPrefixCidr: p.supernet,
    sharedPrefixBits: p.bits,
    sharedAttributes,
    supportingEvidence:
      supportingEvidence.length > 0
        ? supportingEvidence
        : ['No overlapping subnet prefix, known provider, or log co-occurrence found offline.'],
    caveatsAgainstRelation,
    coOccurrenceLines: coLines,
    binaryDiff: {
      labelA: a.value,
      labelB: b.value,
      version: 4,
      bitsA: p.bitsA,
      bitsB: p.bitsB,
      sharedPrefixBits: p.bits,
      supernetCidr: p.supernet,
      addressDistance: p.distance.toLocaleString('en-US'),
    },
    recommendedChecks: [
      `whois -h whois.cymru.com " -v ${a.value}"`,
      `whois -h whois.cymru.com " -v ${b.value}"`,
      `dig -x ${a.value} +short && dig -x ${b.value} +short`,
    ],
    metricBadge: `/${p.bits} shared`,
  };
}

function compareIPv6Pair(
  a: ForensicArtifact,
  b: ForensicArtifact,
  coLines: number[]
): ArtifactRelationship {
  const da = a.ipv6!;
  const db = b.ipv6!;
  const p = getIPv6SharedPrefix(a.value, b.value);

  const sharedAttributes: string[] = [];
  const supportingEvidence: string[] = [];
  const caveatsAgainstRelation: string[] = [];

  const same64 = p.bits >= 64;
  const same48 = p.bits >= 48;
  const same32 = p.bits >= 32;
  const sameKnownOrg =
    da.knownPrefix && db.knownPrefix && da.knownPrefix.org === db.knownPrefix.org;

  if (same64) {
    sharedAttributes.push('Same /64 LAN prefix');
    supportingEvidence.push(`Both addresses sit inside the same /64 subnet (${p.supernet}).`);
  } else if (same48) {
    sharedAttributes.push('Same /48 site allocation');
    supportingEvidence.push(`Both share a /48 site prefix (${p.supernet}, ${p.bits} matching bits).`);
  } else if (same32) {
    sharedAttributes.push('Same /32 ISP/org block');
    supportingEvidence.push(`Both share a /32 prefix (${p.supernet}, ${p.bits} matching bits).`);
  }
  if (sameKnownOrg) {
    sharedAttributes.push(`Same provider: ${da.knownPrefix!.org}`);
    supportingEvidence.push(`Both match published IPv6 prefixes for ${da.knownPrefix!.org} (AS${da.knownPrefix!.asn}).`);
  }
  if (da.rir === db.rir && da.isPublic && db.isPublic) {
    sharedAttributes.push(`Same RIR: ${da.rir}`);
  }

  if (sameKnownOrg) {
    caveatsAgainstRelation.push(
      `${da.knownPrefix!.org} operates multi-tenant cloud/CDN/DNS IPv6 infrastructure; matching /32 or /48 prefixes can still belong to unrelated customers.`
    );
  }
  if (same64 && da.isPublic) {
    caveatsAgainstRelation.push(
      'IPv6 privacy extensions (RFC 8981) rotate interface identifiers within the same /64 subnet; one host generates many addresses over time.'
    );
  }
  caveatsAgainstRelation.push(
    'Offline analysis uses published static snapshots; confirm current BGP origin with RIR WHOIS or Team Cymru.'
  );

  let strength: RelationshipStrength = 'unrelated';
  let verdictTitle = 'Distinct IPv6 prefixes';
  let sameSubnetOrNetwork = false;

  if (same64 || (same48 && sameKnownOrg)) {
    strength = 'strong';
    sameSubnetOrNetwork = true;
    verdictTitle = same64 ? `Same /64 IPv6 subnet (${p.supernet})` : `Same /48 prefix (${da.knownPrefix!.org})`;
  } else if (same48 || same32 || sameKnownOrg) {
    strength = 'moderate';
    sameSubnetOrNetwork = same48;
    verdictTitle = same48 ? `Same /48 site prefix (${p.supernet})` : `Same /32 allocation (${p.supernet})`;
  } else if (da.rir === db.rir || coLines.length > 0) {
    strength = 'weak';
    verdictTitle = `Same RIR (${da.rir}), distinct prefixes`;
  }

  return {
    id: `rel::${a.id}::${b.id}`,
    sourceId: a.id,
    targetId: b.id,
    sourceValue: a.value,
    targetValue: b.value,
    sourceType: 'ipv6',
    targetType: 'ipv6',
    pairKind: 'IPv6 ↔ IPv6',
    strength,
    verdictTitle,
    sameSubnetOrNetwork,
    sharedPrefixCidr: p.supernet,
    sharedPrefixBits: p.bits,
    sharedAttributes,
    supportingEvidence:
      supportingEvidence.length > 0
        ? supportingEvidence
        : [`Only ${p.bits} leading bits match (${p.supernet}).`],
    caveatsAgainstRelation,
    coOccurrenceLines: coLines,
    binaryDiff: {
      labelA: a.value,
      labelB: b.value,
      version: 6,
      bitsA: p.bitsA.slice(0, 64),
      bitsB: p.bitsB.slice(0, 64),
      sharedPrefixBits: p.bits,
      supernetCidr: p.supernet,
      addressDistance: p.distance,
    },
    recommendedChecks: [
      `whois -h whois.cymru.com " -v ${a.value}"`,
      `whois -h whois.cymru.com " -v ${b.value}"`,
    ],
    metricBadge: `/${p.bits} shared`,
  };
}

function compareASNPair(
  a: ForensicArtifact,
  b: ForensicArtifact,
  coLines: number[]
): ArtifactRelationship {
  const da = a.asn!;
  const db = b.asn!;
  const sharedAttributes: string[] = [];
  const supportingEvidence: string[] = [];
  const caveatsAgainstRelation: string[] = [];

  const numericGap = Math.abs(da.number - db.number);
  const sameParent = da.parentGroup && db.parentGroup && da.parentGroup === db.parentGroup;
  const sameRir = da.inLocalCatalog && db.inLocalCatalog && da.rir === db.rir;
  const sameCategory = da.inLocalCatalog && db.inLocalCatalog && da.category === db.category;

  if (sameParent) {
    sharedAttributes.push(`Same parent organization: ${da.parentGroup}`);
    supportingEvidence.push(
      `Both ${da.formatted} (${da.org}) and ${db.formatted} (${db.org}) are publicly operated under ${da.parentGroup}.`
    );
  }
  if (sameCategory) {
    sharedAttributes.push(`Same network role: ${da.category}`);
    supportingEvidence.push(`Both serve a similar infrastructure role (${da.category}).`);
  }
  if (sameRir) {
    sharedAttributes.push(`Same RIR: ${da.rir}`);
    supportingEvidence.push(`Both ASNs are registered under ${da.rir}.`);
  }
  if (da.bitSize === db.bitSize) {
    sharedAttributes.push(da.bitSize);
  }

  // Crucial cybersecurity education: adjacent ASN fallacy!
  if (numericGap <= 25 && !sameParent) {
    caveatsAgainstRelation.push(
      `Numeric proximity (gap of ${numericGap}) does NOT imply ownership relation. RIRs assign sequential ASNs to completely unrelated organizations.`
    );
  }
  if (sameParent) {
    caveatsAgainstRelation.push(
      `Even when operated by the same parent (${da.parentGroup}), hyperscale cloud and CDN ASNs host millions of unrelated third-party customers.`
    );
  }
  if (!da.inLocalCatalog || !db.inLocalCatalog) {
    caveatsAgainstRelation.push(
      'One or both ASNs are outside ZetaSHERLOCK’s offline public catalog. Run WHOIS/PeeringDB lookups locally to verify legal entity, country, and peering policy.'
    );
  }
  if (sameCategory && /Cloud|CDN|Transit|ISP/i.test(da.category ?? '')) {
    caveatsAgainstRelation.push(
      'Similar network categories (e.g., both are cloud providers or Tier-1 transit carriers) reflect industry role, not shared control.'
    );
  }

  let strength: RelationshipStrength = 'unrelated';
  let verdictTitle = 'No known organizational link';
  let sameSubnetOrNetwork = false;

  if (sameParent) {
    strength = 'strong';
    sameSubnetOrNetwork = true;
    verdictTitle = `Same parent organization (${da.parentGroup})`;
  } else if (sameCategory || (sameRir && da.inLocalCatalog && db.inLocalCatalog)) {
    strength = 'moderate';
    verdictTitle = sameCategory
      ? `Same network type (${da.category}), different operators`
      : `Same RIR (${da.rir}), distinct organizations`;
  } else if (coLines.length > 0) {
    strength = 'weak';
    verdictTitle = 'Co-occurred in input only';
  }

  return {
    id: `rel::${a.id}::${b.id}`,
    sourceId: a.id,
    targetId: b.id,
    sourceValue: a.value,
    targetValue: b.value,
    sourceType: 'asn',
    targetType: 'asn',
    pairKind: 'ASN ↔ ASN',
    strength,
    verdictTitle,
    sameSubnetOrNetwork,
    sharedAttributes,
    supportingEvidence:
      supportingEvidence.length > 0
        ? supportingEvidence
        : [`Numeric distance is ${numericGap.toLocaleString('en-US')}. No shared parent org found in local open-source table.`],
    caveatsAgainstRelation:
      caveatsAgainstRelation.length > 0
        ? caveatsAgainstRelation
        : ['Verify BGP announcements, org-name handles, and abuse contacts via live RIR WHOIS.'],
    coOccurrenceLines: coLines,
    recommendedChecks: [
      `whois -h whois.radb.net ${da.formatted}`,
      `whois -h whois.radb.net ${db.formatted}`,
    ],
    metricBadge: `Δ ${numericGap.toLocaleString('en-US')}`,
  };
}

function compareIpAndAsn(
  ipArt: ForensicArtifact,
  asnArt: ForensicArtifact,
  coLines: number[]
): ArtifactRelationship | null {
  const known = ipArt.ipv4?.knownPrefix ?? ipArt.ipv6?.knownPrefix;
  const asnNum = asnArt.asn!.number;
  const matches = known && known.asn === asnNum;

  if (!matches && coLines.length === 0) return null;

  return {
    id: `rel::${ipArt.id}::${asnArt.id}`,
    sourceId: ipArt.id,
    targetId: asnArt.id,
    sourceValue: ipArt.value,
    targetValue: asnArt.value,
    sourceType: ipArt.type,
    targetType: 'asn',
    pairKind: 'IP ↔ ASN',
    strength: matches ? 'strong' : 'weak',
    verdictTitle: matches
      ? `${ipArt.value} belongs to published ${asnArt.value} prefix (${known!.cidr})`
      : 'Appeared on the same line (unverified offline)',
    sameSubnetOrNetwork: Boolean(matches),
    sharedPrefixCidr: matches ? known!.cidr : undefined,
    sharedAttributes: matches
      ? [`Prefix match: ${known!.cidr}`, known!.org]
      : [`Co-occurred (${coLines.length} lines)`],
    supportingEvidence: matches
      ? [`Offline open-source prefix snapshot maps ${ipArt.value} inside ${known!.cidr}, announced by ${asnArt.value} (${known!.org}).`]
      : [`Both tokens appear on line(s) ${coLines.slice(0, 5).join(', ')}.`],
    caveatsAgainstRelation: [
      matches
        ? `Confirm current BGP origin — prefixes can be transferred or re-announced under a different ASN over time.`
        : `Co-occurrence in text does not prove the IP is routed by ${asnArt.value}. Verify with Team Cymru WHOIS.`,
    ],
    coOccurrenceLines: coLines,
    recommendedChecks: [`whois -h whois.cymru.com " -v ${ipArt.value}"`],
  };
}

function compareHostnamePair(
  a: ForensicArtifact,
  b: ForensicArtifact,
  coLines: number[]
): ArtifactRelationship {
  const ha = a.hostname!;
  const hb = b.hostname!;
  const sharedAttributes: string[] = [];
  const supportingEvidence: string[] = [];
  const caveatsAgainstRelation: string[] = [];

  const sameRoot = ha.registrableDomain === hb.registrableDomain;
  const sameTld = ha.tld === hb.tld;
  const rootA = ha.registrableDomain.split('.')[0] ?? '';
  const rootB = hb.registrableDomain.split('.')[0] ?? '';
  const editDist = levenshtein(rootA, rootB);
  const skelA = visualSkeleton(rootA);
  const skelB = visualSkeleton(rootB);
  const skelDist = levenshtein(skelA, skelB);
  const isLookalike = !sameRoot && (skelDist === 0 || (editDist > 0 && editDist <= 2 && Math.max(rootA.length, rootB.length) >= 5));

  if (sameRoot) {
    sharedAttributes.push(`Same root domain: ${ha.registrableDomain}`);
    supportingEvidence.push(`Both hostnames share the registrable domain (eTLD+1) "${ha.registrableDomain}".`);
  }
  if (isLookalike) {
    sharedAttributes.push('Visual / typosquatting similarity');
    supportingEvidence.push(
      skelDist === 0
        ? `Homoglyph/substitution skeleton matches identically ("${skelA}") — high lookalike indicator (e.g., 1↔l, I↔l, 0↔o).`
        : `Root labels "${rootA}" and "${rootB}" differ by only ${editDist} character edit(s) (Levenshtein distance).`
    );
  }
  if (sameTld && !sameRoot) {
    sharedAttributes.push(`Same TLD: .${ha.tld}`);
  }
  if (coLines.length > 0) {
    sharedAttributes.push(`Co-occurred (${coLines.length} lines)`);
    supportingEvidence.push(`Seen together on log line(s): ${coLines.slice(0, 6).join(', ')}.`);
  }

  if (sameRoot) {
    caveatsAgainstRelation.push(
      'Shared hosting/multi-tenant platform suffixes (e.g. cloudfront.net, github.io, pages.dev) allow unrelated users to control sibling subdomains.'
    );
  }
  if (isLookalike) {
    caveatsAgainstRelation.push(
      'Similar spellings can occasionally be coincidence or legitimate defensive brand registrations. Confirm via RDAP/WHOIS registration dates and TLS certificate SANs.'
    );
  }
  if (caveatsAgainstRelation.length === 0) {
    caveatsAgainstRelation.push(
      'Without DNS resolution or WHOIS/RDAP records, offline analysis cannot verify whether two distinct domains share IP infrastructure or registrant.'
    );
  }

  let strength: RelationshipStrength = 'unrelated';
  let verdictTitle = 'Distinct registrable domains';
  let sameSubnetOrNetwork = false;

  if (sameRoot) {
    strength = 'strong';
    sameSubnetOrNetwork = true;
    verdictTitle = `Subdomains of ${ha.registrableDomain}`;
  } else if (isLookalike) {
    strength = 'strong';
    verdictTitle =
      skelDist === 0
        ? 'Potential homoglyph lookalike domain pair'
        : `Potential typosquatting pair (edit distance ${editDist})`;
  } else if (sameTld || coLines.length > 0) {
    strength = 'weak';
    verdictTitle = sameTld ? `Shared .${ha.tld} TLD only` : 'Shared log context';
  }

  return {
    id: `rel::${a.id}::${b.id}`,
    sourceId: a.id,
    targetId: b.id,
    sourceValue: a.displayLabel,
    targetValue: b.displayLabel,
    sourceType: 'hostname',
    targetType: 'hostname',
    pairKind: 'Hostname ↔ Hostname',
    strength,
    verdictTitle,
    sameSubnetOrNetwork,
    sharedAttributes,
    supportingEvidence:
      supportingEvidence.length > 0
        ? supportingEvidence
        : [`Root labels "${rootA}" and "${rootB}" have edit distance ${editDist}.`],
    caveatsAgainstRelation,
    coOccurrenceLines: coLines,
    recommendedChecks: [
      `dig +short A ${ha.normalized} AAAA ${ha.normalized}`,
      `dig +short A ${hb.normalized} AAAA ${hb.normalized}`,
      `whois ${ha.registrableDomain}`,
    ],
    metricBadge: isLookalike ? `dist ${editDist}` : sameRoot ? 'same root' : undefined,
  };
}

function compareUAPair(
  a: ForensicArtifact,
  b: ForensicArtifact,
  coLines: number[]
): ArtifactRelationship {
  const ua = a.userAgent!;
  const ub = b.userAgent!;
  const sim = jaccardSimilarity(ua.tokens, ub.tokens);
  const sharedAttributes: string[] = [];
  const supportingEvidence: string[] = [];
  const caveatsAgainstRelation: string[] = [
    'HTTP User-Agent strings are completely client-controlled and trivial to spoof. Matching UAs never prove the same actor or device.',
  ];

  if (ua.browser === ub.browser && ua.browser !== 'Unknown') {
    sharedAttributes.push(`Same client: ${ua.browser}`);
    supportingEvidence.push(`Both identify as ${ua.browser}.`);
  }
  if (ua.os === ub.os && ua.os !== 'Unknown') {
    sharedAttributes.push(`Same OS: ${ua.os}`);
    supportingEvidence.push(`Both report ${ua.os}.`);
  }
  if (ua.isAutomated && ub.isAutomated) {
    sharedAttributes.push('Both automated / CLI');
    supportingEvidence.push(`Both match automated/scanner client patterns (${ua.deviceType} / ${ub.deviceType}).`);
  }
  if (sim.shared.length > 0) {
    supportingEvidence.push(`Token Jaccard similarity: ${(sim.score * 100).toFixed(0)}% (${sim.shared.slice(0, 6).join(', ')}).`);
  }

  let strength: RelationshipStrength = 'unrelated';
  let verdictTitle = 'Distinct client signatures';

  if (sim.score >= 0.7) {
    strength = 'moderate';
    verdictTitle = `High User-Agent token overlap (${(sim.score * 100).toFixed(0)}%)`;
  } else if (ua.isAutomated && ub.isAutomated) {
    strength = 'moderate';
    verdictTitle = 'Both exhibit automated / scripting signatures';
  } else if (sim.score >= 0.35 || (ua.browser === ub.browser && ua.browser !== 'Unknown')) {
    strength = 'weak';
    verdictTitle = `Partial token overlap (${(sim.score * 100).toFixed(0)}%)`;
  }

  return {
    id: `rel::${a.id}::${b.id}`,
    sourceId: a.id,
    targetId: b.id,
    sourceValue: a.displayLabel,
    targetValue: b.displayLabel,
    sourceType: 'user_agent',
    targetType: 'user_agent',
    pairKind: 'User-Agent ↔ User-Agent',
    strength,
    verdictTitle,
    sameSubnetOrNetwork: false,
    sharedAttributes,
    supportingEvidence:
      supportingEvidence.length > 0
        ? supportingEvidence
        : ['Minimal shared header tokens between these User-Agents.'],
    caveatsAgainstRelation,
    coOccurrenceLines: coLines,
    recommendedChecks: [
      'Correlate request timing, TLS JA3/JA4 fingerprints, and HTTP/2 frame order (cannot be determined from UA alone).',
    ],
    metricBadge: `${(sim.score * 100).toFixed(0)}% tokens`,
  };
}

function compareIpAndCidr(
  ipArt: ForensicArtifact,
  cidrArt: ForensicArtifact,
  coLines: number[]
): ArtifactRelationship | null {
  const cidr = cidrArt.cidr!;
  if ((ipArt.type === 'ipv4' && cidr.version !== 4) || (ipArt.type === 'ipv6' && cidr.version !== 6)) {
    return null;
  }
  const inside =
    ipArt.type === 'ipv4'
      ? getIPv4SharedPrefix(ipArt.value, cidr.networkAddress).bits >= cidr.prefixLength
      : getIPv6SharedPrefix(ipArt.value, cidr.networkAddress).bits >= cidr.prefixLength;

  return {
    id: `rel::${ipArt.id}::${cidrArt.id}`,
    sourceId: ipArt.id,
    targetId: cidrArt.id,
    sourceValue: ipArt.value,
    targetValue: cidrArt.value,
    sourceType: ipArt.type,
    targetType: 'cidr',
    pairKind: 'IP ↔ CIDR',
    strength: inside ? 'exact' : 'unrelated',
    verdictTitle: inside
      ? `${ipArt.value} is inside ${cidr.raw}`
      : `${ipArt.value} is outside ${cidr.raw}`,
    sameSubnetOrNetwork: inside,
    sharedPrefixCidr: inside ? cidr.raw : undefined,
    sharedPrefixBits: inside ? cidr.prefixLength : undefined,
    sharedAttributes: inside ? ['Subnet member'] : ['Outside range'],
    supportingEvidence: inside
      ? [`Bitwise mask verification confirms ${ipArt.value} belongs to ${cidr.raw} (${cidr.totalAddresses} addresses).`]
      : [`Bitwise mask verification shows ${ipArt.value} does not fall inside ${cidr.raw}.`],
    caveatsAgainstRelation: [
      'Subnet membership is mathematically exact, but shared ownership still depends on whether the block is dedicated, dynamic ISP, or multi-tenant cloud.',
    ],
    coOccurrenceLines: coLines,
    recommendedChecks: [`whois ${cidr.networkAddress}`],
    metricBadge: inside ? 'Inside' : 'Outside',
  };
}

function compareCoOccurrence(
  a: ForensicArtifact,
  b: ForensicArtifact,
  coLines: number[]
): ArtifactRelationship {
  return {
    id: `rel::${a.id}::${b.id}`,
    sourceId: a.id,
    targetId: b.id,
    sourceValue: a.displayLabel,
    targetValue: b.displayLabel,
    sourceType: a.type,
    targetType: b.type,
    pairKind: 'Log Co-occurrence',
    strength: coLines.length >= 2 ? 'moderate' : 'weak',
    verdictTitle: `Observed together on ${coLines.length} log line${coLines.length > 1 ? 's' : ''}`,
    sameSubnetOrNetwork: false,
    sharedAttributes: [`Line(s): ${coLines.slice(0, 5).join(', ')}`],
    supportingEvidence: [
      `Both artifacts were parsed from the same log entry on line(s) ${coLines.slice(0, 8).join(', ')}.`,
    ],
    caveatsAgainstRelation: [
      'Log co-occurrence establishes correlation in a single record, NOT proof of exclusive identity (NAT, proxies, and spoofable headers can mix unrelated entities).',
    ],
    coOccurrenceLines: coLines,
    recommendedChecks: [
      'Inspect raw surrounding log entries, authentication records, and upstream proxy X-Forwarded-For trust boundaries.',
    ],
    metricBadge: `${coLines.length} line${coLines.length > 1 ? 's' : ''}`,
  };
}
