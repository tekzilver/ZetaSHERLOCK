import { useMemo, useState } from 'react';
import { Check, Copy, Search } from 'lucide-react';
import { ZETASHERLOCK_GITHUB_URL } from '../data/openSourceData';
import { useI18n } from '../i18n/I18nContext';
import { getAttribution } from '../utils/formatters';

interface GuideChapter {
  id: string;
  number: string;
  title: string;
  summary: string;
  sections: Array<{
    heading: string;
    body: string;
    example?: string;
  }>;
}

const GUIDE_CHAPTERS: GuideChapter[] = [
  {
    id: 'howto',
    number: '01',
    title: 'How to Use ZetaSHERLOCK',
    summary: 'Step-by-step workflow from dropping raw evidence to printing an attributed forensic report.',
    sections: [
      {
        heading: '1. Drop or Paste Any Supported Evidence',
        body: 'Navigate to Investigate and either drag-and-drop a log file (.log, .txt, .csv, .json, .jsonl, .syslog) up to 5 MB or paste raw text directly. ZetaSHERLOCK automatically parses IPv4, IPv6, CIDR blocks, ASNs (both AS15169 and standalone numbers), hostnames, User-Agent strings, and cryptographic hashes (MD5, SHA-1, SHA-256).',
      },
      {
        heading: '2. Review Parsed Artifacts & Details',
        body: 'Open Artifacts to search and filter extracted indicators. Click any row to inspect binary representation, reverse DNS PTR strings, RFC scope, IANA /8 RIR registry data, known published cloud/CDN prefixes, hostname entropy, or User-Agent anomalies.',
      },
      {
        heading: '3. Analyze Relationships & Caveats',
        body: 'Open Relationships to inspect pairwise links and the interactive correlation map. Every pair includes both supporting evidence ("why they can be related") and explicit caveats ("why they may NOT be related") so analysts never overstate attribution.',
      },
      {
        heading: '4. Strict Zero Persistence, Printing & Branded Emailing',
        body: 'ZetaSHERLOCK saves nothing to browser storage, cookies, or any server. Everything lives strictly in volatile RAM and is wiped immediately when you click Wipe Session or close the browser. Export findings via Print/PDF, CSV/JSON, Copy Z-Branded Email (for Gmail), or Download .eml Draft.',
      },
    ],
  },
  {
    id: 'ipv4-ipv6',
    number: '02',
    title: 'IPv4, IPv6, Binary Notation & Reverse DNS',
    summary: 'How IP addresses are structured mathematically and represented for forensic lookups.',
    sections: [
      {
        heading: 'IPv4 (32-bit)',
        body: 'An IPv4 address consists of four 8-bit octets (values 0–255), totaling 32 bits or 4,294,967,296 addresses. Converting addresses to binary reveals the exact bit boundary where two addresses belong to the same network versus different hosts.',
        example: '198.51.100.14 = 11000110.00110011.01100100.00001110  (Decimal: 3325256718)',
      },
      {
        heading: 'IPv6 (128-bit) & Compression (RFC 5952)',
        body: 'IPv6 uses eight 16-bit hexadecimal groups separated by colons. Leading zeros within a group are dropped, and the longest contiguous run of zero groups can be collapsed once with "::". ZetaSHERLOCK expands every IPv6 address before comparing prefixes so compressed and expanded forms always match accurately.',
        example: '2001:4860:4860::8888  ==  2001:4860:4860:0000:0000:0000:0000:8888',
      },
      {
        heading: 'Reverse DNS (.in-addr.arpa & .ip6.arpa)',
        body: 'Reverse DNS maps an IP back to a PTR hostname by reversing the octets (IPv4) or every hexadecimal nibble (IPv6). Knowing PTR records helps validate claimed bots (e.g., FCrDNS for Googlebot) or identify dynamic ISP pool names.',
        example: '8.8.8.8 -> 8.8.8.8.in-addr.arpa\n2001:db8::1 -> 1.0.0.0...8.b.d.0.1.0.0.2.ip6.arpa',
      },
    ],
  },
  {
    id: 'cidr-subnets',
    number: '03',
    title: 'CIDR, Subnets, Supernets & Longest Common Prefix',
    summary: 'Understanding exact mathematical membership and prefix distance between IP addresses.',
    sections: [
      {
        heading: 'CIDR Notation',
        body: 'Classless Inter-Domain Routing (CIDR) writes a network base address followed by a slash and prefix length (/N), indicating how many leading bits identify the network. The remaining bits identify individual hosts. In IPv4, a /24 holds 256 addresses (254 usable hosts excluding network and broadcast). In IPv6, a standard LAN subnet is a /64.',
      },
      {
        heading: 'Longest Common Prefix (LCP) & Minimal Supernet',
        body: 'Given two IP addresses, ZetaSHERLOCK XORs their binary bits to count the exact number of matching leading bits from left to right. Zeroing all trailing bits yields the smallest enclosing CIDR block (supernet) containing both addresses.',
        example: '198.51.100.14 and 198.51.100.19 share 27 leading bits -> minimal supernet 198.51.100.0/27',
      },
      {
        heading: 'Address Distance Caution',
        body: 'Two IP addresses numerically close together (e.g., .254 and .255) can still belong to separate organizations across a CIDR boundary! Always inspect the binary prefix length—not just decimal subtraction.',
      },
    ],
  },
  {
    id: 'rfc-special',
    number: '04',
    title: 'RFC Special-Use & Reserved Ranges',
    summary: 'Why certain IPs can never be attributed globally across the public internet.',
    sections: [
      {
        heading: 'Private-Use Networks (RFC 1918 & RFC 4193)',
        body: 'IPv4 blocks 10.0.0.0/8, 172.16.0.0/12, and 192.168.0.0/16 (and IPv6 ULA fc00::/7) are reused inside millions of independent corporate LANs and home routers. Seeing them in logs only identifies internal addressing inside that specific environment.',
      },
      {
        heading: 'CGNAT / Shared Address Space (RFC 6598)',
        body: '100.64.0.0/10 is reserved for Carrier-Grade NAT (and used by overlay VPNs like Tailscale). It is not globally routable.',
      },
      {
        heading: 'Documentation, Loopback, Link-Local & Multicast',
        body: 'TEST-NET blocks (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, and IPv6 2001:db8::/32) are reserved strictly for examples and training. 127.0.0.0/8 (::1) is loopback; 169.254.0.0/16 (fe80::/10) is link-local; 224.0.0.0/4 (ff00::/8) is multicast.',
      },
    ],
  },
  {
    id: 'rirs-iana',
    number: '05',
    title: 'IANA & Regional Internet Registries (RIRs)',
    summary: 'Who governs global IP and ASN allocations.',
    sections: [
      {
        heading: 'The Five Regional Internet Registries',
        body: 'IANA delegates top-level IP blocks and ASN ranges to five regional registries: ARIN (North America), RIPE NCC (Europe, Middle East, Central Asia), APNIC (Asia-Pacific), LACNIC (Latin America & Caribbean), and AFRINIC (Africa).',
      },
      {
        heading: 'Why RIR ≠ Physical Location',
        body: 'Global corporations, cloud providers, and legacy /8 holders announce prefixes anywhere in the world via BGP or transfer blocks across regions. An ARIN-allocated IP can easily serve traffic from Singapore or Frankfurt. Never equate an RIR directly with a person’s country or physical location.',
      },
    ],
  },
  {
    id: 'asns-bgp',
    number: '06',
    title: 'Autonomous Systems (ASNs), BGP & The Adjacent-ASN Fallacy',
    summary: 'How internet routing groups work—and common attribution mistakes.',
    sections: [
      {
        heading: '16-bit vs 32-bit ASNs',
        body: 'An Autonomous System Number uniquely identifies a routing domain under a single administrative policy in BGP. Classic 2-byte (16-bit) ASNs span 0–65,535; modern 4-byte (32-bit) ASNs extend up to 4,294,967,295. Ranges 64512–65534 and 4200000000–4294967294 are Private-Use (RFC 6996).',
      },
      {
        heading: 'The Adjacent-ASN Fallacy',
        body: 'Sequential or numerically close ASNs (e.g., AS14061 and AS14062) do NOT imply organizational connection. RIRs assign numbers from free pools to whichever unrelated organization applies next. Conversely, one company can operate non-adjacent ASNs (such as Google’s AS15169 and AS396982).',
      },
      {
        heading: 'Why Unknown ASNs Are Never Guessed',
        body: 'Because ZetaSHERLOCK operates without external APIs, it includes a factual open-source snapshot of major global ASNs and IANA block classifications. If an ASN is not in that catalog, it honestly reports "unlisted locally" and gives you a ready-to-copy WHOIS CLI command.',
      },
    ],
  },
  {
    id: 'attribution-pitfalls',
    number: '07',
    title: 'Cloud Multi-Tenancy, Anycast, CDNs, NAT & Tor',
    summary: 'Critical reasons two events sharing a network or provider may be completely unrelated.',
    sections: [
      {
        heading: 'Multi-Tenant Cloud & VPS Providers',
        body: 'Hyperscale clouds (AWS, Azure, GCP) and VPS providers (DigitalOcean, Hetzner, OVH, Linode) rent adjacent IPs—and recycle ephemeral IPs rapidly—to thousands of unrelated customers. Sharing a /24 or ASN inside a cloud provider is weak attribution evidence without provider logs and exact timestamps.',
      },
      {
        heading: 'Anycast & Reverse-Proxy CDNs',
        body: 'Services like Cloudflare, Fastly, and Akamai place one anycast IP in front of millions of independent websites worldwide. If you see a CDN edge IP in logs instead of the true client IP, check trusted reverse-proxy headers (and guard against spoofed X-Forwarded-For values).',
      },
      {
        heading: 'Anonymization & Shared Egress (Tor, VPNs, NAT)',
        body: 'A single Tor exit relay, commercial VPN gateway, university campus NAT, or mobile carrier CGNAT exits traffic from hundreds or thousands of simultaneous users. Two requests from the same egress IP can belong to completely different people.',
      },
    ],
  },
  {
    id: 'user-agents',
    number: '08',
    title: 'User-Agent Strings, Scanners & Spoofing',
    summary: 'Extracting value from HTTP client headers while accounting for header forgery.',
    sections: [
      {
        heading: 'Anatomy & Token Overlap',
        body: 'ZetaSHERLOCK parses browser family, version, rendering engine, operating system, and device class, and computes Jaccard token similarity across User-Agent pairs. It also flags well-known automated/CLI/scanner signatures such as curl, python-requests, Go-http-client, Nikto, sqlmap, Nmap, Masscan, ZGrab, Nuclei, Shodan, and Censys.',
      },
      {
        heading: 'Anomaly & Spoofing Heuristics',
        body: 'Headers are completely client-controlled. Indicators of synthetic or forged UAs include Chrome tokens missing Safari compatibility tokens, Firefox Gecko timestamps paired with Chrome, or outdated Mozilla/4.0 prefixes on modern browsers. Never attribute identity based solely on a User-Agent.',
      },
    ],
  },
  {
    id: 'hostnames',
    number: '09',
    title: 'Hostnames, eTLD+1, Typosquatting & Shannon Entropy',
    summary: 'Offline lexical forensics for phishing domains and algorithmically generated hostnames.',
    sections: [
      {
        heading: 'Registrable Domain (eTLD+1)',
        body: 'Using an embedded subset of the Mozilla Public Suffix List (including multi-part suffixes like .co.uk, .com.au, .github.io, .pages.dev), ZetaSHERLOCK separates subdomains from the true registrable domain so sibling subdomains are accurately grouped.',
      },
      {
        heading: 'Typosquatting & Homoglyph Skeletons',
        body: 'ZetaSHERLOCK calculates Levenshtein edit distance between domain roots and checks a visual-skeleton normalization (folding lookalike substitutions such as 1↔l, I↔l, 0↔o, rn↔m, 5↔s). It also flags Punycode (xn--) and non-ASCII characters used in IDN homograph attacks.',
      },
      {
        heading: 'Shannon Entropy (DGA Detection)',
        body: 'Shannon entropy measures character randomness in bits per character. Typical English dictionary words sit around 2.5–3.2 bits/char; Domain Generation Algorithm (DGA) or randomized payload subdomains often exceed 3.55 bits/char over longer labels.',
      },
    ],
  },
  {
    id: 'logs-cooccurrence',
    number: '10',
    title: 'Log Formats & Co-Occurrence vs. Causation',
    summary: 'Interpreting parsed web, JSON, syslog, and firewall records accurately.',
    sections: [
      {
        heading: 'Supported Formats',
        body: 'ZetaSHERLOCK parses Apache/Nginx Common & Combined logs, JSON/JSONL event streams, RFC 3164 Syslog, key=value firewall logs, CSV/TSV tables, and freeform IOC lists directly in memory.',
      },
      {
        heading: 'Correlation Is Not Identity',
        body: 'When an IP, hostname, and User-Agent appear on the same log line, they share a recorded event context. Verify proxy trust boundaries, clock skew/time zones (UTC vs local), and authentication records before inferring causation or attacker identity.',
      },
    ],
  },
  {
    id: 'cli-playbook',
    number: '11',
    title: 'Independent Offline / CLI Verification Playbook',
    summary: 'Open-source terminal commands to double-check live network state outside the browser.',
    sections: [
      {
        heading: 'Verify Current IP-to-ASN Mapping (Team Cymru)',
        body: 'Run a direct DNS or WHOIS query from any terminal with internet access to confirm current BGP origin, country code, and allocation date.',
        example: 'whois -h whois.cymru.com " -v 8.8.8.8"\nwhois -h whois.radb.net AS15169',
      },
      {
        heading: 'Forward & Reverse DNS Verification (FCrDNS)',
        body: 'To verify whether a crawler IP genuinely belongs to a claimed organization, resolve its PTR record and then resolve that hostname forward back to the exact same IP.',
        example: 'dig -x 8.8.8.8 +short\ndig +short A dns.google',
      },
      {
        heading: 'Domain Registration / RDAP & Tor ExoneraTor',
        body: 'Check domain registration dates and registrar details using whois or RDAP. For suspected Tor exit relays, query the official Tor Project ExoneraTor archive with the exact date of the log event.',
      },
    ],
  },
  {
    id: 'payload-decoding',
    number: '12',
    title: 'Safe Static Payload Decoding, Obfuscation & Chain of Custody',
    summary: 'How ZetaSHERLOCK decodes suspicious scripts safely for IT, cybersecurity, and law enforcement.',
    sections: [
      {
        heading: 'Zero-Execution Safety Guarantee',
        body: 'Attack payloads in logs should never be executed on an analyst workstation. ZetaSHERLOCK processes payloads strictly as inert strings in browser memory using deterministic parsing—never eval(), dynamic scripts, HTML rendering, or outbound network callbacks. Input size, output length, and multi-layer recursion depth are strictly capped to prevent denial-of-service freezes.',
      },
      {
        heading: 'Encoding / Obfuscation vs. True Encryption',
        body: 'Reversible encodings require no secret key: Base64, Base64URL/JWT, PowerShell UTF-16LE (-EncodedCommand), single/double URL percent-encoding, hexadecimal (\\xNN), Unicode escapes (\\uNNNN), HTML entities, char-code arrays, octal, binary strings, ROT13, reversed text, and weak single-byte XOR. Modern cryptographic encryption (AES, RSA, ChaCha20) cannot mathematically be decrypted without the private/secret key.',
      },
      {
        heading: 'Defanged Indicators & Evidentiary SHA-256 Integrity',
        body: 'To prevent accidental clicks when reports are printed or shared among teams and agencies, extracted URLs, IPs, and domains are automatically defanged (e.g., hxxp://198[.]51[.]100[.]25). Every payload report computes deterministic SHA-256 hashes of both the raw input and final decoded output to support chain-of-custody verification.',
      },
    ],
  },
];

export function GuideView() {
  const { t, lang } = useI18n();
  const [search, setSearch] = useState('');
  const [attrFormat, setAttrFormat] = useState<'plain' | 'markdown' | 'html' | 'mit'>('markdown');
  const [copied, setCopied] = useState(false);

  const attribution = getAttribution();

  const filteredChapters = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return GUIDE_CHAPTERS;
    return GUIDE_CHAPTERS.filter(
      (ch) =>
        ch.title.toLowerCase().includes(q) ||
        ch.summary.toLowerCase().includes(q) ||
        ch.sections.some(
          (s) =>
            s.heading.toLowerCase().includes(q) ||
            s.body.toLowerCase().includes(q) ||
            (s.example?.toLowerCase().includes(q) ?? false)
        )
    );
  }, [search]);

  const handleCopy = () => {
    navigator.clipboard?.writeText(attribution[attrFormat]).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };

  return (
    <div className="space-y-8 max-w-4xl">
      <div className="space-y-3">
        <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
          {t.guide.title}
        </h2>
        <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-400">
          {t.guide.subtitle}
        </p>

        {lang !== 'en' && (
          <div className="p-3 rounded-lg bg-sky-50 dark:bg-sky-950/30 border border-sky-200 dark:border-sky-900/50 text-xs text-sky-900 dark:text-sky-200 leading-relaxed">
            {t.guide.englishNotice}
          </div>
        )}

        <div className="relative max-w-md pt-1">
          <Search className="w-4 h-4 text-slate-400 absolute start-3 top-[calc(50%+2px)] -translate-y-1/2 pointer-events-none" />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t.guide.searchPlaceholder}
            className="w-full ps-9 pe-3 py-2 text-xs rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-sky-600/30"
          />
        </div>
      </div>

      {/* MIT License & Required Attribution Box */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              MIT License &amp; Required Attribution (Link Back)
            </h3>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-1 leading-relaxed max-w-2xl">
              ZetaSHERLOCK is free to use, modify, and share worldwide under the MIT License for
              cybersecurity professionals, IT teams, law enforcement, and educators. Whenever you
              use, share, embed, or publish reports generated with ZetaSHERLOCK, retain the MIT
              copyright notice and include an attribution link back to this project.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg">
            {(['plain', 'markdown', 'html', 'mit'] as const).map((fmt) => (
              <button
                key={fmt}
                type="button"
                onClick={() => setAttrFormat(fmt)}
                className={`px-3 py-1 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                  attrFormat === fmt
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {fmt.toUpperCase()}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-lg bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 transition-colors cursor-pointer"
          >
            {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
            {copied ? 'Attribution Copied' : 'Copy Attribution'}
          </button>
        </div>

        <pre className="text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg p-3.5 text-slate-800 dark:text-slate-200 whitespace-pre-wrap break-all leading-relaxed">
          {attribution[attrFormat]}
        </pre>

        <p className="text-xs text-slate-500 dark:text-slate-400">
          Repository:{' '}
          <a
            href={ZETASHERLOCK_GITHUB_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="font-mono underline text-slate-700 dark:text-slate-300"
          >
            {ZETASHERLOCK_GITHUB_URL}
          </a>
          <span className="mx-1.5" aria-hidden="true">·</span>
          MIT License
          <span className="mx-1.5" aria-hidden="true">·</span>
          Powered by Tekzilver
        </p>
      </section>

      {/* Quick Chapter Index */}
      {!search && (
        <nav
          aria-label="Guide table of contents"
          className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-2 pb-4 border-b border-slate-200 dark:border-slate-800 text-xs"
        >
          {GUIDE_CHAPTERS.map((ch) => (
            <a
              key={ch.id}
              href={`#guide-${ch.id}`}
              className="py-1 text-slate-700 dark:text-slate-300 hover:text-sky-700 dark:hover:text-sky-400 transition-colors flex items-baseline gap-2"
            >
              <span className="font-mono text-slate-400 dark:text-slate-500">{ch.number}.</span>
              <span>{ch.title}</span>
            </a>
          ))}
        </nav>
      )}

      {/* Chapters */}
      <div className="space-y-6">
        {filteredChapters.map((chapter) => (
          <section
            key={chapter.id}
            id={`guide-${chapter.id}`}
            className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5 scroll-mt-20"
          >
            <div className="border-b border-slate-100 dark:border-slate-800 pb-3.5">
              <h3 className="text-lg font-bold text-slate-900 dark:text-slate-100">
                {chapter.number}. {chapter.title}
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                {chapter.summary}
              </p>
            </div>
            <div className="space-y-4">
              {chapter.sections.map((sec) => (
                <div key={sec.heading} className="space-y-1.5">
                  <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    {sec.heading}
                  </h4>
                  <p className="text-[13.5px] leading-relaxed text-slate-600 dark:text-slate-300 max-w-[72ch]">
                    {sec.body}
                  </p>
                  {sec.example && (
                    <pre className="mt-2 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg px-3.5 py-2.5 text-slate-800 dark:text-slate-200 overflow-x-auto whitespace-pre-wrap break-all">
                      {sec.example}
                    </pre>
                  )}
                </div>
              ))}
            </div>
          </section>
        ))}

        {filteredChapters.length === 0 && (
          <p className="text-sm text-slate-500 dark:text-slate-400 py-6 text-center">
            No guide chapters matched “{search}”.
          </p>
        )}
      </div>
    </div>
  );
}
