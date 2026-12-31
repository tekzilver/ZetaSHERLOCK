# ZetaSHERLOCK

**Open-Source, Zero-API Forensic Correlation & Safe Payload Analysis Workbench**
*Powered by Tekzilver*

> **Free to use under the MIT License** — Please keep the license notice and link back to this repository whenever you use, share, embed, or publish reports generated with ZetaSHERLOCK.

ZetaSHERLOCK lets cybersecurity professionals, SOC analysts, IT administrators, researchers, educators, and law enforcement personnel drop in log files, raw log entries, IPv4/IPv6 addresses, CIDR blocks, ASNs, hostnames, User-Agent strings, or obfuscated payloads and examine them **100% locally in the browser using open-source reference data — with zero external APIs, zero server uploads, and zero persistence.**

---

## Key Capabilities

- **Drop-In Multi-Format Parsing** — Apache/Nginx Common & Combined logs, JSON/JSONL, Syslog, key=value firewall logs, CSV/TSV, and freeform IOC lists.
- **Exact IPv4 & IPv6 Math** — Binary bit representation, RFC special-use classification, IANA `/8` RIR allocations, reverse DNS (`.in-addr.arpa` / `.ip6.arpa`), CIDR subnet calculator, and Longest Common Prefix (minimal enclosing supernet).
- **Relationship & Attribution Lab** — Side-by-side binary prefix comparison, interactive correlation graph, shared subnet clusters, and balanced **Evidence for Relation vs. Attribution Caveats** (covering multi-tenant cloud, CDN anycast, Tor, NAT/CGNAT, DHCP churn, adjacent-ASN fallacies, and header spoofing).
- **Hostname & User-Agent Forensics** — eTLD+1 registrable domain extraction, Levenshtein & homoglyph lookalike detection, Shannon entropy (DGA indicator), browser/OS/scanner signatures, and anomaly flags.
- **Safe Static Payload Decoder** — Statically unwraps short and multi-layer Base64, Base64URL/JWT, PowerShell UTF-16LE, Hex, `\xNN`, Base32, URL percent-encoding, Binary, ASCII decimal, Unicode escapes, HTML entities, Octal, `fromCharCode`/`chr()`, ROT13, Reverse, and single-byte XOR. Produces:
  - SHA-256 chain-of-custody hashes (raw & decoded)
  - Plain-language **Intent Summary**, probable script steps, and follow-up checklist
  - Defanged **Artifacts to Investigate Further** (IPs, URLs, domains, ASNs, emails, hashes, CVEs, file paths, registry keys) with one-click handoff into the Relationships tab
  - Manual **Mode** override dropdown to force a specific decoder when needed
- **Live Open-Source WHOIS / DNS / BGP (Opt-In, Zero API Keys)** — Click **Analyze + Live WHOIS / DNS** (or **Pull Live WHOIS / DNS / ASN** on any artifact) to query free public standards straight from the browser: Cloudflare/Google DNS-over-HTTPS (`A`, `AAAA`, `CNAME`, `NS`, `MX`, `TXT`, `PTR`), IANA RDAP Bootstrap + authoritative TLD RDAP servers (registrar, creation/expiry dates, nameservers, abuse contacts), ARIN RDAP (IP/ASN registration), and RIPEstat (live BGP prefix, origin ASN, org holder, and announced prefixes). Resolved domain IPs can be added straight into the correlation engine in one click.
- **Strict Zero Persistence** — Nothing is saved to `localStorage`, `sessionStorage`, IndexedDB, cookies, or any server. Everything lives only in volatile RAM and is cleared automatically when you close the browser or click **Wipe Session**.
- **Printable & Z-Branded Local Email Reports** — A4/Letter PDF printing, JSON/CSV export, copyable rich-HTML **Z-branded** email for Gmail, and downloadable RFC 822 `.eml` drafts (zero third-party relays such as FormSubmit).
- **Built-In User Guide** — 12 searchable chapters explaining how to use every feature and every underlying networking, encoding, and attribution concept.

---

## Security & Privacy Guarantees

| Guarantee | How It Works |
| --- | --- |
| **No API Keys / No Backend** | Offline math works air-gapped. Live lookups are strictly opt-in and query only free, open, CORS-enabled public registries directly from your browser. |
| **Zero Code Execution** | Static payload decoding never uses `eval()`, `new Function()`, dynamic script loading, or HTML injection. |
| **Zero Persistence** | No cookies, `localStorage`, or databases. Closing the tab wipes all working data. |
| **Bounded Processing** | Payload decoder enforces safe input (512 KB), output (64 KB), and layer-depth (6) caps. |
| **Local-Only Email Export** | Emails are built locally as rich clipboard HTML, `.eml` drafts, or mailto/Gmail links — never routed through third-party relays. |

---

## Local Development & Manual GitHub Pages Deployment

Always pass `--legacy-peer-deps` when installing packages with `npm`:

```bash
# 1. Clone the repository
git clone https://github.com/tekzilver/ZetaSHERLOCK.git
cd ZetaSHERLOCK

# 2. Install dependencies (legacy peer deps flag required)
npm install --legacy-peer-deps

# 3. Run locally
npm run dev

# 4. Build static production bundle into dist/
npm run build

# 5. Optional: type-check
npm run lint
```

### Deploying to GitHub Pages

This repository includes `vite.config.ts` with `base: './'` and a ready-to-run workflow at `.github/workflows/deploy.yml` (which runs `npm install --legacy-peer-deps` and `npm run build`).

1. Push your files to the `main` branch of your GitHub repository (`ZetaSHERLOCK`).
2. Open **Repository → Settings → Pages**.
3. Under **Build and deployment → Source**, choose **GitHub Actions**.
4. Wait ~1 minute for the **Deploy ZetaSHERLOCK to GitHub Pages** workflow to finish.
5. Your app will be live at `https://<your-username>.github.io/ZetaSHERLOCK/`.

---

## License & Attribution (MIT License)

ZetaSHERLOCK is released under the **MIT License** — see the [`LICENSE`](./LICENSE) file for the full text.

It is free for personal, commercial, educational, cybersecurity, and law-enforcement use. When using, sharing, embedding, or publishing reports from ZetaSHERLOCK, please retain the MIT copyright notice and **link back to us**:

**Markdown**
```markdown
Powered by [ZetaSHERLOCK](https://github.com/tekzilver/ZetaSHERLOCK) (MIT License · Tekzilver)
```

**HTML**
```html
Powered by <a href="https://github.com/tekzilver/ZetaSHERLOCK" target="_blank" rel="noopener noreferrer">ZetaSHERLOCK</a> (MIT License &middot; Tekzilver)
```

**Plain Text**
```text
ZetaSHERLOCK (v1.0.0) — Powered by Tekzilver. Licensed under the MIT License.
Link & attribution: https://github.com/tekzilver/ZetaSHERLOCK
```

---

## Disclaimer

ZetaSHERLOCK uses publicly documented open-source IANA/RFC/RIR/ASN reference tables and static heuristics. It **cannot decrypt strong encryption** (e.g., AES, RSA, ChaCha20) without the key, and static correlation does **not** prove sole actor attribution. Always corroborate findings against live BGP/WHOIS records, firewall/proxy logs, and lawful ISP/provider records before formal legal, disciplinary, or law-enforcement action.

---

**Powered by Tekzilver**
