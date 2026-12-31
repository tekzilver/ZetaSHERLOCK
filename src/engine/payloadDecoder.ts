/**
 * ZetaSHERLOCK — Safe Static Payload Decoder & Deobfuscation Engine
 *
 * STRICT SECURITY GUARANTEES:
 * - Zero code execution: NEVER uses eval(), Function(), dynamic scripts, or HTML injection.
 * - Zero network calls: NEVER fetches URLs or sends evidence off-device.
 * - Bounded execution: Caps input size (512 KB), output size (64 KB), and layer depth (6).
 * - Pure deterministic SHA-256 hashing for offline evidence integrity / chain of custody.
 */

import type {
  DecodedLayer,
  ExtractedPayloadIOC,
  PayloadAnalysisResult,
  PayloadBehaviorFinding,
} from '../types/forensics';
import {
  analyzeIPv4,
  analyzeIPv6,
  isValidIPv4,
  isValidIPv6,
} from './ipMath';
import { KNOWN_ASNS, MULTI_PART_TLDS } from '../data/openSourceData';

const MAX_INPUT_CHARS = 512 * 1024;
const MAX_OUTPUT_CHARS = 64 * 1024;
const MAX_DECODE_LAYERS = 6;

/* -------------------- Pure-TS Synchronous SHA-256 (FIPS 180-4) -------------------- */

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256Hex(str: string): string {
  const bytes = new TextEncoder().encode(str);
  const bitLen = bytes.length * 8;
  const padLen = ((bytes.length + 9 + 63) & ~63);
  const buf = new Uint8Array(padLen);
  buf.set(bytes);
  buf[bytes.length] = 0x80;

  const view = new DataView(buf.buffer);
  const high = Math.floor(bitLen / 0x100000000);
  const low = bitLen >>> 0;
  view.setUint32(padLen - 8, high, false);
  view.setUint32(padLen - 4, low, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  const ror = (x: number, n: number) => (x >>> n) | (x << (32 - n));

  for (let offset = 0; offset < padLen; offset += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(offset + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g; g = f; f = e;
      e = (d + temp1) >>> 0;
      d = c; c = b; b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((v) => v.toString(16).padStart(8, '0'))
    .join('');
}

/* -------------------- Utility Helpers -------------------- */

function calcEntropy(str: string): number {
  if (!str) return 0;
  const counts = new Map<string, number>();
  for (const ch of str) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  const len = str.length;
  for (const c of counts.values()) {
    const p = c / len;
    h -= p * Math.log2(p);
  }
  return Number(h.toFixed(2));
}

function printableRatio(str: string): number {
  if (!str) return 0;
  let good = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if ((code >= 32 && code <= 126) || code === 9 || code === 10 || code === 13) {
      good++;
    }
  }
  return good / str.length;
}

function looksLikeUTF16LEBytes(bytes: Uint8Array): boolean {
  if (bytes.length < 6 || bytes.length % 2 !== 0) return false;
  let zeroHigh = 0;
  let printableLow = 0;
  const pairs = bytes.length / 2;
  for (let i = 0; i < bytes.length; i += 2) {
    const lo = bytes[i];
    const hi = bytes[i + 1];
    if (hi === 0) zeroHigh++;
    if ((lo >= 32 && lo <= 126) || lo === 9 || lo === 10 || lo === 13) printableLow++;
  }
  return zeroHigh / pairs >= 0.65 && printableLow / pairs >= 0.75;
}

function bytesToReadable(bytes: Uint8Array): { text: string; encoding: 'UTF-16LE' | 'UTF-8' } {
  if (looksLikeUTF16LEBytes(bytes)) {
    try {
      const dec = new TextDecoder('utf-16le', { fatal: false });
      return { text: dec.decode(bytes), encoding: 'UTF-16LE' };
    } catch {
      // fall through
    }
  }
  try {
    const dec = new TextDecoder('utf-8', { fatal: false });
    return { text: dec.decode(bytes), encoding: 'UTF-8' };
  } catch {
    return { text: Array.from(bytes, (b) => String.fromCharCode(b)).join(''), encoding: 'UTF-8' };
  }
}

function safeBase64ToBytes(b64: string): Uint8Array | null {
  let clean = b64.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (clean.length < 4) return null;
  if (!/^[A-Za-z0-9+/]+=*$/.test(clean)) return null;
  const mod = clean.length % 4;
  if (mod === 1) return null;
  if (mod === 2) clean += '==';
  else if (mod === 3) clean += '=';
  try {
    const bin = atob(clean);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function decodeBase32ToBytes(input: string): Uint8Array | null {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = input.toUpperCase().replace(/\s+/g, '').replace(/=+$/, '');
  if (clean.length < 4 || !/^[A-Z2-7]+$/.test(clean)) return null;
  let bits = '';
  for (const ch of clean) {
    const idx = alphabet.indexOf(ch);
    if (idx === -1) return null;
    bits += idx.toString(2).padStart(5, '0');
  }
  const bytes: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  return bytes.length > 0 ? new Uint8Array(bytes) : null;
}

function isStrictlyPrintableASCII(bytes: Uint8Array): boolean {
  if (bytes.length === 0) return false;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (!((b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13)) return false;
  }
  return true;
}

export function defangIOC(value: string): string {
  return value
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/^ftp:\/\//i, 'fxp://')
    .replace(/@/g, '[at]')
    .replace(/\./g, '[.]');
}

export function rot13Transform(str: string): string {
  return str.replace(/[A-Za-z]/g, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
}

export function singleByteXorDecode(input: string, key: number): string {
  const bytes = new TextEncoder().encode(input);
  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    out[i] = bytes[i] ^ (key & 0xff);
  }
  return bytesToReadable(out).text;
}

export function hexStringToXorScan(raw: string): Array<{ keyHex: string; keyDec: number; score: number; preview: string }> {
  const cleanHex = raw.replace(/0x|\\x|\s+|[:,;-]/gi, '');
  let bytes: Uint8Array;
  if (cleanHex.length >= 8 && cleanHex.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(cleanHex)) {
    bytes = new Uint8Array(cleanHex.length / 2);
    for (let i = 0; i < cleanHex.length; i += 2) {
      bytes[i / 2] = parseInt(cleanHex.slice(i, i + 2), 16);
    }
  } else {
    const b64Bytes = safeBase64ToBytes(raw.trim());
    bytes = b64Bytes ?? new TextEncoder().encode(raw.slice(0, 4096));
  }

  const hits: Array<{ keyHex: string; keyDec: number; score: number; preview: string }> = [];
  const sampleKeywords = ['http', 'powershell', 'cmd', 'eval', 'exec', 'select', 'union', 'script', 'bash', 'curl', 'wget', 'admin', 'pass', 'root', 'the ', ' and '];

  for (let k = 1; k <= 255; k++) {
    const out = new Uint8Array(bytes.length);
    for (let i = 0; i < bytes.length; i++) out[i] = bytes[i] ^ k;
    const text = bytesToReadable(out).text;
    const pr = printableRatio(text);
    if (pr < 0.85) continue;
    const lower = text.toLowerCase();
    let score = pr * 100;
    for (const kw of sampleKeywords) {
      if (lower.includes(kw)) score += 18;
    }
    if (/[a-zA-Z]{4,}/.test(text)) score += 10;
    hits.push({
      keyHex: `0x${k.toString(16).toUpperCase().padStart(2, '0')}`,
      keyDec: k,
      score: Math.round(score),
      preview: text.slice(0, 260),
    });
  }

  return hits.sort((a, b) => b.score - a.score).slice(0, 5);
}

/* -------------------- Individual Safe Static Decoders -------------------- */

function tryDecodeJWT(text: string): { method: string; details: string; output: string } | null {
  const m = text.trim().match(/^([A-Za-z0-9_-]{8,})\.([A-Za-z0-9_-]{8,})\.([A-Za-z0-9_-]*)$/);
  if (!m) return null;
  const hBytes = safeBase64ToBytes(m[1]);
  const pBytes = safeBase64ToBytes(m[2]);
  if (!hBytes || !pBytes) return null;
  const headerStr = bytesToReadable(hBytes).text;
  const payloadStr = bytesToReadable(pBytes).text;
  try {
    const hObj = JSON.parse(headerStr);
    const pObj = JSON.parse(payloadStr);
    const out = `JWT Header:\n${JSON.stringify(hObj, null, 2)}\n\nJWT Payload:\n${JSON.stringify(pObj, null, 2)}\n\nJWT Signature (unverified offline):\n${m[3] || '(none)'}`;
    return {
      method: 'JWT (Base64URL)',
      details: 'Decoded header and payload claims statically without verifying signature.',
      output: out,
    };
  } catch {
    return null;
  }
}

function tryDecodePowerShellEnc(text: string): { method: string; details: string; output: string } | null {
  const m = text.match(/(?:-(?:e|en|enc|enco|encod|encode|encoded|encodedcommand))\s+['"]?([A-Za-z0-9+/=]{16,})['"]?/i);
  if (!m?.[1]) return null;
  const bytes = safeBase64ToBytes(m[1]);
  if (!bytes) return null;
  const { text: decoded, encoding } = bytesToReadable(bytes);
  if (printableRatio(decoded) < 0.7) return null;
  return {
    method: `PowerShell -EncodedCommand (Base64 → ${encoding})`,
    details: `Extracted Base64 blob after -EncodedCommand flag and decoded as ${encoding}.`,
    output: decoded,
  };
}

function tryDecodeEmbeddedBase64(text: string): { method: string; details: string; output: string } | null {
  // 1. Whole-string Base64 / Base64URL (supports short strings down to 4 chars!)
  const stripped = text.trim();
  const isWholeB64 =
    stripped.length >= 4 &&
    /^[A-Za-z0-9+/_-]{2,}(?:\s+[A-Za-z0-9+/_=-]+)*={0,2}$/.test(stripped) &&
    !/^(https?|ftp|www|Mozilla)/i.test(stripped) &&
    !/^\d+$/.test(stripped);

  if (isWholeB64) {
    const bytes = safeBase64ToBytes(stripped);
    if (bytes && bytes.length >= 2) {
      const { text: decoded, encoding } = bytesToReadable(bytes);
      const pr = printableRatio(decoded);
      const hasPadOrSymbol =
        stripped.includes('=') ||
        stripped.includes('+') ||
        stripped.includes('/') ||
        stripped.includes('_');
      const hasMixedAndDigit =
        /[a-z]/.test(stripped) && /[A-Z]/.test(stripped) && /\d/.test(stripped);
      const hasMixedCase = /[a-z]/.test(stripped) && /[A-Z]/.test(stripped);
      const hasUpperAndDigit = /[A-Z]/.test(stripped) && /\d/.test(stripped);
      const isPlainLowerWord = /^[a-z]+$/.test(stripped);
      const decodedLooksLikePlainToken = /^[a-z0-9._/-]+$/.test(decoded);

      // High-precision guard: accept short Base64 when padded/symbols/mixed+digit,
      // mixed-case strictly printable ASCII, or uppercase+digit decoding to a clean lowercase/token string
      const accepts =
        (encoding === 'UTF-16LE' && pr >= 0.75) ||
        (hasPadOrSymbol && pr >= 0.85) ||
        (hasMixedAndDigit && pr >= 0.85) ||
        (!isPlainLowerWord && hasMixedCase && stripped.length >= 4 && stripped.length % 4 === 0 && isStrictlyPrintableASCII(bytes)) ||
        (hasUpperAndDigit && stripped.length >= 4 && stripped.length % 4 === 0 && isStrictlyPrintableASCII(bytes) && decodedLooksLikePlainToken);

      if (accepts && decoded !== stripped) {
        return {
          method: encoding === 'UTF-16LE' ? 'Base64 → UTF-16LE' : 'Base64 → UTF-8',
          details: `Decoded ${bytes.length} raw bytes into readable ${encoding} text.`,
          output: decoded,
        };
      }
    }
  }

  // 2. Wrapper-embedded Base64: base64_decode("..."), atob("..."), FromBase64String("..."), echo ... | base64 -d
  // Also handles escaped quotes (\"...\") inside JSON or Apache/Nginx logs
  const wrapperRe =
    /(?:base64_decode|atob|FromBase64String|b64decode|Base64\.decode64)\s*\(\s*(?:\\?['"])([A-Za-z0-9+/=_\-\s]{4,})(?:\\?['"])\s*\)/i;
  const wm = text.match(wrapperRe);
  if (wm?.[1]) {
    const bytes = safeBase64ToBytes(wm[1]);
    if (bytes) {
      const { text: decoded, encoding } = bytesToReadable(bytes);
      if (printableRatio(decoded) >= 0.72) {
        return {
          method: `Embedded Base64 (${encoding})`,
          details: `Extracted Base64 argument from script decoder wrapper and converted statically.`,
          output: decoded,
        };
      }
    }
  }

  // 3. Pipe form: echo "XXXX" | base64 -d
  const pipeRe = /echo\s+(?:-[ne]+\s+)?(?:\\?['"])?([A-Za-z0-9+/=]{4,})(?:\\?['"])?\s*\|\s*base64\s+(?:-d|--decode)/i;
  const pm = text.match(pipeRe);
  if (pm?.[1]) {
    const bytes = safeBase64ToBytes(pm[1]);
    if (bytes) {
      const { text: decoded, encoding } = bytesToReadable(bytes);
      if (printableRatio(decoded) >= 0.72) {
        return {
          method: `Shell Piped Base64 (${encoding})`,
          details: `Extracted Base64 string piped to base64 -d without executing the shell command.`,
          output: decoded,
        };
      }
    }
  }

  // 4. Base64 embedded inside Apache/Nginx/JSON/HTTP log lines, query params (?cmd=..., ?data=...), cookies, or headers
  const candidates: Array<{ token: string; source: string }> = [];

  // 4a. URL query parameters or key=value pairs (e.g., ?cmd=Y3VybC..., payload=aGVsbG8=)
  const paramRe = /[?&;\s"'](?:[a-zA-Z0-9_.-]{1,24})=([A-Za-z0-9+/=_-]{8,})/g;
  let pmMatch: RegExpExecArray | null;
  while ((pmMatch = paramRe.exec(text)) !== null) {
    if (pmMatch[1]) candidates.push({ token: pmMatch[1], source: 'log parameter' });
  }

  // 4b. Any standalone Base64-like token inside a log line / header / quoted string
  const tokRe = /(?:^|[\s"'=:,;()[\]{}])([A-Za-z0-9+/=_-]{12,}={0,2})(?=$|[\s"'&;,()[\]{}])/g;
  let tkMatch: RegExpExecArray | null;
  while ((tkMatch = tokRe.exec(text)) !== null) {
    if (tkMatch[1]) candidates.push({ token: tkMatch[1], source: 'embedded log token' });
  }

  let best: { method: string; details: string; output: string; score: number } | null = null;
  const seen = new Set<string>();

  for (const cand of candidates) {
    const tok = cand.token.trim();
    if (seen.has(tok)) continue;
    seen.add(tok);

    // Skip obvious non-Base64 values: pure hex hashes, pure digits, URLs, timestamps, plain words
    if (/^[0-9a-fA-F]+$/.test(tok)) continue;
    if (/^(https?|ftp|www|Mozilla|Chrome|Safari|Firefox|Windows|Linux|AppleWebKit|GET|POST|PUT|DELETE|HEAD|HTTP)/i.test(tok)) continue;
    if (/^\d+$/.test(tok)) continue;
    if (/^[a-zA-Z]+$/.test(tok) && tok.length < 16) continue;

    const hasPadOrSymbol = tok.includes('=') || tok.includes('+') || tok.includes('/');
    const hasMixedAndDigit = /[a-z]/.test(tok) && /[A-Z]/.test(tok) && /\d/.test(tok);
    const hasMixedCaseLong = /[a-z]/.test(tok) && /[A-Z]/.test(tok) && tok.length >= 12 && tok.length % 4 === 0;
    const isParamWithDigits = cand.source === 'log parameter' && /\d/.test(tok) && /[A-Za-z]/.test(tok);

    if (!hasPadOrSymbol && !hasMixedAndDigit && !hasMixedCaseLong && !isParamWithDigits) continue;

    const bytes = safeBase64ToBytes(tok);
    if (!bytes || bytes.length < 3) continue;

    const { text: decoded, encoding } = bytesToReadable(bytes);
    const pr = printableRatio(decoded);
    const minPr = encoding === 'UTF-16LE' ? 0.78 : 0.88;
    if (pr < minPr) continue;
    // Ensure decoded text actually contains readable alphanumeric characters (avoids random binary luck)
    if (!/[A-Za-z]{2,}/.test(decoded)) continue;
    // Skip accidental self-match
    if (decoded === tok || decoded === text.trim()) continue;

    let score = decoded.length + (hasPadOrSymbol ? 20 : 0) + (cand.source === 'log parameter' ? 15 : 0);
    if (/(?:http|curl|wget|bash|sh |cmd|powershell|eval|exec|select|union|whoami|cat |chmod|python|perl|php|nc |\/bin\/|<script)/i.test(decoded)) {
      score += 100;
    }

    if (!best || score > best.score) {
      best = {
        method: `Log-Embedded Base64 (${encoding})`,
        details: `Extracted Base64 payload (${tok.length} chars) from ${cand.source} inside log entry and decoded to ${encoding} statically.`,
        output: decoded,
        score,
      };
    }
  }

  if (best) {
    return {
      method: best.method,
      details: best.details,
      output: best.output,
    };
  }

  return null;
}

function tryDecodeBase32(text: string): { method: string; details: string; output: string } | null {
  const clean = text.trim();
  if (clean.length < 8 || !/^[A-Z2-7\s=]+$/i.test(clean)) return null;
  if (!clean.includes('=') && !/[2-7]/.test(clean)) return null;
  const bytes = decodeBase32ToBytes(clean);
  if (!bytes || !isStrictlyPrintableASCII(bytes)) return null;
  const decoded = new TextDecoder('utf-8').decode(bytes);
  if (decoded === clean || decoded.length < 2) return null;
  return {
    method: 'Base32 Decoding',
    details: `Decoded ${bytes.length} Base32 byte(s) into printable ASCII.`,
    output: decoded,
  };
}

function tryDecodeAsciiDecimal(text: string): { method: string; details: string; output: string } | null {
  const clean = text.trim();
  if (!/^[\d,\s]+$/.test(clean)) return null;
  const parts = clean.split(/[\s,]+/).filter(Boolean);
  if (parts.length < 3 || !parts.every((p) => /^\d{2,3}$/.test(p))) return null;
  const nums = parts.map(Number);
  if (!nums.every((n) => (n >= 32 && n <= 126) || n === 9 || n === 10 || n === 13)) return null;
  const decoded = nums.map((n) => String.fromCharCode(n)).join('');
  return {
    method: 'ASCII Decimal Codes',
    details: `Converted ${nums.length} decimal ASCII character codes into text.`,
    output: decoded,
  };
}

function tryDecodePercentURL(text: string): { method: string; details: string; output: string } | null {
  const hits = text.match(/%[0-9a-fA-F]{2}/g);
  if (!hits || hits.length < 1) return null;
  try {
    const decoded = decodeURIComponent(text.replace(/\+/g, '%20'));
    if (decoded !== text && decoded.length < text.length) {
      return {
        method: 'URL / Percent Decoding',
        details: `Decoded ${hits.length} percent-encoded byte sequence(s).`,
        output: decoded,
      };
    }
  } catch {
    // Fallback safe partial replace
    const decoded = text.replace(/%([0-9a-fA-F]{2})/g, (_, h) =>
      String.fromCharCode(parseInt(h, 16))
    );
    if (decoded !== text) {
      return {
        method: 'URL / Percent Decoding (partial)',
        details: 'Decoded valid %XX byte sequences while keeping malformed sequences literal.',
        output: decoded,
      };
    }
  }
  return null;
}

function tryDecodeHex(text: string): { method: string; details: string; output: string } | null {
  // \x41\x42... (works for even 1+ escaped byte!)
  const escHits = text.match(/\\x[0-9a-fA-F]{2}/g);
  if (escHits && escHits.length >= 1) {
    const decoded = text.replace(/\\x([0-9a-fA-F]{2})/g, (_, h) =>
      String.fromCharCode(parseInt(h, 16))
    );
    if (decoded !== text && printableRatio(decoded) >= 0.75) {
      return {
        method: 'Hex Escape Sequences (\\xNN)',
        details: `Converted ${escHits.length} escaped hex byte(s) to readable text.`,
        output: decoded,
      };
    }
  }

  // Whole hex string (supports short hex strings down to 4 chars / 2 bytes!)
  const clean = text.trim().replace(/^0x/i, '').replace(/[\s:,-]+/g, '');
  if (
    clean.length >= 4 &&
    clean.length % 2 === 0 &&
    /^[0-9a-fA-F]+$/.test(clean) &&
    !/^\d{4}$/.test(clean) // Avoid turning a 4-digit year like 2026 into bytes
  ) {
    const bytes = new Uint8Array(clean.length / 2);
    for (let i = 0; i < clean.length; i += 2) {
      bytes[i / 2] = parseInt(clean.slice(i, i + 2), 16);
    }
    const hasLetter = /[a-fA-F]/.test(clean);
    const { text: decoded, encoding } = bytesToReadable(bytes);
    if (
      (encoding === 'UTF-16LE' && printableRatio(decoded) >= 0.75) ||
      (hasLetter && isStrictlyPrintableASCII(bytes)) ||
      (clean.length >= 8 && isStrictlyPrintableASCII(bytes))
    ) {
      return {
        method: `Hexadecimal (${encoding})`,
        details: `Decoded ${bytes.length} hex-encoded byte(s) into ${encoding} text.`,
        output: decoded,
      };
    }
  }

  return null;
}

function tryDecodeUnicodeEscapes(text: string): { method: string; details: string; output: string } | null {
  const hits = text.match(/\\u(?:[0-9a-fA-F]{4}|\{[0-9a-fA-F]{1,6}\})/g);
  if (!hits || hits.length < 1) return null;
  const decoded = text
    .replace(/\\u\{([0-9a-fA-F]{1,6})\}/g, (_, h) => {
      const cp = parseInt(h, 16);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : _;
    })
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
  if (decoded !== text) {
    return {
      method: 'Unicode Escape Decoding (\\uNNNN)',
      details: `Decoded ${hits.length} Unicode escape sequence(s).`,
      output: decoded,
    };
  }
  return null;
}

function tryDecodeHtmlEntities(text: string): { method: string; details: string; output: string } | null {
  const hits = text.match(/&(?:#\d+|#x[0-9a-fA-F]+|lt|gt|quot|apos|amp);/gi);
  if (!hits || hits.length < 1) return null;
  const named: Record<string, string> = {
    lt: '<',
    gt: '>',
    quot: '"',
    apos: "'",
    amp: '&',
  };
  const decoded = text.replace(/&(#\d+|#x[0-9a-fA-F]+|lt|gt|quot|apos|amp);/gi, (m, ent: string) => {
    const low = ent.toLowerCase();
    if (named[low]) return named[low];
    if (low.startsWith('#x')) {
      const cp = parseInt(low.slice(2), 16);
      return cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    }
    if (low.startsWith('#')) {
      const cp = parseInt(low.slice(1), 10);
      return cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    }
    return m;
  });
  if (decoded !== text) {
    return {
      method: 'HTML Entity Decoding',
      details: `Decoded ${hits.length} HTML numeric or named entity token(s).`,
      output: decoded,
    };
  }
  return null;
}

function tryDecodeCharCodes(text: string): { method: string; details: string; output: string } | null {
  // JS: String.fromCharCode(104, 116, ...)
  const jsRe = /String\.fromCharCode\s*\(\s*([\d\s,]+)\s*\)/i;
  const jm = text.match(jsRe);
  if (jm?.[1]) {
    const nums = jm[1].split(',').map((n) => Number(n.trim())).filter((n) => Number.isInteger(n) && n >= 0 && n <= 0x10ffff);
    if (nums.length >= 2) {
      const decoded = nums.map((n) => String.fromCodePoint(n)).join('');
      if (printableRatio(decoded) >= 0.75) {
        return {
          method: 'JavaScript String.fromCharCode()',
          details: `Decoded ${nums.length} decimal character code(s).`,
          output: decoded,
        };
      }
    }
  }

  // Python / PHP: chr(104)+chr(116)... or PowerShell [char]104+[char]116...
  const chrHits = [...text.matchAll(/(?:chr\s*\(\s*(\d{1,3})\s*\)|\[char\]\s*(\d{1,3}))/gi)];
  if (chrHits.length >= 2) {
    const decoded = chrHits
      .map((m) => Number(m[1] ?? m[2]))
      .filter((n) => n >= 1 && n <= 255)
      .map((n) => String.fromCharCode(n))
      .join('');
    if (decoded.length >= 2 && printableRatio(decoded) >= 0.75) {
      return {
        method: 'Character Code Array (chr / [char])',
        details: `Reconstructed ${decoded.length} characters from numeric char-code tokens.`,
        output: decoded,
      };
    }
  }

  return null;
}

function tryDecodeBinaryStrings(text: string): { method: string; details: string; output: string } | null {
  const clean = text.trim();
  const tokens = clean.split(/\s+/);
  if (tokens.length >= 1 && tokens.every((t) => /^[01]{8}$/.test(t))) {
    const bytes = new Uint8Array(tokens.map((t) => parseInt(t, 2)));
    const { text: decoded } = bytesToReadable(bytes);
    if (printableRatio(decoded) >= 0.8) {
      return {
        method: 'Binary (8-bit ASCII)',
        details: `Decoded ${bytes.length} binary byte(s) into text.`,
        output: decoded,
      };
    }
  }
  return null;
}

function tryDecodeOctal(text: string): { method: string; details: string; output: string } | null {
  const hits = text.match(/\\[0-3]?[0-7]{2,3}/g);
  if (!hits || hits.length < 1) return null;
  const decoded = text.replace(/\\([0-3]?[0-7]{2,3})/g, (m, o) => {
    const n = parseInt(o, 8);
    return n >= 1 && n <= 255 ? String.fromCharCode(n) : m;
  });
  if (decoded !== text && printableRatio(decoded) >= 0.75) {
    return {
      method: 'Octal Escape Sequences',
      details: `Decoded ${hits.length} octal byte escape(s).`,
      output: decoded,
    };
  }
  return null;
}

/* -------------------- Forensic Behavior & Language Classifier -------------------- */

function classifyLanguage(text: string): string {
  if (/JWT Header:/i.test(text)) return 'JSON Web Token (JWT)';
  if (/(?:Invoke-WebRequest|IEX\b|New-Object\s+Net\.WebClient|powershell|Get-WmiObject|\$env:|-[Ee]xecutionPolicy)/i.test(text)) {
    return 'PowerShell Script';
  }
  if (/(?:<\?php|base64_decode|shell_exec|passthru|\$_GET|\$_POST|\$_REQUEST)/i.test(text)) {
    return 'PHP Script';
  }
  if (/(?:UNION\s+(?:ALL\s+)?SELECT|INFORMATION_SCHEMA|OR\s+1\s*=\s*1|WAITFOR\s+DELAY|xp_cmdshell|SLEEP\s*\()/i.test(text)) {
    return 'SQL Injection Fragment';
  }
  if (/\$\{jndi:/i.test(text)) {
    return 'JNDI / Log4Shell Expression';
  }
  if (/(?:<script|onerror\s*=|onload\s*=|javascript:|document\.cookie)/i.test(text)) {
    return 'HTML / XSS Script';
  }
  if (/(?:\/bin\/(?:ba)?sh|curl\s+-|wget\s+|chmod\s+\+x|\/dev\/tcp\/|mkfifo|nc\s+-e)/i.test(text)) {
    return 'POSIX / Bash Shell Command';
  }
  if (/(?:cmd\.exe|certutil|bitsadmin|schtasks|reg\s+add|net\s+user)/i.test(text)) {
    return 'Windows CMD / Batch';
  }
  if (/(?:import\s+os|import\s+subprocess|urllib\.request|__import__)/i.test(text)) {
    return 'Python Script';
  }
  if (/(?:eval\s*\(|atob\s*\(|window\.location|XMLHttpRequest|fetch\s*\()/i.test(text)) {
    return 'JavaScript Snippet';
  }
  return 'Plain Text / Unknown Format';
}

const BEHAVIOR_RULES: Array<{
  pattern: RegExp;
  category: string;
  severity: PayloadBehaviorFinding['severity'];
  label: string;
  explanation: string;
}> = [
  {
    pattern: /(?:Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadFile|Net\.WebClient|\bcurl\b|curl_init|curl_exec|file_get_contents\s*\(|fopen\s*\(\s*['"]?https?:|fsockopen|stream_socket_client|\bwget\b|certutil\s+.*-urlcache|bitsadmin|urllib\.request)/i,
    category: 'Remote Staging / Download',
    severity: 'High',
    label: 'Remote payload retrieval function detected',
    explanation: 'Contains HTTP or stream functions capable of fetching external content or second-stage code from a remote host.',
  },
  {
    pattern: /(?:file_put_contents|move_uploaded_file|fwrite\s*\(|fputs\s*\()\s*\([^;\n]{0,140}\.(?:php\d?|phtml|phar|aspx?|jsp|jspx|sh|cgi|htaccess)\b/i,
    category: 'Executable Web File Write',
    severity: 'High',
    label: 'Writes data directly to a web-executable file',
    explanation: 'Saves content to a script or server-configuration file (such as .php or .htaccess), a common webshell staging or backdoor technique.',
  },
  {
    pattern: /(?:file_put_contents|move_uploaded_file|fwrite\s*\(|fputs\s*\(|Out-File|Set-Content)/i,
    category: 'File Write / Dropper',
    severity: 'Medium',
    label: 'Writes content to local disk',
    explanation: 'Creates or overwrites a local file; when paired with remote fetching or encoding, this indicates file-dropping behavior.',
  },
  {
    pattern: /(?:\bIEX\b|Invoke-Expression|\beval\s*\(|\bexec\s*\(|shell_exec|passthru|system\s*\(|subprocess\.|os\.system|Start-Process|cmd\.exe\s*\/c)/i,
    category: 'Dynamic Execution',
    severity: 'High',
    label: 'Command or dynamic code execution call',
    explanation: 'Passes strings directly into a shell or script interpreter to execute commands.',
  },
  {
    pattern: /(?:\/dev\/tcp\/|\bnc\s+-[a-z]*e|\bncat\b.*-e|mkfifo|bash\s+-i|TcpClient|reverse\s*shell)/i,
    category: 'Command & Control / Reverse Shell',
    severity: 'High',
    label: 'Reverse shell or interactive C2 pattern',
    explanation: 'Commonly used to redirect an interactive command shell back to an attacker-controlled listener.',
  },
  {
    pattern: /\$\{jndi:(?:ldap|ldaps|rmi|dns|iiop):/i,
    category: 'Exploitation (JNDI)',
    severity: 'High',
    label: 'Log4Shell / JNDI lookup injection pattern',
    explanation: 'Attempts to trigger outbound JNDI class/object lookup in vulnerable Java logging libraries.',
  },
  {
    pattern: /(?:UNION\s+(?:ALL\s+)?SELECT|INFORMATION_SCHEMA|xp_cmdshell|WAITFOR\s+DELAY|OR\s+1\s*=\s*1|LOAD_FILE\s*\()/i,
    category: 'Web Exploitation (SQLi)',
    severity: 'High',
    label: 'SQL injection probe or data extraction pattern',
    explanation: 'Attempts to manipulate backend database queries to bypass authentication or dump records.',
  },
  {
    pattern: /(?:<script\b|onerror\s*=|onload\s*=|document\.cookie|javascript:)/i,
    category: 'Web Exploitation (XSS)',
    severity: 'Medium',
    label: 'Cross-site scripting / DOM injection pattern',
    explanation: 'Injects client-side markup or script handlers capable of hijacking browser sessions.',
  },
  {
    pattern: /(?:-ExecutionPolicy\s+Bypass|-WindowStyle\s+Hidden|-NoProfile|\b-nop\b|\b-w\s+hidden\b|@?chmod\s*(?:\(|\+x)|unset\s+HISTFILE|Clear-EventLog|schtasks|reg\s+add|crontab)/i,
    category: 'Evasion & Persistence',
    severity: 'Medium',
    label: 'Permission change, evasion, or persistence indicator',
    explanation: 'Alters file permissions, weakens execution controls, hides activity, establishes scheduled tasks, or clears logs.',
  },
  {
    pattern: /@(?:file_get_contents|file_put_contents|curl_exec|chmod|unlink|eval|system|exec|shell_exec|passthru|fopen|include|require)\s*\(/i,
    category: 'Error Suppression',
    severity: 'Medium',
    label: 'PHP error-suppression operator (@) on sensitive I/O',
    explanation: 'Uses @ to hide warnings and errors when reading, writing, modifying permissions, or executing code.',
  },
  {
    pattern: /(?:echo\s+['"]#{2,}|echo\s+['"](?:success|failed)['"]|strlen\s*\([^)]+\)\s*(?:>|==))/i,
    category: 'Automated Verification',
    severity: 'Info',
    label: 'Automated delivery or status verification marker',
    explanation: 'Outputs delimiter tags or success/failure indicators so an automated script can verify whether execution or file writing succeeded.',
  },
  {
    pattern: /(?:\/etc\/passwd|\/etc\/shadow|mimikatz|lsass|\.env\b|id_rsa|aws_access_key_id|sam\s+dump|\$_POST|\$_GET)/i,
    category: 'Credential / Sensitive Access',
    severity: 'High',
    label: 'References sensitive credentials, files, or web input',
    explanation: 'Targets password databases, secret files, SSH keys, or receives arbitrary HTTP request parameters.',
  },
  {
    pattern: /(?:\.\.\/|\.\.\\){2,}/,
    category: 'Path Traversal / LFI',
    severity: 'Medium',
    label: 'Directory traversal sequence',
    explanation: 'Uses repeated parent-directory references to escape the intended web or app directory.',
  },
];

function extractRegistrableHint(hostname: string): string {
  const parts = hostname.toLowerCase().replace(/\.$/, '').split('.');
  if (parts.length >= 3) {
    const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
    if (MULTI_PART_TLDS.has(lastTwo)) return parts.slice(-3).join('.');
  }
  return parts.length >= 2 ? parts.slice(-2).join('.') : hostname;
}

function extractPayloadIOCs(rawInput: string, decodedOutput: string): ExtractedPayloadIOC[] {
  // Scan both decoded output and raw input (so wrapper flags like PowerShell UAs or ASNs aren't lost)
  const combined = rawInput === decodedOutput ? decodedOutput : `${decodedOutput}\n${rawInput}`;
  const seen = new Set<string>();
  const out: ExtractedPayloadIOC[] = [];

  const push = (
    type: ExtractedPayloadIOC['type'],
    raw: string,
    opts?: { context?: string; whyInvestigate: string; suggestedAction: string }
  ) => {
    const clean = raw.trim().replace(/[),;'"<>\]}]+$/, '');
    if (!clean) return;
    const key = `${type}:${clean.toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);

    const needsDefang =
      type === 'URL' || type === 'IPv4' || type === 'Domain' || type === 'Email';

    out.push({
      type,
      raw: clean,
      defanged: needsDefang ? defangIOC(clean) : clean,
      context: opts?.context,
      whyInvestigate: opts?.whyInvestigate ?? 'Referenced inside payload text.',
      suggestedAction: opts?.suggestedAction ?? 'Correlate against local logs and asset inventories.',
    });
  };

  // 1. URLs
  for (const m of combined.matchAll(/(?:https?|ftp|ldap|ldaps|rmi):\/\/[^\s"'<>)]+/gi)) {
    push('URL', m[0], {
      whyInvestigate: 'Possible remote staging endpoint, callback server, or data exfiltration destination.',
      suggestedAction: 'Search proxy, firewall, and DNS logs for outbound requests to this URL.',
    });
  }

  // 2. IPv4 Addresses (enriched offline with RFC scope, RIR & known provider/ASN)
  for (const m of combined.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)) {
    const ip = m[0];
    if (!isValidIPv4(ip)) continue;
    const d = analyzeIPv4(ip);
    const contextParts = [d.rfcScope, d.rir];
    if (d.knownPrefix) contextParts.unshift(`${d.knownPrefix.org} (AS${d.knownPrefix.asn})`);
    push('IPv4', ip, {
      context: contextParts.join(' · '),
      whyInvestigate: d.isPublic
        ? 'Public IP referenced in payload — potential C2, download host, or scanner source.'
        : `Non-routable ${d.rfcScope} (${d.rfcRef}) — may be an internal target or documentation placeholder.`,
      suggestedAction: d.isPublic
        ? `Check firewall/NetFlow logs and run: whois -h whois.cymru.com " -v ${ip}"`
        : 'Confirm whether this address belongs to your internal subnet or is a lab/example range.',
    });
  }

  // 3. IPv6 Addresses
  for (const m of combined.matchAll(/(?:^|[\s,;"'()[\]{}=])((?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4})(?=$|[\s,;"'()[\]{}])/g)) {
    const tok = m[1];
    if (!tok || !tok.includes(':') || /^\d{1,2}:\d{2}(:\d{2})?$/.test(tok)) continue;
    if (!isValidIPv6(tok)) continue;
    const d = analyzeIPv6(tok);
    push('IPv6', d.normalized, {
      context: d.knownPrefix
        ? `${d.knownPrefix.org} (AS${d.knownPrefix.asn}) · ${d.rir}`
        : `${d.rfcScope} · ${d.rir}`,
      whyInvestigate: 'IPv6 address referenced in payload — potential network endpoint or callback host.',
      suggestedAction: `Check firewall/DNS logs and verify routing via whois -h whois.cymru.com " -v ${d.normalized}"`,
    });
  }

  // 4. ASNs
  for (const m of combined.matchAll(/\bAS(\d{1,10})\b/gi)) {
    const num = Number(m[1]);
    if (num <= 4294967295) {
      const known = KNOWN_ASNS[num];
      push('ASN', `AS${num}`, {
        context: known ? `${known.org} · ${known.category} · ${known.rir}` : 'Unlisted in offline ASN catalog',
        whyInvestigate: 'Autonomous System identifier referenced in script or network metadata.',
        suggestedAction: `Confirm ownership and announced prefixes via whois -h whois.radb.net AS${num}`,
      });
    }
  }

  // 5. Email IDs
  for (const m of combined.matchAll(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}\b/g)) {
    push('Email', m[0], {
      whyInvestigate: 'Could indicate phishing sender/reply-to address, exfiltration dropbox, or author metadata.',
      suggestedAction: 'Search mail gateway logs for this address and check MX/SPF/DMARC records offline.',
    });
  }

  // 6. Hostnames / Domains (skip common script object/file tokens)
  const skipExts = new Set(['exe', 'ps1', 'sh', 'php', 'js', 'py', 'txt', 'log', 'dll', 'bat', 'webclient', 'net']);
  const skipExact = new Set(['net.webclient', 'system.net', 'system.io', 'items.php', 'stage.ps1', 'check.sh', 'document.cookie', 'window.location', 'urllib.request', 'os.system', 'string.fromcharcode', 'powershell.exe', 'cmd.exe', 'base64.decode64']);
  for (const m of decodedOutput.matchAll(/\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,16}\b/g)) {
    const host = m[0].toLowerCase();
    if (skipExact.has(host) || isValidIPv4(host)) continue;
    const tld = host.split('.').pop() ?? '';
    if (skipExts.has(tld)) continue;
    if (/^\d+(\.\d+)+$/.test(host)) continue;
    push('Domain', host, {
      context: `Root domain (eTLD+1): ${extractRegistrableHint(host)}`,
      whyInvestigate: 'Hostname referenced in decoded script — possible C2, staging host, or phishing domain.',
      suggestedAction: `Review DNS resolver logs and resolve offline/locally: dig +short A ${host}`,
    });
  }

  // 7. File Hashes (MD5 / SHA-1 / SHA-256)
  for (const m of combined.matchAll(/\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b/g)) {
    if (/^\d+$/.test(m[0])) continue;
    const algo = m[0].length === 64 ? 'SHA-256' : m[0].length === 40 ? 'SHA-1' : 'MD5';
    push('Hash', m[0].toLowerCase(), {
      context: `${algo} digest`,
      whyInvestigate: 'Cryptographic hash may reference a specific malware sample, dropped file, or integrity check.',
      suggestedAction: 'Compare against local EDR quarantine hashes, MISP, or offline threat intel databases.',
    });
  }

  // 8. CVE Identifiers
  for (const m of combined.matchAll(/\bCVE-\d{4}-\d{4,7}\b/gi)) {
    push('CVE', m[0].toUpperCase(), {
      context: 'Vulnerability identifier',
      whyInvestigate: 'Indicates potential targeting of a known software vulnerability.',
      suggestedAction: 'Check patch inventory for affected versions and review NVD advisory details.',
    });
  }

  // 9. Hardcoded User-Agents in curl/wget/PowerShell commands
  for (const m of combined.matchAll(/(?:-A|--user-agent|-UserAgent)\s+['"]([^'"]{4,120})['"]/gi)) {
    push('User-Agent', m[1], {
      context: 'Hardcoded HTTP User-Agent flag',
      whyInvestigate: 'Scripts often spoof browser User-Agents to blend malicious requests into normal traffic.',
      suggestedAction: 'Search web/proxy logs for exact matches to this User-Agent string.',
    });
  }

  // 10. File Paths (POSIX, Windows, and filenames written/chmodded by scripts such as "about.php")
  for (const m of combined.matchAll(/(?:\/(?:etc|tmp|var|bin|usr|home|root|opt|dev)\/[A-Za-z0-9._/-]+|[A-Za-z]:\\[A-Za-z0-9._\\-]+)/g)) {
    push('File Path', m[0], {
      whyInvestigate: 'May reveal staging directories, targeted credential stores, or dropped binary paths.',
      suggestedAction: 'Inspect endpoint filesystem timeline, creation timestamps, and permissions.',
    });
  }
  for (const m of decodedOutput.matchAll(/(?:file_put_contents|chmod|fopen|unlink|move_uploaded_file|copy)\s*\(\s*['"]([A-Za-z0-9._/-]+\.(?:php\d?|phtml|phar|aspx?|jsp|sh|cgi|htaccess|txt|exe))['"]/gi)) {
    push('File Path', m[1], {
      context: 'Target file referenced in write/permission operation',
      whyInvestigate: 'File created, overwritten, or permission-modified by this script — strong candidate for a dropped webshell or backdoor.',
      suggestedAction: `Search the web root and server directories for ${m[1]}, check modification timestamps, and preserve a SHA-256 hash before removal.`,
    });
  }

  // 11. Windows Registry Keys
  for (const m of combined.matchAll(/\b(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\\[^\s"'<>]+/gi)) {
    push('Registry Key', m[0], {
      whyInvestigate: 'Often used for persistence (Run keys), policy tampering, or credential access.',
      suggestedAction: 'Collect registry hive snapshot / Sysmon Event ID 12–14 records.',
    });
  }

  return out.slice(0, 60);
}

/* -------------------- Plain-English Intent Synthesizer -------------------- */

function buildIntentAssessment(
  rawInput: string,
  finalOutput: string,
  detectedLanguage: string,
  findings: PayloadBehaviorFinding[],
  iocs: ExtractedPayloadIOC[]
): {
  primaryObjective: string;
  intentNarrative: string;
  probableSteps: string[];
  investigationChecklist: string[];
} {
  const combined = `${rawInput}\n${finalOutput}`;
  const probableSteps: string[] = [];
  const investigationChecklist: string[] = [];

  const urls = iocs.filter((i) => i.type === 'URL');
  const ips = iocs.filter((i) => i.type === 'IPv4' || i.type === 'IPv6');
  const domains = iocs.filter((i) => i.type === 'Domain');
  const emails = iocs.filter((i) => i.type === 'Email');
  const paths = iocs.filter((i) => i.type === 'File Path');
  const regKeys = iocs.filter((i) => i.type === 'Registry Key');

  const hasDownload = findings.some((f) => f.category === 'Remote Staging / Download');
  const hasWebFileWrite = findings.some((f) => f.category === 'Executable Web File Write');
  const hasFileWrite =
    hasWebFileWrite || findings.some((f) => f.category === 'File Write / Dropper');
  const hasExec = findings.some((f) => f.category === 'Dynamic Execution');
  const hasRevShell = findings.some((f) => f.category === 'Command & Control / Reverse Shell');
  const hasJndi = findings.some((f) => f.category === 'Exploitation (JNDI)');
  const hasSqli = findings.some((f) => f.category === 'Web Exploitation (SQLi)');
  const hasXss = findings.some((f) => f.category === 'Web Exploitation (XSS)');
  const hasEvasion = findings.some((f) => f.category === 'Evasion & Persistence');
  const hasSuppression = findings.some((f) => f.category === 'Error Suppression');
  const hasVerifyMarker = findings.some((f) => f.category === 'Automated Verification');
  const hasCreds = findings.some((f) => f.category === 'Credential / Sensitive Access');
  const hasTraversal = findings.some((f) => f.category === 'Path Traversal / LFI');

  const droppedFileMatch = finalOutput.match(
    /(?:file_put_contents|chmod|move_uploaded_file)\s*\(\s*['"]([^'"]{1,120})['"]/i
  );
  const droppedFile = droppedFileMatch?.[1];
  const remoteRef = urls[0]?.defanged ?? domains[0]?.defanged ?? ips[0]?.defanged;

  let primaryObjective = 'Unclassified Script — Manual Review Needed';
  let intentNarrative =
    'Static pattern matching did not identify a specific known technique in this snippet. That does not mean the code is benign — custom, partial, or obfuscated scripts still require manual review alongside web/server logs, file changes, and HTTP status codes.';

  if (detectedLanguage === 'JSON Web Token (JWT)') {
    primaryObjective = 'Authentication Token / Session Claims Inspection';
    intentNarrative =
      'This payload is a structured JSON Web Token (JWT) used for authentication or authorization. ZetaSHERLOCK decoded its header and claims statically without validating its cryptographic signature.';
  } else if (hasRevShell) {
    primaryObjective = 'Interactive Remote Shell / Command & Control (C2)';
    intentNarrative =
      'This script is structured to open an interactive reverse shell back to a remote listener, which would allow remote operating-system command execution on the affected host.';
  } else if (hasWebFileWrite || (hasDownload && hasFileWrite)) {
    primaryObjective = hasWebFileWrite
      ? 'Remote File Dropper / Potential Webshell Stager'
      : 'Remote File Fetch & Disk Write (Dropper Pattern)';
    const destText = remoteRef ? ` from ${remoteRef}` : ' from a remote server';
    const fileText = droppedFile ? ` to ${droppedFile}` : ' to local disk';
    intentNarrative = `Static analysis shows this script fetches external content${destText} and writes it directly${fileText}${
      hasSuppression ? ' using error suppression' : ''
    }${
      hasVerifyMarker ? ' while returning a status marker to confirm whether the write succeeded' : ''
    }. On a web server, this pattern is consistent with unauthorized file deployment or webshell staging. Confirm whether the file exists on disk and whether the request succeeded.`;
  } else if (hasDownload && hasExec) {
    primaryObjective = 'Multi-Stage Dropper (Download & Execute)';
    intentNarrative =
      'This script is structured as a staged downloader/loader: it reaches out to a remote URL to retrieve secondary code and passes it straight to an interpreter for execution.';
  } else if (hasJndi) {
    primaryObjective = 'Log4Shell / Remote JNDI Lookup Attempt';
    intentNarrative =
      'This payload matches the JNDI lookup pattern used to target vulnerable Java logging libraries (such as Apache Log4j), prompting an outbound LDAP/RMI/DNS lookup to an external server.';
  } else if (hasSqli) {
    primaryObjective = 'SQL Injection Probe / Database Query Manipulation';
    intentNarrative =
      'This request fragment contains SQL injection syntax aimed at altering backend database queries — typically to test for vulnerabilities, bypass authentication, or retrieve database records.';
  } else if (hasXss) {
    primaryObjective = 'Client-Side Script Injection (XSS)';
    intentNarrative =
      'This payload contains executable HTML or JavaScript markup designed to run in a visitor’s browser, which can be used to read session cookies, redirect users, or alter page content.';
  } else if (hasCreds) {
    primaryObjective = 'Sensitive File or Credential Access';
    intentNarrative =
      'This payload references sensitive authentication stores, system files, or dynamic HTTP input parameters commonly used to read secrets or pass commands to a webshell.';
  } else if (hasTraversal) {
    primaryObjective = 'Directory Traversal / Local File Inclusion (LFI)';
    intentNarrative =
      'This payload uses repeated parent-directory sequences to try to read files outside the application’s intended directory.';
  } else if (hasDownload) {
    primaryObjective = 'Remote File Retrieval / Staging';
    intentNarrative =
      'This script contains functions to retrieve content from an external server. Depending on context, this may be legitimate integration code or the first stage of an unauthorized download.';
  } else if (hasExec) {
    primaryObjective = 'Dynamic Command or Code Execution';
    intentNarrative =
      'This snippet invokes a script or OS command interpreter directly. If it executes untrusted input, it could allow arbitrary commands to run on the host.';
  } else if (hasFileWrite) {
    primaryObjective = 'Local File Write Operation';
    intentNarrative =
      'This snippet writes data to a file on disk. Review the target path, surrounding script logic, and server access logs to determine whether the write was authorized.';
  }

  // Build ordered probable steps grounded in the actual decoded code
  if (/echo\s+['"]#{2,}/i.test(finalOutput)) {
    probableSteps.push(
      'Outputs delimiter markers (such as ##88## / ###88###) so an automated caller can locate and parse the script’s response inside normal web output.'
    );
  }
  if (/-(?:nop|NoProfile)/i.test(combined) || /-WindowStyle\s+Hidden|-w\s+hidden/i.test(combined) || /-(?:ep|ExecutionPolicy)\s+Bypass/i.test(combined)) {
    probableSteps.push(
      'Weakens Windows PowerShell defaults by bypassing execution policy, disabling profiles, and/or hiding the console window.'
    );
  }
  if (/base64_decode|FromBase64String|-(?:enc|EncodedCommand)|\\x[0-9a-fA-F]{2}|%25[0-9a-fA-F]{2}/i.test(combined)) {
    probableSteps.push(
      'Uses encoding or obfuscation (e.g., Base64, URL-encoding, UTF-16LE, or hex escapes) to obscure the readable command from basic log inspection or WAF filters.'
    );
  }
  if (hasDownload) {
    const dest = remoteRef ?? 'a remote server';
    const hasCurlFallback = /file_get_contents/i.test(finalOutput) && /curl_init|curl_exec/i.test(finalOutput);
    probableSteps.push(
      hasCurlFallback
        ? `Fetches remote content from ${dest} using file_get_contents() with a cURL fallback if PHP remote URL access is restricted.`
        : `Contacts ${dest} to retrieve external content or a secondary payload.`
    );
  }
  if (/@?chmod\s*\(/i.test(finalOutput)) {
    const cm = finalOutput.match(/@?chmod\s*\(\s*['"]([^'"]+)['"]\s*,\s*([0-7]+)/i);
    probableSteps.push(
      cm
        ? `Sets permissions on ${cm[1]} to ${cm[2]} so the web server can read or serve the file.`
        : 'Modifies file permissions on the target file.'
    );
  }
  if (hasFileWrite) {
    probableSteps.push(
      droppedFile
        ? `Writes the retrieved or embedded data directly to ${droppedFile} on disk${hasSuppression ? ' (with PHP error warnings suppressed via @)' : ''}.`
        : 'Writes data directly to a file on the local filesystem.'
    );
  }
  if (hasVerifyMarker) {
    const lenCheck = finalOutput.match(/strlen\s*\([^)]+\)\s*>\s*(\d+)/i);
    probableSteps.push(
      lenCheck
        ? `Checks that the fetched payload exceeds ${lenCheck[1]} bytes and matches the number of bytes written, then outputs "success" or "failed" to report status.`
        : 'Checks the operation result and prints a status indicator (e.g., "success" or "failed") for automated confirmation.'
    );
  }
  if (hasRevShell) {
    probableSteps.push(
      'Attempts to open an outbound network socket and bind an interactive command shell.'
    );
  }
  if (hasSqli) {
    probableSteps.push(
      'Injects SQL keywords (such as UNION SELECT or boolean conditions) into parameters to alter database query logic.'
    );
  }
  if (hasJndi) {
    probableSteps.push(
      'Includes a JNDI lookup expression designed to trigger an outbound LDAP/RMI/DNS request to external infrastructure.'
    );
  }
  if (hasXss) {
    probableSteps.push(
      'Delivers markup or script handlers meant to execute inside a visitor’s web browser.'
    );
  }
  if (hasExec) {
    probableSteps.push(
      'Passes decoded or fetched content into a command interpreter (e.g., IEX, eval, system, sh) for execution.'
    );
  }
  if (
    /schtasks|crontab|reg\s+add|Clear-EventLog|unset\s+HISTFILE|wevtutil/i.test(combined) ||
    (hasEvasion && regKeys.length > 0)
  ) {
    probableSteps.push(
      'Includes persistence or cleanup commands (scheduled tasks, registry keys, cron jobs, or log clearing) aimed at maintaining access or obscuring activity.'
    );
  }
  if (hasCreds) {
    probableSteps.push(
      'References sensitive files, secrets, or HTTP input parameters commonly used for credential access or remote command input.'
    );
  }
  if (probableSteps.length === 0) {
    probableSteps.push(
      'Inspect the decoded output alongside surrounding log timestamps, HTTP status codes, and source IP activity to determine whether the request succeeded or was merely automated probing.'
    );
  }

  // Concrete follow-up investigation checklist
  if (hasWebFileWrite || hasFileWrite || droppedFile) {
    investigationChecklist.push(
      droppedFile
        ? `Check the web root and adjacent directories immediately for ${droppedFile} (and other recently modified script files around the log timestamp). Preserve a copy and SHA-256 hash before quarantining or deleting.`
        : 'Inspect the web root and writable directories for newly created or recently modified executable scripts around the log timestamp, and preserve hashes before removal.'
    );
  }
  if (ips.length > 0 || domains.length > 0 || urls.length > 0) {
    investigationChecklist.push(
      `Query firewall, proxy, and DNS logs for any outbound connections to extracted network artifacts (${[...ips, ...domains].slice(0, 3).map((x) => x.defanged).join(', ') || urls[0]?.defanged}).`
    );
    investigationChecklist.push(
      'Send the extracted IPs, domains, and ASNs to ZetaSHERLOCK’s Investigate / Relationships tab to check subnet overlap, RIR allocations, and multi-tenant cloud/CDN caveats.'
    );
  }
  if (hasDownload || hasExec || hasRevShell) {
    investigationChecklist.push(
      'Preserve endpoint telemetry (process creation logs, PowerShell Script Block Logging Event ID 4104, bash history, or EDR timelines) around the exact timestamp of this log entry.'
    );
  }
  if (hasSqli || hasJndi || hasXss || hasTraversal) {
    investigationChecklist.push(
      'Confirm the HTTP response status code and byte size in web server logs (e.g., 200 OK with abnormal response size vs. 400/403/404 blocked) and patch or parameterize the affected endpoint.'
    );
  }
  if (emails.length > 0) {
    investigationChecklist.push(
      `Search email security gateway logs for messages involving ${emails.slice(0, 2).map((e) => e.defanged).join(', ')}.`
    );
  }
  if (paths.length > 0 || regKeys.length > 0) {
    investigationChecklist.push(
      'Audit targeted file paths and registry keys for unexpected creation, modification, or unauthorized executable drops.'
    );
  }
  investigationChecklist.push(
    'Preserve the original unmodified log line and record the SHA-256 hashes from this report for chain-of-custody documentation before containment or takedown requests.'
  );

  return {
    primaryObjective,
    intentNarrative,
    probableSteps,
    investigationChecklist,
  };
}

/* -------------------- Main Safe Multi-Layer Decoder -------------------- */

export type DecoderForceMode =
  | 'auto'
  | 'base64'
  | 'hex'
  | 'base32'
  | 'url'
  | 'binary'
  | 'ascii_dec';

export function analyzePayload(
  rawInput: string,
  options?: {
    sourceLabel?: string;
    lineNumber?: number;
    forceRot13?: boolean;
    forceReverse?: boolean;
    forceMode?: DecoderForceMode;
  }
): PayloadAnalysisResult {
  const truncated = rawInput.length > MAX_INPUT_CHARS;
  const boundedRaw = truncated ? rawInput.slice(0, MAX_INPUT_CHARS) : rawInput;
  const rawSha256 = sha256Hex(boundedRaw);
  const rawEntropy = calcEntropy(boundedRaw);

  let current = boundedRaw;
  const layers: DecodedLayer[] = [];
  const notes: string[] = [];

  if (truncated) {
    notes.push(`Input exceeded ${(MAX_INPUT_CHARS / 1024).toFixed(0)} KB static safety cap and was truncated before decoding.`);
  }

  // Optional analyst-requested manual pre-transforms
  if (options?.forceReverse) {
    const rev = [...current].reverse().join('');
    layers.push({
      step: layers.length + 1,
      method: 'String Reversal (Manual)',
      details: 'Reversed character order as requested.',
      inputPreview: current.slice(0, 120),
      output: rev.slice(0, MAX_OUTPUT_CHARS),
      outputLength: rev.length,
      entropyBefore: calcEntropy(current),
      entropyAfter: calcEntropy(rev),
    });
    current = rev.slice(0, MAX_OUTPUT_CHARS);
  }

  if (options?.forceRot13) {
    const r = rot13Transform(current);
    layers.push({
      step: layers.length + 1,
      method: 'ROT13 Caesar Cipher (Manual)',
      details: 'Shifted Latin alphabet characters by 13 positions.',
      inputPreview: current.slice(0, 120),
      output: r.slice(0, MAX_OUTPUT_CHARS),
      outputLength: r.length,
      entropyBefore: calcEntropy(current),
      entropyAfter: calcEntropy(r),
    });
    current = r.slice(0, MAX_OUTPUT_CHARS);
  }

  // Explicit manual decoder override if user selected one
  const forceMode = options?.forceMode ?? 'auto';
  if (forceMode !== 'auto') {
    let forced: { method: string; details: string; output: string } | null = null;
    if (forceMode === 'base64') {
      const b = safeBase64ToBytes(current.trim());
      if (b) {
        const res = bytesToReadable(b);
        forced = {
          method: `Base64 (Manual → ${res.encoding})`,
          details: `Forced Base64 decode of ${b.length} byte(s) into ${res.encoding}.`,
          output: res.text,
        };
      } else {
        notes.push('Manual Base64 decode failed: input contains characters outside the valid Base64/Base64URL alphabet or invalid length.');
      }
    } else if (forceMode === 'hex') {
      const clean = current.trim().replace(/^0x/i, '').replace(/\\x/gi, '').replace(/[\s:,-]+/g, '');
      if (clean.length >= 2 && clean.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(clean)) {
        const bytes = new Uint8Array(clean.length / 2);
        for (let i = 0; i < clean.length; i += 2) bytes[i / 2] = parseInt(clean.slice(i, i + 2), 16);
        const res = bytesToReadable(bytes);
        forced = {
          method: `Hexadecimal (Manual → ${res.encoding})`,
          details: `Forced hex decode of ${bytes.length} byte(s).`,
          output: res.text,
        };
      } else {
        notes.push('Manual Hex decode failed: enter an even number of hexadecimal digits (0-9, A-F).');
      }
    } else if (forceMode === 'base32') {
      const bytes = decodeBase32ToBytes(current.trim());
      if (bytes) {
        const res = bytesToReadable(bytes);
        forced = {
          method: `Base32 (Manual → ${res.encoding})`,
          details: `Forced Base32 decode of ${bytes.length} byte(s).`,
          output: res.text,
        };
      } else {
        notes.push('Manual Base32 decode failed: valid Base32 uses A-Z and digits 2-7.');
      }
    } else if (forceMode === 'url') {
      forced = tryDecodePercentURL(current);
      if (!forced) notes.push('Manual URL decode found no %XX escape sequences to transform.');
    } else if (forceMode === 'binary') {
      forced = tryDecodeBinaryStrings(current);
      if (!forced) notes.push('Manual Binary decode expects space-separated 8-bit bytes (e.g., 01101001 01100100).');
    } else if (forceMode === 'ascii_dec') {
      forced = tryDecodeAsciiDecimal(current);
      if (!forced) notes.push('Manual ASCII Decimal expects space- or comma-separated codes (e.g., 104 101 108 108 111).');
    }

    if (forced) {
      const out = forced.output.slice(0, MAX_OUTPUT_CHARS);
      layers.push({
        step: layers.length + 1,
        method: forced.method,
        details: forced.details,
        inputPreview: current.length > 140 ? `${current.slice(0, 140)}…` : current,
        output: out,
        outputLength: out.length,
        entropyBefore: calcEntropy(current),
        entropyAfter: calcEntropy(out),
      });
      current = out;
    }
  }

  // Iterative safe automatic multi-layer unwrapping
  for (let depth = 0; depth < MAX_DECODE_LAYERS; depth++) {
    const stepCandidates = [
      tryDecodeJWT(current),
      tryDecodePowerShellEnc(current),
      tryDecodePercentURL(current),
      tryDecodeCharCodes(current),
      tryDecodeUnicodeEscapes(current),
      tryDecodeHtmlEntities(current),
      tryDecodeOctal(current),
      tryDecodeBinaryStrings(current),
      tryDecodeAsciiDecimal(current),
      tryDecodeHex(current),
      tryDecodeBase32(current),
      tryDecodeEmbeddedBase64(current),
    ];

    const winner = stepCandidates.find((c) => c !== null && c.output !== current);
    if (!winner) break;

    const out = winner.output.slice(0, MAX_OUTPUT_CHARS);
    layers.push({
      step: layers.length + 1,
      method: winner.method,
      details: winner.details,
      inputPreview: current.length > 140 ? `${current.slice(0, 140)}…` : current,
      output: out,
      outputLength: out.length,
      entropyBefore: calcEntropy(current),
      entropyAfter: calcEntropy(out),
    });

    current = out;
    if (winner.method.startsWith('JWT')) break;
  }

  // Check if ROT13 or reversed text would reveal strong script indicators (hint only)
  if (layers.length === 0) {
    const rotCheck = rot13Transform(current);
    if (/(?:https?:\/\/|powershell|eval\(|base64_decode|UNION\s+SELECT)/i.test(rotCheck)) {
      notes.push('Hint: Applying ROT13 appears to reveal recognizable script/URL keywords. Enable the ROT13 toggle to inspect.');
    }
    const revCheck = [...current].reverse().join('');
    if (/(?:https?:\/\/|powershell|eval\(|base64_decode|UNION\s+SELECT)/i.test(revCheck)) {
      notes.push('Hint: Reversing this string appears to reveal recognizable script/URL keywords. Enable the Reverse toggle to inspect.');
    }
    if (rawEntropy >= 5.2 && boundedRaw.length >= 64) {
      notes.push(
        'High entropy detected without a standard reversible encoding wrapper. If this is strong encryption (e.g., AES/RSA/ChaCha20) or compressed ciphertext, it cannot be decrypted without the secret key or matching decompression header.'
      );
    } else if (notes.length === 0) {
      notes.push(
        'Auto-detect did not find a high-confidence reversible encoding wrapper. If you know the format (e.g., short Base64, Hex, Base32, Binary, or ASCII decimal), pick it in the Manual Decoder selector above — or try ROT13, Reverse, or Single-Byte XOR Scan.'
      );
    }
  }

  const finalOutput = current;
  const finalSha256 = sha256Hex(finalOutput);
  const finalEntropy = calcEntropy(finalOutput);
  const detectedLanguage = classifyLanguage(finalOutput);
  const iocs = extractPayloadIOCs(boundedRaw, finalOutput);

  const findings: PayloadBehaviorFinding[] = [];
  for (const rule of BEHAVIOR_RULES) {
    const match = finalOutput.match(rule.pattern);
    if (match) {
      findings.push({
        category: rule.category,
        severity: rule.severity,
        label: rule.label,
        evidence: match[0].slice(0, 80),
        explanation: rule.explanation,
      });
    }
  }

  let riskLevel: PayloadAnalysisResult['riskLevel'] = 'Informational';
  if (findings.some((f) => f.severity === 'High')) riskLevel = 'High';
  else if (findings.some((f) => f.severity === 'Medium')) riskLevel = 'Medium';
  else if (layers.length > 0 || iocs.length > 0) riskLevel = 'Low';

  const { primaryObjective, intentNarrative, probableSteps, investigationChecklist } =
    buildIntentAssessment(boundedRaw, finalOutput, detectedLanguage, findings, iocs);

  const encodingChain = layers.map((l) => l.method);
  const summaryParts: string[] = [];
  if (layers.length > 0) {
    summaryParts.push(`Unwrapped ${layers.length} encoding layer${layers.length > 1 ? 's' : ''} (${encodingChain.join(' → ')}).`);
  } else {
    summaryParts.push('No standard reversible encoding wrapper was automatically unwrapped; inspected payload as literal text.');
  }
  if (detectedLanguage !== 'Plain Text / Unknown Format') {
    summaryParts.push(`Static structure resembles ${detectedLanguage}.`);
  }
  summaryParts.push(`Apparent objective: ${primaryObjective}.`);
  if (findings.length > 0) {
    summaryParts.push(
      `Flagged ${findings.length} behavior pattern${findings.length > 1 ? 's' : ''}, highest severity: ${riskLevel}.`
    );
  }
  if (iocs.length > 0) {
    summaryParts.push(`Extracted ${iocs.length} artifact${iocs.length > 1 ? 's' : ''} for follow-up investigation.`);
  }
  summaryParts.push('No code was executed and no external requests were made.');

  return {
    id: `pl-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    sourceLabel: options?.sourceLabel,
    lineNumber: options?.lineNumber,
    rawInput: boundedRaw,
    rawLength: boundedRaw.length,
    rawSha256,
    rawEntropy,
    finalOutput,
    finalLength: finalOutput.length,
    finalSha256,
    finalEntropy,
    wasTransformed: layers.length > 0,
    truncated,
    encodingChain,
    layers,
    detectedLanguage,
    riskLevel,
    primaryObjective,
    intentNarrative,
    probableSteps,
    investigationChecklist,
    executiveSummary: summaryParts.join(' '),
    findings,
    iocs,
    notes,
    analyzedAt: new Date().toISOString(),
  };
}

/* -------------------- Automatic Scanner for Log Files -------------------- */

/**
 * Scans raw log lines for suspicious encoded payloads (PowerShell -enc,
 * embedded Base64, double URL-encoded attacks, hex escapes, char-code arrays,
 * JNDI expressions) and safely decodes each match statically.
 */
export function scanLogLinesForPayloads(lines: string[]): PayloadAnalysisResult[] {
  const results: PayloadAnalysisResult[] = [];
  const seenKeys = new Set<string>();
  const MAX_AUTO_RESULTS = 30;

  const pushCandidate = (label: string, text: string, lineNumber: number) => {
    if (results.length >= MAX_AUTO_RESULTS) return;
    const res = analyzePayload(text, { sourceLabel: label, lineNumber });
    if (!(res.wasTransformed || res.findings.length > 0)) return;
    // Require decoded output to be meaningful when coming from heuristic query/token scanning
    const dedupKey = `${lineNumber}::${res.finalSha256}`;
    if (seenKeys.has(dedupKey)) return;
    seenKeys.add(dedupKey);
    results.push(res);
  };

  lines.forEach((rawLine, idx) => {
    if (results.length >= MAX_AUTO_RESULTS) return;
    const line = rawLine.trim();
    if (line.length < 16) return;
    const lineNo = idx + 1;

    const candidates: Array<{ label: string; text: string; isQueryParam?: boolean }> = [];

    // 1. PowerShell encoded command (can co-exist with other payloads on the same line)
    for (const psMatch of line.matchAll(
      /(?:-(?:e|en|enc|enco|encod|encode|encoded|encodedcommand))\s+['"]?([A-Za-z0-9+/=]{16,})['"]?/gi
    )) {
      candidates.push({ label: `Line ${lineNo} · PowerShell EncodedCommand`, text: psMatch[0] });
    }

    // 2. Embedded wrapper base64_decode / atob / FromBase64String / b64decode
    for (const wrapMatch of line.matchAll(
      /(?:base64_decode|atob|FromBase64String|b64decode|Base64\.decode64)\s*\(\s*\\?['"]([A-Za-z0-9+/=_\-\s]{12,})\\?['"]\s*\)/gi
    )) {
      candidates.push({ label: `Line ${lineNo} · Script Base64 Wrapper`, text: wrapMatch[0] });
    }

    // 3. HTTP Request query parameters — inspect EACH parameter independently so multiple
    //    malicious payloads in one request are all decoded AND visitor IPs don't leak into payload IOCs
    let extractedAnyQueryParamPayload = false;
    const reqMatch = line.match(/"(?:GET|POST|PUT|HEAD|PATCH|DELETE)\s+(\S+)\s+HTTP\/[\d.]+"/i);
    if (reqMatch?.[1]) {
      const reqTarget = reqMatch[1];
      const qIdx = reqTarget.indexOf('?');
      if (qIdx >= 0) {
        const queryString = reqTarget.slice(qIdx + 1);
        for (const pair of queryString.split('&')) {
          const eqIdx = pair.indexOf('=');
          if (eqIdx <= 0) continue;
          const paramName = pair.slice(0, eqIdx).slice(0, 32);
          const rawVal = pair.slice(eqIdx + 1);
          if (rawVal.length < 12) continue;

          // Only treat as a candidate if it has encoding signs (percent-escapes, Base64 symbols/mixed+digit, hex escapes)
          const hasPercent = /%[0-9a-fA-F]{2}/.test(rawVal);
          const hasB64Hint =
            rawVal.includes('+') ||
            rawVal.includes('/') ||
            rawVal.includes('=') ||
            (/[a-z]/.test(rawVal) && /[A-Z]/.test(rawVal) && /\d/.test(rawVal));
          const hasHexEsc = (rawVal.match(/\\x[0-9a-fA-F]{2}/g)?.length ?? 0) >= 2;
          const hasJndi = /\$\{jndi:/i.test(rawVal);

          if (!hasPercent && !hasB64Hint && !hasHexEsc && !hasJndi) continue;
          // Skip short pure hex tokens (e.g. session IDs/MD5) unless they are actually hex-escaped
          if (/^[0-9a-fA-F]+$/.test(rawVal) && !hasHexEsc) continue;

          const probe = analyzePayload(rawVal, {
            sourceLabel: `Line ${lineNo} · Query param "${paramName}"`,
            lineNumber: lineNo,
          });
          // Guard against URL-only decoding of harmless words or random password/nonce strings
          const hasSubstantiveOutput =
            probe.findings.length > 0 ||
            probe.iocs.length > 0 ||
            (probe.wasTransformed &&
              probe.encodingChain.some((m) => !m.startsWith('URL / Percent')) &&
              printableRatio(probe.finalOutput) >= 0.88 &&
              /[A-Za-z]{3,}/.test(probe.finalOutput));
          const hasMultiUrlAttack =
            (rawVal.match(/%[0-9a-fA-F]{2}/g)?.length ?? 0) >= 2 &&
            (probe.findings.length > 0 ||
              /(?:union|select|script|etc\/passwd|\.\.\/|jndi|powershell|curl|wget|<\?php)/i.test(
                probe.finalOutput
              ));

          if (hasSubstantiveOutput || hasMultiUrlAttack) {
            const dedupKey = `${lineNo}::${probe.finalSha256}`;
            if (!seenKeys.has(dedupKey) && results.length < MAX_AUTO_RESULTS) {
              seenKeys.add(dedupKey);
              results.push(probe);
              extractedAnyQueryParamPayload = true;
            }
          }
        }
      }

      // If no individual query param was decoded, still check full encoded HTTP request path (e.g. path traversal/SQLi)
      if (
        !extractedAnyQueryParamPayload &&
        (reqTarget.match(/%[0-9a-fA-F]{2}/g)?.length ?? 0) >= 2
      ) {
        candidates.push({ label: `Line ${lineNo} · Encoded HTTP Request`, text: reqTarget });
      }
    }

    // 4. Hex escape sequence clusters
    if ((line.match(/\\x[0-9a-fA-F]{2}/g)?.length ?? 0) >= 4) {
      candidates.push({ label: `Line ${lineNo} · Hex Escape Payload`, text: line });
    }

    // 5. String.fromCharCode / chr() arrays
    if (/String\.fromCharCode\s*\(|(?:chr\s*\(\d+\).*){4,}|(?:\[char\]\d+.*){4,}/i.test(line)) {
      candidates.push({ label: `Line ${lineNo} · Char-Code Obfuscation`, text: line });
    }

    // 6. JNDI / Log4Shell expressions
    for (const jndiMatch of line.matchAll(/\$\{jndi:[^}]+\}/gi)) {
      candidates.push({ label: `Line ${lineNo} · JNDI Expression`, text: jndiMatch[0] });
    }

    // 7. Standalone or non-query Base64 tokens (>= 12 chars) — scan ALL distinct tokens so
    //    JSON/Syslog/freeform lines with multiple embedded payloads don't stop at the first one
    if (!extractedAnyQueryParamPayload) {
      const b64Tokens = line.match(/[A-Za-z0-9+/=_-]{12,}={0,2}/g) ?? [];
      const seenTokens = new Set<string>();
      for (const tok of b64Tokens) {
        if (seenTokens.has(tok)) continue;
        seenTokens.add(tok);
        if (/^[0-9a-fA-F]+$/.test(tok)) continue;
        if (
          /^(https?|ftp|www|Mozilla|Chrome|Safari|Firefox|Windows|Linux|AppleWebKit|GET|POST|PUT|DELETE|HEAD|HTTP)/i.test(
            tok
          )
        ) {
          continue;
        }
        const strongB64 =
          tok.includes('+') ||
          tok.includes('/') ||
          tok.includes('=') ||
          (/[a-z]/.test(tok) && /[A-Z]/.test(tok) && /\d/.test(tok));
        if (!strongB64) continue;

        const probe = analyzePayload(tok, {
          sourceLabel: `Line ${lineNo} · Base64 Payload`,
          lineNumber: lineNo,
        });
        if (
          probe.wasTransformed &&
          (probe.findings.length > 0 ||
            probe.iocs.length > 0 ||
            (printableRatio(probe.finalOutput) >= 0.9 && /[A-Za-z]{4,}/.test(probe.finalOutput)))
        ) {
          const dedupKey = `${lineNo}::${probe.finalSha256}`;
          if (!seenKeys.has(dedupKey) && results.length < MAX_AUTO_RESULTS) {
            seenKeys.add(dedupKey);
            results.push(probe);
          }
        }
      }
    }

    for (const c of candidates) {
      pushCandidate(c.label, c.text, lineNo);
    }
  });

  return results;
}
