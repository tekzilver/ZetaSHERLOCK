import { ZETASHERLOCK_GITHUB_URL } from '../data/openSourceData';
import type { AnalysisResult, PayloadAnalysisResult } from '../types/forensics';
import {
  downloadBlob,
  formatArtifactType,
  formatTimestamp,
  getAttribution,
} from './formatters';

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const Z_LOGO_SVG_INLINE = `<svg width="40" height="40" viewBox="0 0 48 48" fill="none" xmlns="http://www.w3.org/2000/svg" style="display:block;border-radius:8px;">
  <rect width="48" height="48" rx="10" fill="#0F172A"/>
  <path d="M12.5 13.5H35.5L12.5 34.5H35.5" stroke="#FFFFFF" stroke-width="3.6" stroke-linecap="round" stroke-linejoin="round"/>
  <circle cx="24" cy="24" r="7.2" fill="#0F172A" stroke="#38BDF8" stroke-width="2"/>
  <path d="M29.2 29.2L32.8 32.8" stroke="#38BDF8" stroke-width="2" stroke-linecap="round"/>
  <circle cx="24" cy="24" r="2" fill="#FFFFFF"/>
  <circle cx="12.5" cy="13.5" r="2.9" fill="#38BDF8"/>
  <circle cx="35.5" cy="34.5" r="2.9" fill="#38BDF8"/>
</svg>`;

export interface BrandedEmailContent {
  subject: string;
  plainBody: string;
  htmlBody: string;
  emlFilename: string;
}

export function buildInvestigationEmail(params: {
  analysis: AnalysisResult;
  caseRef: string;
  caseTitle: string;
  analystName?: string;
  organization?: string;
  notes?: string;
}): BrandedEmailContent {
  const { analysis, caseRef, caseTitle, analystName, organization, notes } = params;
  const attr = getAttribution().plain;
  const ts = formatTimestamp(analysis.createdAt);
  const subject = `[ZetaSHERLOCK] ${caseRef} — ${caseTitle}`;

  const strongRels = analysis.relationships.filter(
    (r) => r.strength === 'exact' || r.strength === 'strong' || r.strength === 'moderate'
  );

  const plainLines = [
    '============================================================',
    '  [Z] ZetaSHERLOCK — Forensic Investigation Report',
    '  Powered by Tekzilver · Zero-API Offline Analysis',
    '============================================================',
    '',
    `Case Ref:     ${caseRef}`,
    `Title:        ${caseTitle}`,
    `Generated:    ${ts}`,
    analystName ? `Analyst:      ${analystName}${organization ? ` (${organization})` : ''}` : '',
    notes ? `Notes:        ${notes}` : '',
    '',
    `SUMMARY`,
    `-------`,
    `Input lines: ${analysis.totalLines}`,
    `Unique artifacts: ${analysis.artifacts.length}`,
    `Correlated pairs: ${strongRels.length} of ${analysis.relationships.length}`,
    `Subnet clusters: ${analysis.subnetClusters.length}`,
    `Decoded payloads: ${analysis.decodedPayloads.length}`,
    '',
    'EXTRACTED ARTIFACTS (TOP 25)',
    '----------------------------',
    ...analysis.artifacts
      .slice(0, 25)
      .map((a) => {
        const tag =
          a.origin === 'decoded_payload'
            ? ' [from payload]'
            : a.origin === 'http_request'
              ? ' [HTTP request]'
              : '';
        return `- [${formatArtifactType(a.type)}]${tag} ${a.url?.defanged ?? a.value} (${a.summary})`;
      }),
    '',
    analysis.decodedPayloads.length > 0 ? 'DECODED PAYLOAD FINDINGS' : '',
    analysis.decodedPayloads.length > 0 ? '------------------------' : '',
    ...analysis.decodedPayloads
      .slice(0, 8)
      .map(
        (pl) =>
          `- [${pl.riskLevel}] ${pl.primaryObjective} (${pl.detectedLanguage}; ${
            pl.encodingChain.join(' -> ') || 'static'
          }) — ${pl.intentNarrative}`
      ),
    '',
    strongRels.length > 0 ? 'KEY RELATIONSHIPS' : '',
    strongRels.length > 0 ? '-----------------' : '',
    ...strongRels
      .slice(0, 12)
      .map((r) => `- ${r.verdictTitle}: ${r.sourceValue} <-> ${r.targetValue} [${r.strength}]`),
    '',
    'ATTRIBUTION & LICENSE (MIT)',
    '---------------------------',
    attr,
    '',
    'Powered by Tekzilver — ' + ZETASHERLOCK_GITHUB_URL,
  ].filter((l) => l !== '');

  const plainBody = plainLines.join('\n');

  const artifactsRowsHtml = analysis.artifacts
    .slice(0, 30)
    .map((a) => {
      const originBadge =
        a.origin === 'decoded_payload'
          ? ' <span style="color:#b91c1c;font-size:10px;">(from payload)</span>'
          : a.origin === 'http_request'
            ? ' <span style="color:#4338ca;font-size:10px;">(HTTP request)</span>'
            : '';
      return `<tr>
          <td style="padding:8px 10px;border-bottom:1px solid #e2e8f0;color:#475569;font-size:12px;white-space:nowrap;">${escapeHtml(formatArtifactType(a.type))}</td>
          <td style="padding:8px 10px;border-bottom:1px solid #e2e8f0;font-family:monospace;font-size:12px;color:#0f172a;word-break:break-all;">${escapeHtml(a.url?.defanged ?? a.value)}${originBadge}</td>
          <td style="padding:8px 10px;border-bottom:1px solid #e2e8f0;font-size:12px;color:#334155;">${escapeHtml(a.summary)}</td>
        </tr>`;
    })
    .join('');

  const relsHtml = strongRels
    .slice(0, 15)
    .map(
      (r) =>
        `<div style="padding:10px 12px;border:1px solid #e2e8f0;border-radius:6px;margin-bottom:8px;">
          <div style="font-size:13px;font-weight:600;color:#0f172a;">${escapeHtml(r.verdictTitle)}</div>
          <div style="font-family:monospace;font-size:11px;color:#475569;margin-top:2px;">${escapeHtml(r.sourceValue)} &harr; ${escapeHtml(r.targetValue)}</div>
          <div style="font-size:11px;color:#64748b;margin-top:4px;">Caveat: ${escapeHtml(r.caveatsAgainstRelation[0] ?? '')}</div>
        </div>`
    )
    .join('');

  const htmlBody = `<!doctype html>
<html>
<body style="margin:0;padding:24px;background:#f8fafc;font-family:Arial,Helvetica,sans-serif;color:#0f172a;">
  <div style="max-width:680px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:10px;overflow:hidden;">
    <div style="background:#0f172a;padding:20px 24px;color:#ffffff;">
      <table width="100%" cellpadding="0" cellspacing="0">
        <tr>
          <td width="52" valign="middle">${Z_LOGO_SVG_INLINE}</td>
          <td valign="middle">
            <div style="font-size:18px;font-weight:700;letter-spacing:-0.01em;">ZetaSHERLOCK</div>
            <div style="font-size:12px;color:#cbd5e1;">Forensic Investigation Report &middot; Powered by Tekzilver</div>
          </td>
          <td align="right" valign="middle" style="font-family:monospace;font-size:11px;color:#38bdf8;">${escapeHtml(caseRef)}</td>
        </tr>
      </table>
    </div>
    <div style="padding:24px;">
      <h2 style="margin:0 0 6px;font-size:18px;color:#0f172a;">${escapeHtml(caseTitle)}</h2>
      <p style="margin:0 0 18px;font-size:12px;color:#64748b;">
        Generated ${escapeHtml(ts)}${analystName ? ` &middot; Analyst: ${escapeHtml(analystName)}` : ''}${organization ? ` (${escapeHtml(organization)})` : ''}
      </p>
      ${notes ? `<div style="padding:10px 12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;font-size:12px;margin-bottom:18px;"><strong>Notes:</strong> ${escapeHtml(notes)}</div>` : ''}
      <h3 style="font-size:13px;text-transform:uppercase;letter-spacing:0.04em;color:#334155;border-bottom:1px solid #e2e8f0;padding-bottom:6px;">Extracted Artifacts (${analysis.artifacts.length})</h3>
      <table width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;margin-bottom:20px;">
        ${artifactsRowsHtml}
      </table>
      ${relsHtml ? `<h3 style="font-size:13px;text-transform:uppercase;letter-spacing:0.04em;color:#334155;border-bottom:1px solid #e2e8f0;padding-bottom:6px;">Key Relationships</h3>${relsHtml}` : ''}
      <div style="margin-top:24px;padding-top:16px;border-top:2px solid #0f172a;font-size:11px;color:#475569;">
        <strong style="color:#0f172a;">MIT License &amp; Attribution:</strong><br/>
        ${escapeHtml(attr)}<br/>
        <span style="display:inline-block;margin-top:6px;font-weight:700;color:#0f172a;">Powered by Tekzilver</span> &middot; <a href="${ZETASHERLOCK_GITHUB_URL}" style="color:#0284c7;text-decoration:none;">${escapeHtml(ZETASHERLOCK_GITHUB_URL)}</a>
      </div>
    </div>
  </div>
</body>
</html>`;

  return {
    subject,
    plainBody,
    htmlBody,
    emlFilename: `ZetaSHERLOCK-${caseRef}.eml`,
  };
}

export function buildPayloadEmail(params: {
  result: PayloadAnalysisResult;
  caseRef: string;
  analystName?: string;
  organization?: string;
}): BrandedEmailContent {
  const { result, caseRef, analystName, organization } = params;
  const attr = getAttribution().plain;
  const ts = formatTimestamp(result.analyzedAt);
  const subject = `[ZetaSHERLOCK] Payload Analysis ${caseRef} — ${result.primaryObjective}`;

  const plainBody = [
    '============================================================',
    '  [Z] ZetaSHERLOCK — Static Payload Forensic Report',
    '  Powered by Tekzilver · Zero-Execution Offline Analysis',
    '============================================================',
    '',
    `Case Ref:     ${caseRef}`,
    `Analyzed:     ${ts}`,
    analystName ? `Examiner:     ${analystName}${organization ? ` (${organization})` : ''}` : '',
    `Risk Level:   ${result.riskLevel}`,
    `Structure:    ${result.detectedLanguage}`,
    `Objective:    ${result.primaryObjective}`,
    '',
    'INTENT SUMMARY',
    '--------------',
    result.intentNarrative,
    '',
    'PROBABLE SCRIPT STEPS',
    '---------------------',
    ...result.probableSteps.map((s, i) => `${i + 1}. ${s}`),
    '',
    'CHAIN-OF-CUSTODY HASHES (SHA-256)',
    '---------------------------------',
    `Raw SHA-256:     ${result.rawSha256}`,
    `Decoded SHA-256: ${result.finalSha256}`,
    `Encoding Chain:  ${result.encodingChain.join(' -> ') || 'Literal text'}`,
    '',
    'ARTIFACTS TO INVESTIGATE (DEFANGED)',
    '-----------------------------------',
    ...(result.iocs.length > 0
      ? result.iocs.map((i) => `- [${i.type}] ${i.defanged} — ${i.whyInvestigate}`)
      : ['- None detected']),
    '',
    'DECODED OUTPUT (INERT TEXT)',
    '---------------------------',
    result.finalOutput.slice(0, 1200),
    '',
    'HANDLING STATEMENT: Static analysis only. No scripts were executed.',
    '',
    'ATTRIBUTION & LICENSE (MIT)',
    '---------------------------',
    attr,
    '',
    'Powered by Tekzilver — ' + ZETASHERLOCK_GITHUB_URL,
  ]
    .filter((l) => l !== '')
    .join('\n');

  const iocRowsHtml = result.iocs
    .map(
      (i) =>
        `<tr>
          <td style="padding:7px 10px;border-bottom:1px solid #e2e8f0;font-size:12px;color:#475569;white-space:nowrap;">${escapeHtml(i.type)}</td>
          <td style="padding:7px 10px;border-bottom:1px solid #e2e8f0;font-family:monospace;font-size:11.5px;color:#0f172a;word-break:break-all;">${escapeHtml(i.defanged)}</td>
          <td style="padding:7px 10px;border-bottom:1px solid #e2e8f0;font-size:11.5px;color:#334155;">${escapeHtml(i.context ? `${i.context} — ` : '')}${escapeHtml(i.whyInvestigate)}</td>
        </tr>`
    )
    .join('');

  const htmlBody = `<!doctype html>
<html>
<body style="margin:0;padding:24px;background:#f8fafc;font-family:Arial,Helvetica,sans-serif;color:#0f172a;">
  <div style="max-width:680px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:10px;overflow:hidden;">
    <div style="background:#0f172a;padding:20px 24px;color:#ffffff;">
      <table width="100%" cellpadding="0" cellspacing="0">
        <tr>
          <td width="52" valign="middle">${Z_LOGO_SVG_INLINE}</td>
          <td valign="middle">
            <div style="font-size:18px;font-weight:700;">ZetaSHERLOCK</div>
            <div style="font-size:12px;color:#cbd5e1;">Static Payload Forensic Report &middot; Powered by Tekzilver</div>
          </td>
          <td align="right" valign="middle" style="font-family:monospace;font-size:11px;color:#38bdf8;">${escapeHtml(caseRef)}</td>
        </tr>
      </table>
    </div>
    <div style="padding:24px;">
      <div style="font-size:11px;color:#64748b;margin-bottom:4px;">Risk: <strong>${escapeHtml(result.riskLevel)}</strong> &middot; ${escapeHtml(result.detectedLanguage)} &middot; ${escapeHtml(ts)}</div>
      <h2 style="margin:0 0 8px;font-size:18px;color:#0f172a;">${escapeHtml(result.primaryObjective)}</h2>
      <p style="margin:0 0 16px;font-size:13px;line-height:1.5;color:#334155;">${escapeHtml(result.intentNarrative)}</p>
      <div style="padding:12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;font-family:monospace;font-size:11px;margin-bottom:18px;word-break:break-all;">
        <div><strong>Raw SHA-256:</strong> ${escapeHtml(result.rawSha256)}</div>
        <div style="margin-top:4px;"><strong>Decoded SHA-256:</strong> ${escapeHtml(result.finalSha256)}</div>
        <div style="margin-top:4px;"><strong>Layers:</strong> ${escapeHtml(result.encodingChain.join(' -> ') || 'Literal')}</div>
      </div>
      <h3 style="font-size:13px;text-transform:uppercase;color:#334155;border-bottom:1px solid #e2e8f0;padding-bottom:6px;">Decoded Output (Inert Text)</h3>
      <pre style="padding:12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;font-family:monospace;font-size:11px;white-space:pre-wrap;word-break:break-all;">${escapeHtml(result.finalOutput.slice(0, 2000))}</pre>
      ${iocRowsHtml ? `<h3 style="font-size:13px;text-transform:uppercase;color:#334155;border-bottom:1px solid #e2e8f0;padding-bottom:6px;margin-top:20px;">Artifacts to Investigate (${result.iocs.length})</h3><table width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;">${iocRowsHtml}</table>` : ''}
      <div style="margin-top:24px;padding-top:16px;border-top:2px solid #0f172a;font-size:11px;color:#475569;">
        <strong>Handling Attestation:</strong> Examined statically in-browser. No scripts executed, no external requests made.<br/>
        <strong style="color:#0f172a;display:inline-block;margin-top:8px;">MIT License &amp; Attribution:</strong> ${escapeHtml(attr)}<br/>
        <span style="display:inline-block;margin-top:6px;font-weight:700;color:#0f172a;">Powered by Tekzilver</span> &middot; <a href="${ZETASHERLOCK_GITHUB_URL}" style="color:#0284c7;text-decoration:none;">${escapeHtml(ZETASHERLOCK_GITHUB_URL)}</a>
      </div>
    </div>
  </div>
</body>
</html>`;

  return {
    subject,
    plainBody,
    htmlBody,
    emlFilename: `ZetaSHERLOCK-payload-${caseRef}.eml`,
  };
}

/**
 * Generates an RFC 822 `.eml` draft file (X-Unsent: 1) containing both plain-text
 * and Z-branded HTML MIME parts so users can double-click to send from Outlook,
 * Thunderbird, or Apple Mail with zero third-party relay servers.
 */
export function downloadBrandedEML(content: BrandedEmailContent, recipientEmail: string) {
  const boundary = `----=_ZetaSHERLOCK_${Date.now()}`;
  const toLine = recipientEmail.trim() ? `To: ${recipientEmail.trim()}\r\n` : '';
  const eml = [
    `X-Unsent: 1`,
    `${toLine}Subject: ${content.subject}`,
    `MIME-Version: 1.0`,
    `Content-Type: multipart/alternative; boundary="${boundary}"`,
    ``,
    `--${boundary}`,
    `Content-Type: text/plain; charset="utf-8"`,
    `Content-Transfer-Encoding: 8bit`,
    ``,
    content.plainBody,
    ``,
    `--${boundary}`,
    `Content-Type: text/html; charset="utf-8"`,
    `Content-Transfer-Encoding: 8bit`,
    ``,
    content.htmlBody,
    ``,
    `--${boundary}--`,
  ].join('\r\n');

  downloadBlob(eml, content.emlFilename, 'message/rfc822');
}

export function buildMailtoHref(content: BrandedEmailContent, recipientEmail: string): string {
  // Keep URL under safe mailto length limits (~1800 chars)
  const trimmedBody =
    content.plainBody.length > 1500
      ? `${content.plainBody.slice(0, 1400)}\n\n[...truncated for mailto limit — attach the PDF or .eml draft for full report]\n\nPowered by Tekzilver`
      : content.plainBody;
  return `mailto:${encodeURIComponent(recipientEmail.trim())}?subject=${encodeURIComponent(
    content.subject
  )}&body=${encodeURIComponent(trimmedBody)}`;
}

export function buildGmailComposeHref(content: BrandedEmailContent, recipientEmail: string): string {
  const trimmedBody =
    content.plainBody.length > 1500
      ? `${content.plainBody.slice(0, 1400)}\n\n[...truncated for URL limit — use "Copy Z-Branded HTML" and paste for the full styled report]\n\nPowered by Tekzilver`
      : content.plainBody;
  return `https://mail.google.com/mail/?view=cm&fs=1&to=${encodeURIComponent(
    recipientEmail.trim()
  )}&su=${encodeURIComponent(content.subject)}&body=${encodeURIComponent(trimmedBody)}`;
}

export async function copyRichBrandedEmail(content: BrandedEmailContent): Promise<boolean> {
  try {
    if (typeof ClipboardItem !== 'undefined' && navigator.clipboard?.write) {
      const item = new ClipboardItem({
        'text/html': new Blob([content.htmlBody], { type: 'text/html' }),
        'text/plain': new Blob([content.plainBody], { type: 'text/plain' }),
      });
      await navigator.clipboard.write([item]);
      return true;
    }
  } catch {
    // Fallback below
  }
  try {
    await navigator.clipboard?.writeText(content.plainBody);
    return true;
  } catch {
    return false;
  }
}
