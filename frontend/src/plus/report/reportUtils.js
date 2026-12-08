/**
 * Helpers and safe fallback channel directory for Report Fraud UI.
 */

export const FALLBACK_CHANNELS_DATA = {
  defaultCountry: 'IN',
  countries: {
    IN: {
      code: 'IN',
      name: 'India',
      officialAddressNote:
        'Always check the address bar shows the official .gov.in domain before entering any details.',
      channels: [
        {
          id: 'cybercrime-portal',
          name: 'National Cyber Crime Reporting Portal',
          shortName: 'File a complaint at cybercrime.gov.in',
          type: 'url',
          url: 'https://cybercrime.gov.in',
          domain: 'cybercrime.gov.in',
          whoItIsFor: 'Victims of financial fraud, credential theft, or cybercrime complaints',
          description:
            'Official Government of India portal to file formal cybercrime and online financial fraud complaints (see the official site for timings).',
          lastVerified: '2026-12-06',
        },
        {
          id: 'helpline-1930',
          name: 'National Cyber Crime Helpline',
          shortName: 'Call 1930 now',
          type: 'phone',
          phone: '1930',
          domain: '1930 • cybercrime.gov.in',
          whoItIsFor: 'Victims where financial fraud has already occurred (call immediately to flag transactions)',
          description:
            'Official national cyber fraud helpline for immediate financial loss reporting (see the official site for timings).',
          lastVerified: '2026-12-06',
        },
        {
          id: 'sanchar-saathi-chakshu',
          name: 'Sanchar Saathi, Chakshu',
          shortName: 'Report to Sanchar Saathi',
          type: 'url',
          url: 'https://sancharsaathi.gov.in/sfc',
          domain: 'sancharsaathi.gov.in',
          whoItIsFor: 'Anyone reporting suspected fraud calls, SMS, or WhatsApp messages',
          description:
            'Department of Telecommunications Chakshu facility to report suspected fraud calls, SMS, and WhatsApp lures (see the official site for timings).',
          lastVerified: '2026-12-06',
        },
        {
          id: 'sanchar-saathi-home',
          name: 'Sanchar Saathi Portal Home',
          shortName: 'Open Sanchar Saathi Portal',
          type: 'url',
          url: 'https://sancharsaathi.gov.in',
          domain: 'sancharsaathi.gov.in',
          whoItIsFor: 'Citizens verifying telecom services and cyber safety tools',
          description:
            'Official Department of Telecommunications citizen portal home page (see the official site for timings).',
          lastVerified: '2026-12-06',
        },
      ],
    },
  },
};

export function escapeHtmlChars(text) {
  if (text === null || text === undefined) return '';
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function isReportableThreat(result) {
  if (!result || typeof result !== 'object') return false;
  if (result.label === 1 || result.predicted_label === 1) return true;
  const level = String(result.risk_level || '').toUpperCase();
  if (level === 'HIGH' || level === 'HIGH RISK') return true;
  const verdict = String(result.verdict || result.message_risk_verdict || '').toLowerCase();
  if (verdict.includes('phishing') || verdict.includes('critical') || verdict.includes('smishing')) {
    return true;
  }
  return false;
}

export function formatEvidenceSummary(scan) {
  if (!scan || typeof scan !== 'object') {
    return 'No scan selected. Scan a URL or message, or select an item from Scan History.';
  }

  const rawInput = scan.url || scan.message_text || '';
  const verdict = scan.verdict || scan.message_risk_verdict || '';
  const score =
    scan.risk_score !== undefined && scan.risk_score !== null
      ? scan.risk_score
      : scan.composite_risk_score;
  const riskLevel = scan.risk_level || '';
  const scanTime = scan.timestamp || scan.created_at || '';

  const indicators = [];
  if (Array.isArray(scan.indicators)) {
    for (const ind of scan.indicators.slice(0, 5)) {
      const label = typeof ind === 'object' && ind ? ind.title || ind.description || ind.id : String(ind || '');
      if (label) indicators.push(escapeHtmlChars(label));
    }
  } else if (Array.isArray(scan.detected_keywords)) {
    for (const kw of scan.detected_keywords.slice(0, 5)) {
      if (kw) indicators.push(escapeHtmlChars(String(kw)));
    }
  } else if (Array.isArray(scan.linguistic_cues)) {
    for (const cue of scan.linguistic_cues.slice(0, 5)) {
      if (cue?.term) indicators.push(escapeHtmlChars(`${cue.category || 'Trigger'}: ${cue.term}`));
    }
  }

  const lines = ['PhishShield Scan Evidence Summary'];
  if (rawInput) lines.push(`Scanned Input: ${escapeHtmlChars(rawInput)}`);
  if (verdict) lines.push(`Verdict: ${escapeHtmlChars(verdict)}`);
  if (score !== undefined && score !== null) {
    lines.push(
      `Risk Score: ${Math.round(Number(score))}/100${riskLevel ? ` (${escapeHtmlChars(riskLevel)})` : ''}`
    );
  }
  if (indicators.length > 0) {
    lines.push(`Top Indicators: ${indicators.join('; ')}`);
  }
  if (scanTime) {
    lines.push(`Scan Time: ${escapeHtmlChars(scanTime)}`);
  }

  return lines.join('\n');
}
