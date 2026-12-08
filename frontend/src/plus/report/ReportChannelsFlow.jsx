import React, { useState, useMemo } from 'react';
import {
  PhoneCall, ExternalLink, ShieldAlert, MessageSquareOff, CheckCircle2,
  Copy, Check, Globe, AlertCircle
} from 'lucide-react';
import { formatEvidenceSummary, FALLBACK_CHANNELS_DATA } from './reportUtils';

function OfficialLinkButton({ channel, variant = 'primary' }) {
  if (!channel) return null;

  if (channel.type === 'phone') {
    return (
      <a
        href={`tel:${channel.phone}`}
        className="flex flex-col items-start justify-center w-full sm:w-auto min-h-[56px] px-5 py-3 rounded-xl bg-rose-700 hover:bg-rose-600 text-white shadow-md transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-rose-500 focus-visible:ring-offset-2 dark:focus-visible:ring-offset-slate-900"
      >
        <span className="inline-flex items-center space-x-2 text-sm font-extrabold">
          <PhoneCall className="w-4 h-4 shrink-0" />
          <span>{channel.shortName || `Call ${channel.phone} now`}</span>
        </span>
        <span className="text-[11px] text-rose-100 mt-0.5">
          {channel.domain} • see the official site for timings
        </span>
      </a>
    );
  }

  const baseClass =
    variant === 'danger'
      ? 'bg-rose-800 hover:bg-rose-700 text-white border border-rose-500/40'
      : variant === 'primary'
      ? 'bg-blue-600 hover:bg-blue-500 text-white shadow-sm'
      : 'bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700';

  const subColor =
    variant === 'secondary' ? 'text-slate-600 dark:text-slate-400' : 'text-blue-100';

  return (
    <a
      href={channel.url}
      target="_blank"
      rel="noopener noreferrer"
      className={`flex flex-col items-start justify-center w-full sm:w-auto min-h-[56px] px-5 py-3 rounded-xl transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:ring-offset-2 dark:focus-visible:ring-offset-slate-900 ${baseClass}`}
    >
      <span className="inline-flex items-center space-x-2 text-sm font-extrabold">
        <span>{channel.shortName || channel.name}</span>
        <ExternalLink className="w-4 h-4 shrink-0" aria-label="Opens official site" />
      </span>
      <span className={`text-[11px] mt-0.5 font-mono ${subColor}`}>
        Opens official site • {channel.domain}
      </span>
    </a>
  );
}

export default function ReportChannelsFlow({
  channelsData = FALLBACK_CHANNELS_DATA,
  selectedScan = null,
  scanChoices = [],
  onSelectScanId = null,
  historyLoading = false,
  historyError = '',
  compact = false,
}) {
  const countriesMap = channelsData?.countries || FALLBACK_CHANNELS_DATA.countries;
  const defaultCode = channelsData?.defaultCountry || 'IN';

  const [countryCode, setCountryCode] = useState(defaultCode);
  const [selectedPath, setSelectedPath] = useState(null); // 'received_only' | 'lost_money_or_data'
  const [copied, setCopied] = useState(false);

  const countryInfo = countriesMap[countryCode] || { code: countryCode, name: countryCode, channels: [] };
  const channels = countryInfo.channels || [];

  const chakshu = channels.find((c) => c.id === 'sanchar-saathi-chakshu');
  const sancharHome = channels.find((c) => c.id === 'sanchar-saathi-home');
  const helpline1930 = channels.find((c) => c.id === 'helpline-1930');
  const cyberPortal = channels.find((c) => c.id === 'cybercrime-portal');

  const evidenceText = useMemo(() => formatEvidenceSummary(selectedScan), [selectedScan]);

  const handleCopy = async () => {
    try {
      if (navigator?.clipboard?.writeText) {
        await navigator.clipboard.writeText(evidenceText);
      } else {
        const ta = document.createElement('textarea');
        ta.value = evidenceText;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
      }
      setCopied(true);
      setTimeout(() => setCopied(false), 2500);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Country Selector */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
        <div className="flex items-center space-x-2 text-xs font-bold text-slate-700 dark:text-slate-300">
          <Globe className="w-4 h-4 text-blue-600 dark:text-blue-400" />
          <label htmlFor={compact ? 'country-select-modal' : 'country-select-page'}>
            Reporting Region / Country:
          </label>
        </div>
        <select
          id={compact ? 'country-select-modal' : 'country-select-page'}
          value={countryCode}
          onChange={(e) => setCountryCode(e.target.value)}
          className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-semibold text-slate-900 dark:text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
        >
          {Object.values(countriesMap).map((c) => (
            <option key={c.code} value={c.code}>
              {c.name} ({c.code})
            </option>
          ))}
        </select>
      </div>

      {/* Empty Country Fallback */}
      {channels.length === 0 ? (
        <div className="p-5 rounded-2xl bg-amber-500/10 border border-amber-500/30 text-amber-800 dark:text-amber-200 text-sm flex items-start space-x-3">
          <AlertCircle className="w-5 h-5 shrink-0 mt-0.5" />
          <div>
            <p className="font-bold">No official channels configured yet for {countryInfo.name}.</p>
            <p className="text-xs mt-1">
              Add official government reporting URLs for &ldquo;{countryInfo.code}&rdquo; in{' '}
              <code className="font-mono">plus/data/report_channels.json</code>, or contact your national CERT / local cybercrime authority directly.
            </p>
          </div>
        </div>
      ) : (
        <>
          {/* Guided First Question */}
          <div className="space-y-3">
            <h2 className="text-sm sm:text-base font-extrabold text-slate-900 dark:text-white">
              What happened? Choose the option that fits your situation:
            </h2>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() => setSelectedPath('received_only')}
                aria-pressed={selectedPath === 'received_only'}
                className={`min-h-[68px] p-4 rounded-2xl border text-left transition flex items-start space-x-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 ${
                  selectedPath === 'received_only'
                    ? 'bg-blue-600 text-white border-blue-600 shadow-md'
                    : 'bg-slate-50 dark:bg-slate-900/70 text-slate-900 dark:text-slate-100 border-slate-300 dark:border-slate-700 hover:border-blue-500/60'
                }`}
              >
                <MessageSquareOff className="w-5 h-5 shrink-0 mt-0.5" />
                <div>
                  <div className="text-sm font-bold">
                    I only received it / I haven&apos;t lost anything
                  </div>
                  <div
                    className={`text-xs mt-0.5 ${
                      selectedPath === 'received_only'
                        ? 'text-blue-100'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    Report suspicious SMS, calls, WhatsApp lures, or links proactively
                  </div>
                </div>
              </button>

              <button
                type="button"
                onClick={() => setSelectedPath('lost_money_or_data')}
                aria-pressed={selectedPath === 'lost_money_or_data'}
                className={`min-h-[68px] p-4 rounded-2xl border text-left transition flex items-start space-x-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-rose-500 ${
                  selectedPath === 'lost_money_or_data'
                    ? 'bg-rose-700 text-white border-rose-700 shadow-md'
                    : 'bg-slate-50 dark:bg-slate-900/70 text-slate-900 dark:text-slate-100 border-slate-300 dark:border-slate-700 hover:border-rose-500/60'
                }`}
              >
                <ShieldAlert className="w-5 h-5 shrink-0 mt-0.5" />
                <div>
                  <div className="text-sm font-bold">
                    I lost money or shared details (OTP, password, card, Aadhaar)
                  </div>
                  <div
                    className={`text-xs mt-0.5 ${
                      selectedPath === 'lost_money_or_data'
                        ? 'text-rose-100'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    Urgent financial freeze &amp; formal cybercrime complaint guidance
                  </div>
                </div>
              </button>
            </div>
          </div>

          {/* Path A: Received only / nothing lost */}
          {selectedPath === 'received_only' && (
            <div className="p-5 rounded-2xl bg-blue-500/10 border border-blue-500/30 space-y-4">
              <div>
                <h3 className="text-sm font-extrabold text-slate-900 dark:text-white">
                  Recommended Official Action: Report Suspected Communication
                </h3>
                <p className="text-xs text-slate-600 dark:text-slate-300 mt-1">
                  {chakshu?.description}
                </p>
              </div>

              <div className="flex flex-wrap gap-3">
                <OfficialLinkButton channel={chakshu} variant="primary" />
                <OfficialLinkButton channel={sancharHome} variant="secondary" />
              </div>

              <div>
                <h4 className="text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-slate-300 mb-2">
                  Preventive Safety Steps
                </h4>
                <ul className="space-y-1.5 text-xs text-slate-700 dark:text-slate-300">
                  <li className="flex items-center space-x-2">
                    <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                    <span>Don&apos;t click the link or download any attachments.</span>
                  </li>
                  <li className="flex items-center space-x-2">
                    <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                    <span>Don&apos;t reply to the message or call numbers shown inside it.</span>
                  </li>
                  <li className="flex items-center space-x-2">
                    <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                    <span>Block the sender on SMS, WhatsApp, or email.</span>
                  </li>
                  <li className="flex items-center space-x-2">
                    <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                    <span>Delete the message after reporting or saving an evidence screenshot.</span>
                  </li>
                </ul>
              </div>
            </div>
          )}

          {/* Path B: Lost money or shared details */}
          {selectedPath === 'lost_money_or_data' && (
            <div className="space-y-4">
              {/* Prominent Red Card First */}
              <div className="p-5 rounded-2xl bg-rose-600/15 border-2 border-rose-500/50 space-y-4">
                <div>
                  <span className="inline-block text-[11px] font-extrabold uppercase tracking-wider px-2.5 py-0.5 rounded-full bg-rose-700 text-white">
                    Immediate Financial &amp; Account Action
                  </span>
                  <h3 className="text-base font-extrabold text-slate-900 dark:text-white mt-2">
                    Act Quickly to Protect Your Account and Freeze Funds
                  </h3>
                  <p className="text-xs text-slate-700 dark:text-slate-300 mt-1">
                    {helpline1930?.description}
                  </p>
                </div>

                <div className="flex flex-wrap gap-3">
                  <OfficialLinkButton channel={helpline1930} variant="danger" />
                  <OfficialLinkButton channel={cyberPortal} variant="danger" />
                </div>
              </div>

              {/* Ordered Checklist */}
              <div className="p-5 rounded-2xl bg-slate-50 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800">
                <h4 className="text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-slate-300 mb-3">
                  Ordered Recovery Checklist
                </h4>
                <ol className="list-decimal pl-5 space-y-2 text-xs sm:text-sm text-slate-800 dark:text-slate-200">
                  <li>Contact your bank or UPI provider immediately to block your card or freeze your account.</li>
                  <li>Call <strong>1930</strong> as soon as possible to report unauthorized transactions (see the official site for timings).</li>
                  <li>Note the transaction IDs, UTR reference numbers, amount, and date/time.</li>
                  <li>Take screenshots of SMS/WhatsApp chats, sender numbers, and transaction alerts.</li>
                  <li>Change passwords on banking, email, and UPI-linked accounts from a trusted device.</li>
                  <li>Enable two-factor authentication (2FA) across email and financial apps.</li>
                  <li>Don&apos;t delete evidence until your formal complaint is resolved.</li>
                </ol>
              </div>
            </div>
          )}

          {/* Directory Summary if no path clicked yet */}
          {!selectedPath && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {channels.map((ch) => (
                <div
                  key={ch.id}
                  className="p-4 rounded-2xl bg-slate-50 dark:bg-slate-900/60 border border-slate-200 dark:border-slate-800 flex flex-col justify-between gap-3 text-xs"
                >
                  <div>
                    <div className="font-bold text-slate-900 dark:text-white text-sm">{ch.name}</div>
                    <div className="text-slate-600 dark:text-slate-400 mt-1">{ch.whoItIsFor}</div>
                    <div className="text-[11px] text-slate-500 mt-1">Verified: {ch.lastVerified}</div>
                  </div>
                  <OfficialLinkButton channel={ch} variant="secondary" />
                </div>
              ))}
            </div>
          )}
        </>
      )}

      {/* Copy Evidence Summary Panel */}
      <div className="p-4 sm:p-5 rounded-2xl bg-slate-50 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-extrabold text-slate-900 dark:text-white">
              Copy Evidence Summary
            </h3>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Sanitized plain-text summary of your scanned item only, ready to paste into your complaint.
            </p>
          </div>
          <button
            type="button"
            onClick={handleCopy}
            disabled={!selectedScan}
            className="inline-flex items-center justify-center space-x-1.5 min-h-[40px] px-4 py-2 rounded-xl bg-slate-900 dark:bg-blue-600 hover:bg-slate-800 dark:hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-bold transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 shrink-0"
          >
            {copied ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
            <span>{copied ? 'Copied' : 'Copy Evidence Summary'}</span>
          </button>
        </div>

        {/* Optional Scan Selector on full page */}
        {!compact && typeof onSelectScanId === 'function' && (
          <div className="text-xs">
            {historyLoading ? (
              <span className="text-slate-500">Loading recent scans from history...</span>
            ) : historyError ? (
              <span className="text-amber-700 dark:text-amber-300">{historyError}</span>
            ) : scanChoices.length === 0 ? (
              <span className="text-slate-500">
                No previous scans in history yet — run a URL or SMS scan to populate an evidence summary.
              </span>
            ) : (
              <div className="flex flex-col sm:flex-row sm:items-center gap-2">
                <label htmlFor="evidence-scan-select" className="font-semibold text-slate-700 dark:text-slate-300 shrink-0">
                  Select recent scan:
                </label>
                <select
                  id="evidence-scan-select"
                  value={selectedScan?.id || ''}
                  onChange={(e) => onSelectScanId(e.target.value)}
                  className="flex-1 px-3 py-2 rounded-xl bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 font-mono text-xs text-slate-900 dark:text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
                >
                  {scanChoices.map((s) => (
                    <option key={s.id} value={s.id}>
                      #{s.id} • {s.risk_score}/100 ({s.verdict}) — {String(s.url || '').slice(0, 65)}
                    </option>
                  ))}
                </select>
              </div>
            )}
          </div>
        )}

        <pre className="p-3.5 rounded-xl bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs font-mono text-slate-800 dark:text-slate-200 whitespace-pre-wrap break-words">
          {evidenceText}
        </pre>
      </div>
    </div>
  );
}
