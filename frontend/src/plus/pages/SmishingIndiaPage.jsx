import React, { useState, useEffect } from 'react';
import {
  MessageSquareWarning, Globe2, Loader2, Brain
} from 'lucide-react';
import { plusFetchJson } from '../utils/api';
import PlusErrorBanner from '../components/PlusErrorBanner';

const CATEGORY_LABELS = {
  all: 'All Samples',
  upi_kyc: 'UPI / KYC',
  bank_account_block: 'Bank Block',
  electricity_bill: 'Electricity Bill',
  courier_customs: 'Courier / Customs',
  income_tax_refund: 'Tax Refund',
  job_lottery: 'Job / Lottery',
  fake_otp: 'Fake OTP',
  benign: 'Benign',
};

function HighlightedMessage({ text, phrases }) {
  if (!phrases || phrases.length === 0) {
    return <span className="whitespace-pre-wrap">{text}</span>;
  }
  const parts = [];
  let cursor = 0;
  phrases.forEach((p, idx) => {
    if (p.start > cursor) {
      parts.push(<span key={`plain-${idx}`}>{text.slice(cursor, p.start)}</span>);
    }
    parts.push(
      <mark
        key={`hit-${idx}`}
        title={`${p.category_name} • ${p.tactic} • Principle: ${p.psychological_principle} (${p.language})`}
        className="px-1.5 py-0.5 mx-0.5 rounded-md bg-rose-500/20 text-rose-800 dark:text-rose-200 border border-rose-500/40 font-semibold cursor-help"
      >
        {text.slice(p.start, p.end)}
      </mark>
    );
    cursor = p.end;
  });
  if (cursor < text.length) {
    parts.push(<span key="tail">{text.slice(cursor)}</span>);
  }
  return <div className="whitespace-pre-wrap leading-relaxed text-sm">{parts}</div>;
}

export default function SmishingIndiaPage() {
  const [message, setMessage] = useState('');
  const [samples, setSamples] = useState([]);
  const [catFilter, setCatFilter] = useState('all');
  const [loading, setLoading] = useState(false);
  const [samplesError, setSamplesError] = useState(null);
  const [error, setError] = useState(null);
  const [lastScanned, setLastScanned] = useState('');
  const [result, setResult] = useState(null);

  const loadSamples = async () => {
    setSamplesError(null);
    try {
      const data = await plusFetchJson('/api/plus/smishing-samples');
      setSamples(data.samples || []);
    } catch (err) {
      setSamplesError({ message: err.message || 'Could not load synthetic sample list.', status: err.status ?? null });
    }
  };

  useEffect(() => {
    loadSamples();
  }, []);

  const runScan = async (textToScan = message) => {
    const trimmed = (textToScan || '').trim();
    if (!trimmed) {
      setError({ message: 'Please enter or select an SMS/WhatsApp message to scan.', status: null });
      return;
    }
    setMessage(trimmed);
    setLastScanned(trimmed);
    setLoading(true);
    setError(null);
    try {
      const data = await plusFetchJson('/api/plus/smishing-scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: trimmed }),
      });
      setResult(data);
    } catch (err) {
      setError({ message: err.message || 'Backend error scanning message.', status: err.status ?? null });
      setResult(null);
    } finally {
      setLoading(false);
    }
  };

  const filteredSamples =
    catFilter === 'all' ? samples : samples.filter((s) => s.category === catFilter);

  return (
    <div className="space-y-6">
      {/* Header + Input */}
      <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <span className="inline-flex items-center space-x-1.5 text-xs font-bold uppercase tracking-wider px-2.5 py-1 rounded-full bg-indigo-500/10 text-indigo-600 dark:text-indigo-400 border border-indigo-500/20">
              <Globe2 className="w-3.5 h-3.5" />
              <span>Multilingual Smishing Defense • English • Hindi • Tamil • Hinglish • Tanglish</span>
            </span>
            <h1 className="text-2xl sm:text-3xl font-extrabold text-slate-900 dark:text-white mt-2">
              Indian Smishing &amp; Multilingual Scanner
            </h1>
            <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
              Detects UPI/KYC scams, Indian bank block lures, electricity disconnection threats, India Post/customs traps, ITR refunds, job lotteries, and fake OTP hijacks completely offline.
            </p>
          </div>
          <div className="text-xs font-semibold px-3 py-2 rounded-xl bg-amber-500/10 text-amber-700 dark:text-amber-300 border border-amber-500/25 shrink-0">
            {samples.length} Synthetic Samples Loaded
          </div>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            runScan(message);
          }}
          className="mt-5 space-y-3"
        >
          <textarea
            rows={4}
            value={message}
            onChange={(e) => setMessage(e.target.value)}
            placeholder="Paste SMS or WhatsApp message in English, हिन्दी, தமிழ், Hinglish, or Tanglish..."
            className="w-full p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
          />
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="text-xs text-slate-500 dark:text-slate-400">
              Embedded URLs are automatically routed through the local PhishShield ML URL pipeline.
            </span>
            <button
              type="submit"
              disabled={loading}
              className="inline-flex items-center space-x-2 px-6 py-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 text-white text-sm font-bold shadow-md shadow-indigo-500/25 transition"
            >
              {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <MessageSquareWarning className="w-4 h-4" />}
              <span>{loading ? 'Scanning...' : 'Scan Multilingual Message'}</span>
            </button>
          </div>
        </form>
      </div>

      {/* Error State */}
      <PlusErrorBanner error={error} onRetry={lastScanned ? () => runScan(lastScanned) : null} />

      {/* Results Display */}
      {result && (
        <div className="space-y-6">
          {/* Verdict + Category + Languages */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 shadow-sm">
              <div className="text-xs font-bold uppercase text-slate-500">Verdict &amp; Risk Score</div>
              <div className="mt-2 flex items-center justify-between">
                <span
                  className={`text-sm font-extrabold ${
                    result.risk_level === 'HIGH'
                      ? 'text-rose-600 dark:text-rose-400'
                      : result.risk_level === 'MEDIUM'
                      ? 'text-amber-600 dark:text-amber-400'
                      : 'text-emerald-600 dark:text-emerald-400'
                  }`}
                >
                  {result.verdict}
                </span>
                <span className="text-2xl font-black text-slate-900 dark:text-white">
                  {result.composite_risk_score}/100
                </span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 mt-2">{result.recommended_action}</p>
            </div>

            <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 shadow-sm">
              <div className="text-xs font-bold uppercase text-slate-500">Primary Scam Category</div>
              <div className="text-base font-bold text-slate-900 dark:text-white mt-2">
                {result.scam_category?.name}
              </div>
              <div className="mt-3 flex flex-wrap gap-1.5">
                {(result.psychological_principles || []).map((p) => (
                  <span
                    key={p}
                    className="inline-flex items-center space-x-1 text-[11px] font-semibold px-2 py-0.5 rounded-full bg-purple-500/10 text-purple-700 dark:text-purple-300 border border-purple-500/25"
                  >
                    <Brain className="w-3 h-3" />
                    <span>{p}</span>
                  </span>
                ))}
              </div>
            </div>

            <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 shadow-sm">
              <div className="text-xs font-bold uppercase text-slate-500">Detected Languages &amp; Scripts</div>
              <div className="mt-2 flex flex-wrap gap-2">
                {(result.detected_languages || []).map((lang) => (
                  <span
                    key={lang}
                    className="text-xs font-bold px-2.5 py-1 rounded-lg bg-blue-500/10 text-blue-700 dark:text-blue-300 border border-blue-500/25"
                  >
                    {lang}
                  </span>
                ))}
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400 mt-3">
                {result.matched_phrases?.length || 0} trigger phrase(s) highlighted • {result.urls_detected?.length || 0} URL(s) analyzed
              </div>
            </div>
          </div>

          {/* Highlighted Message View */}
          <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
            <h2 className="text-base font-bold text-slate-900 dark:text-white mb-3">
              Phrase Highlight Inspector (Hover Highlighted Spans for Tactics)
            </h2>
            <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 text-slate-800 dark:text-slate-200">
              <HighlightedMessage text={result.message_text} phrases={result.matched_phrases} />
            </div>
          </div>

          {/* Matched Tactics & Extracted URLs */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
              <h2 className="text-base font-bold text-slate-900 dark:text-white mb-3">
                Matched Tactics &amp; Psychological Triggers
              </h2>
              {(result.matched_tactics || []).length === 0 ? (
                <p className="text-xs text-slate-500 dark:text-slate-400">No Indian smishing tactic signatures matched.</p>
              ) : (
                <div className="space-y-3">
                  {result.matched_tactics.map((t, idx) => (
                    <div key={idx} className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 text-xs">
                      <div className="font-bold text-slate-900 dark:text-white">{t.tactic}</div>
                      <div className="text-indigo-600 dark:text-indigo-400 font-semibold mt-0.5">
                        Principle: {t.psychological_principle} ({t.category_name})
                      </div>
                      <div className="text-slate-600 dark:text-slate-400 mt-1">
                        Matched: <span className="font-mono">{t.matched_phrases.join(', ')}</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
              <h2 className="text-base font-bold text-slate-900 dark:text-white mb-3">
                Embedded URL Detector Results
              </h2>
              {(result.url_analyses || []).length === 0 ? (
                <p className="text-xs text-slate-500 dark:text-slate-400">No HTTP/HTTPS links detected inside this message.</p>
              ) : (
                <div className="space-y-3">
                  {result.url_analyses.map((u, idx) => (
                    <div key={idx} className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-bold text-slate-900 dark:text-white break-all">{u.url}</span>
                        <span
                          className={`px-2 py-0.5 rounded-full font-bold shrink-0 ${
                            u.label === 1
                              ? 'bg-rose-500/15 text-rose-600 dark:text-rose-400'
                              : 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                          }`}
                        >
                          {u.risk_score}/100
                        </span>
                      </div>
                      <div className="text-slate-500 dark:text-slate-400 mt-1">
                        Verdict: {u.verdict} ({u.risk_level})
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Synthetic Samples Library (30+ clearly labeled SYNTHETIC buttons) */}
      <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
          <div>
            <h2 className="text-base font-bold text-slate-900 dark:text-white">
              Synthetic Test Corpus ({samples.length} Labeled Samples)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              All samples below are synthetic defensive test strings. Click any pill to scan immediately.
            </p>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {Object.entries(CATEGORY_LABELS).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setCatFilter(id)}
                className={`px-2.5 py-1 rounded-lg text-xs font-semibold transition ${
                  catFilter === id
                    ? 'bg-indigo-600 text-white'
                    : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <PlusErrorBanner error={samplesError} onRetry={loadSamples} />

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
          {filteredSamples.map((s) => (
            <button
              key={s.id}
              type="button"
              onClick={() => runScan(s.text)}
              className="text-left p-3 rounded-xl bg-slate-50 dark:bg-slate-950/60 hover:bg-indigo-50 dark:hover:bg-indigo-950/40 border border-slate-200 dark:border-slate-800 hover:border-indigo-500/40 transition"
            >
              <div className="flex items-center justify-between gap-2 text-[11px] font-bold">
                <span className="text-indigo-600 dark:text-indigo-400 truncate">{s.label}</span>
                <span className="px-1.5 py-0.5 rounded bg-slate-200/80 dark:bg-slate-800 text-slate-700 dark:text-slate-300 shrink-0">
                  {s.language}
                </span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 mt-1 line-clamp-2">{s.text}</p>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
