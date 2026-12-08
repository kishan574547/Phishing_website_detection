import React, { useState } from 'react';
import {
  Search, ShieldAlert, ShieldCheck, AlertTriangle, Info, Globe, Lock, Unlock,
  Eye, ArrowRight, CheckCircle2, Loader2
} from 'lucide-react';
import { plusFetchJson } from '../utils/api';
import PlusErrorBanner from '../components/PlusErrorBanner';

const SAMPLE_URLS = [
  { label: 'Brand Subdomain Trap', url: 'http://paypal.com.verify-billing.xyz/login.php?cmd=verify' },
  { label: 'Homoglyph Spoof (rn->m)', url: 'http://rnicrosoft-support-auth.top/office365/login' },
  { label: '@ Credential Trick', url: 'https://www.google.com@secure-account-update.cf/signin' },
  { label: 'Official Legitimate URL', url: 'https://www.paypal.com/us/home' },
];

const RISK_STYLES = {
  safe: {
    pill: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/40',
    dot: 'bg-emerald-500',
    badge: 'Safe',
  },
  suspicious: {
    pill: 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/40',
    dot: 'bg-amber-500',
    badge: 'Suspicious',
  },
  dangerous: {
    pill: 'bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/40',
    dot: 'bg-rose-500',
    badge: 'Dangerous',
  },
};

export default function UrlExplainerPage() {
  const [urlInput, setUrlInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [lastUrl, setLastUrl] = useState('');
  const [result, setResult] = useState(null);
  const [hoveredSeg, setHoveredSeg] = useState(null);

  const handleExplain = async (targetUrl = urlInput) => {
    const trimmed = (targetUrl || '').trim();
    if (!trimmed) {
      setError({ message: 'Please enter a URL to dissect.', status: null });
      return;
    }
    setUrlInput(trimmed);
    setLastUrl(trimmed);
    setLoading(true);
    setError(null);
    setHoveredSeg(null);
    try {
      const data = await plusFetchJson('/api/plus/url-explain', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: trimmed }),
      });
      setResult(data);
    } catch (err) {
      setError({ message: err.message || 'Unable to analyze URL.', status: err.status ?? null });
      setResult(null);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <span className="inline-flex items-center space-x-1.5 text-xs font-bold uppercase tracking-wider px-2.5 py-1 rounded-full bg-indigo-500/10 text-indigo-600 dark:text-indigo-400 border border-indigo-500/20">
              <Eye className="w-3.5 h-3.5" />
              <span>Explainable URL Analysis • Zero-Fetch Visual Anatomy</span>
            </span>
            <h1 className="text-2xl sm:text-3xl font-extrabold text-slate-900 dark:text-white mt-2">
              Explainable URL Visualizer
            </h1>
            <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
              Dissect any link into scheme, subdomain, registered domain, TLD, path, and query tokens offline with plain-language risk attribution.
            </p>
          </div>
          <div className="flex items-center space-x-2 text-xs font-semibold px-3 py-2 rounded-xl bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border border-emerald-500/25 shrink-0">
            <Lock className="w-4 h-4" />
            <span>Offline Static Safe Preview</span>
          </div>
        </div>

        {/* Input Form */}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            handleExplain(urlInput);
          }}
          className="mt-5 flex flex-col sm:flex-row gap-3"
        >
          <div className="relative flex-1">
            <Globe className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="Paste any URL, e.g. http://paypal.com.verify-billing.xyz/login.php"
              className="w-full pl-10 pr-4 py-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-indigo-500 font-mono"
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center justify-center space-x-2 px-6 py-3 rounded-xl bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 text-white text-sm font-bold shadow-md shadow-indigo-500/25 transition shrink-0"
          >
            {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Search className="w-4 h-4" />}
            <span>{loading ? 'Analyzing...' : 'Inspect Segments'}</span>
          </button>
        </form>

        {/* Quick Samples */}
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <span className="text-xs font-semibold text-slate-500 dark:text-slate-400">Synthetic Examples:</span>
          {SAMPLE_URLS.map((s) => (
            <button
              key={s.label}
              type="button"
              onClick={() => handleExplain(s.url)}
              className="text-xs font-medium px-2.5 py-1 rounded-lg bg-slate-100 dark:bg-slate-800 hover:bg-indigo-50 dark:hover:bg-indigo-950/60 text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 transition"
            >
              {s.label}
            </button>
          ))}
        </div>
      </div>

      {/* Error State */}
      <PlusErrorBanner error={error} onRetry={lastUrl ? () => handleExplain(lastUrl) : null} />

      {/* Empty State */}
      {!result && !loading && !error && (
        <div className="bg-white/70 dark:bg-slate-900/40 border border-dashed border-slate-300 dark:border-slate-700 rounded-2xl p-10 text-center">
          <Globe className="w-10 h-10 text-indigo-500 mx-auto mb-3 opacity-80" />
          <h3 className="text-base font-bold text-slate-800 dark:text-slate-200">Ready for Segment-Level Inspection</h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 max-w-md mx-auto">
            Enter a suspicious link or choose one of the synthetic examples above to see segment risk colors, hover explanations, and a Safe Preview.
          </p>
        </div>
      )}

      {/* Results Display */}
      {result && (
        <div className="space-y-6">
          {/* Color-Coded Segments Bar */}
          <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
            <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
              <h2 className="text-base font-bold text-slate-900 dark:text-white">Color-Coded URL Segment Anatomy</h2>
              <div className="flex items-center gap-3 text-xs font-semibold">
                <span className="flex items-center gap-1.5 text-emerald-600 dark:text-emerald-400"><span className="w-2.5 h-2.5 rounded-full bg-emerald-500" /> Safe</span>
                <span className="flex items-center gap-1.5 text-amber-600 dark:text-amber-400"><span className="w-2.5 h-2.5 rounded-full bg-amber-500" /> Suspicious</span>
                <span className="flex items-center gap-1.5 text-rose-600 dark:text-rose-400"><span className="w-2.5 h-2.5 rounded-full bg-rose-500" /> Dangerous</span>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
              {(result.url_segments || []).map((seg) => {
                const st = RISK_STYLES[seg.risk] || RISK_STYLES.safe;
                const isActive = hoveredSeg?.key === seg.key;
                return (
                  <div
                    key={seg.key}
                    onMouseEnter={() => setHoveredSeg(seg)}
                    onClick={() => setHoveredSeg(seg)}
                    title={`${seg.label} (${seg.risk.toUpperCase()}): ${seg.reason}`}
                    className={`group cursor-pointer rounded-xl border p-3.5 transition-all ${st.pill} ${
                      isActive ? 'ring-2 ring-indigo-500 scale-[1.01]' : ''
                    }`}
                  >
                    <div className="flex items-center justify-between text-[11px] font-bold uppercase tracking-wider mb-1">
                      <span>{seg.label}</span>
                      <span className="inline-flex items-center gap-1">
                        <span className={`w-2 h-2 rounded-full ${st.dot}`} />
                        {st.badge}
                      </span>
                    </div>
                    <div className="font-mono text-sm font-semibold break-all">
                      {seg.value}
                    </div>
                    <p className="text-xs opacity-90 mt-1.5 leading-relaxed">
                      {seg.reason}
                    </p>
                  </div>
                );
              })}
            </div>

            {hoveredSeg && (
              <div className="mt-4 p-3 rounded-xl bg-slate-100 dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700 text-xs flex items-start space-x-2.5">
                <Info className="w-4 h-4 text-indigo-500 shrink-0 mt-0.5" />
                <div>
                  <span className="font-bold uppercase text-slate-700 dark:text-slate-200">
                    {hoveredSeg.label} ({hoveredSeg.risk}):
                  </span>{' '}
                  <span className="text-slate-600 dark:text-slate-300">{hoveredSeg.reason}</span>
                </div>
              </div>
            )}
          </div>

          {/* 3-Sentence Plain-Language Summary + Brand Comparison */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
              <div className="flex items-center justify-between mb-3">
                <h2 className="text-base font-bold text-slate-900 dark:text-white">Why Flagged — Plain-Language Summary</h2>
                <span
                  className={`text-xs font-bold px-2.5 py-1 rounded-full border ${
                    result.label === 1
                      ? 'bg-rose-500/10 text-rose-600 dark:text-rose-400 border-rose-500/30'
                      : 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30'
                  }`}
                >
                  {result.verdict} ({result.risk_score}/100)
                </span>
              </div>
              <p className="text-sm leading-relaxed text-slate-700 dark:text-slate-300 bg-slate-50 dark:bg-slate-950/60 p-4 rounded-xl border border-slate-200 dark:border-slate-800">
                {result.why_flagged_summary}
              </p>
            </div>

            {/* Brand vs Real Domain Comparison */}
            <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
              <h2 className="text-base font-bold text-slate-900 dark:text-white mb-3">Brand vs. Real Domain Comparison</h2>
              <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3">
                <div className="flex-1 p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                  <div className="text-[11px] font-bold uppercase text-slate-500">Claimed Brand / Trust Cue</div>
                  <div className="text-sm font-mono font-bold text-slate-900 dark:text-white mt-1">
                    {result.brand_comparison?.claimed_brand || 'None detected'}
                  </div>
                </div>
                <ArrowRight className="w-5 h-5 text-slate-400 shrink-0 self-center rotate-90 sm:rotate-0" />
                <div
                  className={`flex-1 p-3.5 rounded-xl border ${
                    result.brand_comparison?.mismatch
                      ? 'bg-rose-500/10 border-rose-500/35 text-rose-700 dark:text-rose-300'
                      : 'bg-emerald-500/10 border-emerald-500/35 text-emerald-700 dark:text-emerald-300'
                  }`}
                >
                  <div className="text-[11px] font-bold uppercase opacity-80">Actual Registered Host</div>
                  <div className="text-sm font-mono font-bold mt-1 break-all">
                    {result.brand_comparison?.actual_registered_domain}
                  </div>
                </div>
              </div>
              <div className="mt-3 flex items-start space-x-2 text-xs text-slate-600 dark:text-slate-400">
                {result.brand_comparison?.mismatch ? (
                  <AlertTriangle className="w-4 h-4 text-rose-500 shrink-0 mt-0.5" />
                ) : (
                  <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0 mt-0.5" />
                )}
                <span>{result.brand_comparison?.explanation}</span>
              </div>
            </div>
          </div>

          {/* Safe Preview Card */}
          <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
              <div className="flex items-center space-x-2">
                {result.safe_preview?.scheme === 'https' ? (
                  <Lock className="w-4 h-4 text-emerald-500" />
                ) : (
                  <Unlock className="w-4 h-4 text-rose-500" />
                )}
                <h2 className="text-base font-bold text-slate-900 dark:text-white">Safe Preview Card (Non-Executing)</h2>
              </div>
              <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                ML Confidence: {(Number(result.probability || 0) * 100).toFixed(1)}% • Risk Level: {result.risk_level}
              </span>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                <div className="text-slate-500">Transport</div>
                <div className="font-mono font-bold text-slate-900 dark:text-white mt-0.5 uppercase">
                  {result.safe_preview?.scheme || 'N/A'}
                </div>
              </div>
              <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                <div className="text-slate-500">Accountable Host</div>
                <div className="font-mono font-bold text-slate-900 dark:text-white mt-0.5 break-all">
                  {result.safe_preview?.registered_domain}
                </div>
              </div>
              <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                <div className="text-slate-500">Top-Level Suffix</div>
                <div className="font-mono font-bold text-slate-900 dark:text-white mt-0.5">
                  {result.safe_preview?.tld ? `.${result.safe_preview.tld}` : 'Direct IP'}
                </div>
              </div>
              <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                <div className="text-slate-500">Landing Path</div>
                <div className="font-mono font-bold text-slate-900 dark:text-white mt-0.5 truncate" title={result.safe_preview?.path}>
                  {result.safe_preview?.path || '/'}
                </div>
              </div>
            </div>

            {(result.safe_preview?.mitre_techniques || []).length > 0 && (
              <div className="mt-4 flex flex-wrap items-center gap-2">
                <span className="text-xs font-semibold text-slate-500">MITRE ATT&amp;CK:</span>
                {result.safe_preview.mitre_techniques.map((m, i) => (
                  <span
                    key={`${m.technique_id || m}-${i}`}
                    className="text-[11px] font-mono font-semibold px-2 py-0.5 rounded-md bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700"
                  >
                    {m.technique_id ? `${m.technique_id}: ${m.name}` : String(m)}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
