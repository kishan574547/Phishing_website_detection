import React, { useState } from 'react';
import {
  Zap, Loader2, Scale
} from 'lucide-react';
import { plusFetchJson } from '../utils/api';
import PlusErrorBanner from '../components/PlusErrorBanner';

const SEED_URLS = [
  { label: 'PayPal Seed', url: 'https://www.paypal.com/signin' },
  { label: 'Microsoft Seed', url: 'https://login.microsoftonline.com' },
  { label: 'Chase Bank Seed', url: 'https://www.chase.com/personal' },
  { label: 'Amazon Seed', url: 'https://www.amazon.com/ap/signin' },
];

export default function AttackSimulatorPage() {
  const [urlInput, setUrlInput] = useState('https://www.paypal.com/signin');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [lastSeedUrl, setLastSeedUrl] = useState('');
  const [result, setResult] = useState(null);

  const runSimulation = async (targetUrl = urlInput) => {
    const trimmed = (targetUrl || '').trim();
    if (!trimmed) {
      setError({ message: 'Enter a target seed URL to generate offline string mutations.', status: null });
      return;
    }
    setUrlInput(trimmed);
    setLastSeedUrl(trimmed);
    setLoading(true);
    setError(null);
    try {
      const data = await plusFetchJson('/api/plus/simulate-attack', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: trimmed }),
      });
      setResult(data);
    } catch (err) {
      setError({ message: err.message || 'Backend error executing simulation.', status: err.status ?? null });
      setResult(null);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Defensive Ethics Banner (ETHICS.md) */}
      <div className="bg-amber-500/10 border border-amber-500/35 rounded-2xl p-4 flex items-start space-x-3 text-xs text-amber-800 dark:text-amber-200">
        <Scale className="w-5 h-5 text-amber-500 shrink-0 mt-0.5" />
        <div>
          <strong className="uppercase tracking-wide block">
            Strict Defensive Scope — ETHICS.md Compliance
          </strong>
          <p className="mt-0.5 opacity-95">
            This simulator is strictly defensive and string-level only. It runs our local adversarial mutation generator in memory against our own detector — it never hosts phishing pages, contacts external servers, or sends network probes.
          </p>
        </div>
      </div>

      {/* Input Card */}
      <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
        <span className="inline-flex items-center space-x-1.5 text-xs font-bold uppercase tracking-wider px-2.5 py-1 rounded-full bg-indigo-500/10 text-indigo-600 dark:text-indigo-400 border border-indigo-500/20">
          <Zap className="w-3.5 h-3.5" />
          <span>Attack Simulator • Live 10-Technique Stress Test</span>
        </span>
        <h1 className="text-2xl sm:text-3xl font-extrabold text-slate-900 dark:text-white mt-2">
          Defensive Attack Simulator
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
          Enter any URL to generate 29+ evasion mutations live (typosquatting, homoglyphs, subdomain stuffing, @ trick, multi-radix IPs, shorteners, percent-encoding) and measure live detector evasion rates.
        </p>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            runSimulation(urlInput);
          }}
          className="mt-5 flex flex-col sm:flex-row gap-3"
        >
          <input
            type="text"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            placeholder="https://www.paypal.com/signin"
            className="flex-1 px-4 py-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm font-mono text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
          />
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center justify-center space-x-2 px-6 py-3 rounded-xl bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 text-white text-sm font-bold shadow-md shadow-indigo-500/25 transition shrink-0"
          >
            {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Zap className="w-4 h-4" />}
            <span>{loading ? 'Mutating & Testing...' : 'Run Live Simulation'}</span>
          </button>
        </form>

        <div className="mt-4 flex flex-wrap items-center gap-2">
          <span className="text-xs font-semibold text-slate-500">Seed URLs:</span>
          {SEED_URLS.map((s) => (
            <button
              key={s.label}
              type="button"
              onClick={() => runSimulation(s.url)}
              className="text-xs font-medium px-2.5 py-1 rounded-lg bg-slate-100 dark:bg-slate-800 hover:bg-indigo-50 dark:hover:bg-indigo-950/60 text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 transition"
            >
              {s.label}
            </button>
          ))}
        </div>
      </div>

      <PlusErrorBanner error={error} onRetry={lastSeedUrl ? () => runSimulation(lastSeedUrl) : null} />

      {/* Results */}
      {result && (
        <div className="space-y-6">
          {/* Live Counter Cards */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 shadow-sm">
              <div className="text-xs font-bold uppercase text-slate-500">Variants Tested</div>
              <div className="text-3xl font-black text-slate-900 dark:text-white mt-1">
                {result.total_variants}
              </div>
              <div className="text-xs text-slate-500 mt-1">Brand token: {result.target_brand}</div>
            </div>
            <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 shadow-sm">
              <div className="text-xs font-bold uppercase text-slate-500">Detector Caught</div>
              <div className="text-3xl font-black text-emerald-600 dark:text-emerald-400 mt-1">
                {result.detected_count}
              </div>
              <div className="text-xs text-emerald-600 dark:text-emerald-400 mt-1">
                {result.detection_rate_pct}% Blocked
              </div>
            </div>
            <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 shadow-sm">
              <div className="text-xs font-bold uppercase text-slate-500">Evaded (Missed)</div>
              <div className="text-3xl font-black text-rose-600 dark:text-rose-400 mt-1">
                {result.missed_count}
              </div>
              <div className="text-xs text-slate-500 mt-1">Blindspots needing rules</div>
            </div>
            <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 shadow-sm">
              <div className="text-xs font-bold uppercase text-slate-500">Live Evasion Rate</div>
              <div
                className={`text-3xl font-black mt-1 ${
                  result.evasion_rate_pct > 15
                    ? 'text-rose-600 dark:text-rose-400'
                    : result.evasion_rate_pct > 0
                    ? 'text-amber-600 dark:text-amber-400'
                    : 'text-emerald-600 dark:text-emerald-400'
                }`}
              >
                {result.evasion_rate_pct}%
              </div>
              <div className="text-xs text-slate-500 mt-1">Lower is stronger</div>
            </div>
          </div>

          {/* Technique Summary */}
          <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
            <h2 className="text-base font-bold text-slate-900 dark:text-white mb-4">
              Per-Technique Evasion Breakdown
            </h2>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 uppercase">
                    <th className="py-2 pr-4">Evasion Technique</th>
                    <th className="py-2 px-4">Variants</th>
                    <th className="py-2 px-4">Caught</th>
                    <th className="py-2 px-4">Missed</th>
                    <th className="py-2 pl-4">Evasion Rate</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
                  {(result.technique_summary || []).map((t) => (
                    <tr key={t.technique}>
                      <td className="py-2.5 pr-4 font-mono font-bold text-slate-900 dark:text-white">{t.technique}</td>
                      <td className="py-2.5 px-4">{t.total}</td>
                      <td className="py-2.5 px-4 text-emerald-600 dark:text-emerald-400 font-bold">{t.detected}</td>
                      <td className="py-2.5 px-4 text-rose-600 dark:text-rose-400 font-bold">{t.missed}</td>
                      <td className="py-2.5 pl-4 font-bold">{t.evasion_rate_pct}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Variant-by-Variant List */}
          <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
            <h2 className="text-base font-bold text-slate-900 dark:text-white mb-4">
              Generated Synthetic Variants ({result.variants?.length || 0})
            </h2>
            <div className="space-y-2 max-h-96 overflow-y-auto pr-1">
              {(result.variants || []).map((v, i) => (
                <div
                  key={i}
                  className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                >
                  <div className="min-w-0">
                    <span className="inline-block font-mono text-[10px] font-bold uppercase px-1.5 py-0.5 rounded bg-indigo-500/10 text-indigo-600 dark:text-indigo-400 mr-2">
                      {v.technique}
                    </span>
                    <span className="font-mono text-slate-800 dark:text-slate-200 break-all">{v.url}</span>
                  </div>
                  <div className="flex items-center space-x-2 shrink-0">
                    <span className="font-mono text-slate-500">Score {v.risk_score}/100</span>
                    <span
                      className={`px-2.5 py-0.5 rounded-full font-bold ${
                        v.detected
                          ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                          : 'bg-rose-500/15 text-rose-600 dark:text-rose-400'
                      }`}
                    >
                      {v.detected ? 'CAUGHT' : 'MISSED'}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
