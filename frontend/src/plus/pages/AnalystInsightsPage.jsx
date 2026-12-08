import React, { useState, useEffect } from 'react';
import {
  Download, FileText, Loader2, RefreshCw, Database
} from 'lucide-react';
import {
  ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, CartesianGrid, AreaChart, Area
} from 'recharts';
import { plusFetchJson } from '../utils/api';
import PlusErrorBanner from '../components/PlusErrorBanner';

export default function AnalystInsightsPage() {
  const [insights, setInsights] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const loadInsights = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await plusFetchJson('/api/plus/analyst-insights');
      setInsights(data);
    } catch (err) {
      setError({ message: err.message || 'Backend error reading telemetry.', status: err.status ?? null });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadInsights();
  }, []);

  if (loading) {
    return (
      <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-12 text-center text-sm text-slate-500">
        <Loader2 className="w-6 h-6 animate-spin mx-auto mb-2 text-indigo-500" />
        Aggregating read-only SQLite telemetry (`mode=ro`)...
      </div>
    );
  }

  if (error) {
    return <PlusErrorBanner error={error} onRetry={loadInsights} />;
  }

  return (
    <div className="space-y-6">
      {/* Header + Exports */}
      <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <span className="inline-flex items-center space-x-1.5 text-xs font-bold uppercase tracking-wider px-2.5 py-1 rounded-full bg-indigo-500/10 text-indigo-600 dark:text-indigo-400 border border-indigo-500/20">
              <Database className="w-3.5 h-3.5" />
              <span>Analyst Insights • Read-Only Telemetry (mode=ro)</span>
            </span>
            <h1 className="text-2xl sm:text-3xl font-extrabold text-slate-900 dark:text-white mt-2">
              SOC Analyst Intelligence Dashboard
            </h1>
            <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
              Aggregated brand targeting, suspicious TLD patterns, scans-per-day trend, MITRE ATT&amp;CK frequency, and 7-day Security Posture Score.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={loadInsights}
              className="inline-flex items-center space-x-1.5 px-3.5 py-2 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-xs font-bold text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700 transition"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Refresh</span>
            </button>
            <a
              href="/api/plus/analyst-insights/export-html"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center space-x-1.5 px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-xs font-bold text-white shadow-sm transition"
            >
              <FileText className="w-3.5 h-3.5" />
              <span>Printable HTML</span>
            </a>
            <a
              href="/api/plus/analyst-insights/export-csv"
              download="analyst_insights.csv"
              className="inline-flex items-center space-x-1.5 px-3.5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-xs font-bold text-white shadow-sm transition"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export CSV</span>
            </a>
          </div>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 shadow-sm">
          <div className="text-xs font-bold uppercase text-slate-500">7-Day Security Posture</div>
          <div className="text-3xl font-black text-indigo-600 dark:text-indigo-400 mt-1">
            {insights?.security_posture_score_7d ?? 100}/100
          </div>
          <div className="text-xs font-semibold text-slate-500 mt-1">{insights?.posture_rating}</div>
        </div>
        <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 shadow-sm">
          <div className="text-xs font-bold uppercase text-slate-500">Total Audited Scans</div>
          <div className="text-3xl font-black text-slate-900 dark:text-white mt-1">
            {insights?.total_scans ?? 0}
          </div>
          <div className="text-xs text-slate-500 mt-1">Read-only snapshot</div>
        </div>
        <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 shadow-sm">
          <div className="text-xs font-bold uppercase text-slate-500">High-Risk Threats</div>
          <div className="text-3xl font-black text-rose-600 dark:text-rose-400 mt-1">
            {insights?.high_risk_count ?? 0}
          </div>
          <div className="text-xs text-slate-500 mt-1">Medium: {insights?.medium_risk_count ?? 0}</div>
        </div>
        <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 shadow-sm">
          <div className="text-xs font-bold uppercase text-slate-500">Top Impersonated Brand</div>
          <div className="text-2xl font-black text-amber-600 dark:text-amber-400 mt-1 capitalize">
            {insights?.most_impersonated_brands?.[0]?.brand || 'None'}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            {insights?.most_impersonated_brands?.[0]?.count || 0} high-risk hits
          </div>
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
          <h2 className="text-base font-bold text-slate-900 dark:text-white mb-4">Scans-Per-Day Trend</h2>
          {(insights?.scans_per_day_trend || []).length === 0 ? (
            <p className="text-xs text-slate-500 py-10 text-center">No scan timestamps recorded yet.</p>
          ) : (
            <div className="h-60">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={insights.scans_per_day_trend}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.25} />
                  <XAxis dataKey="date" tick={{ fontSize: 11 }} />
                  <YAxis tick={{ fontSize: 11 }} allowDecimals={false} />
                  <Tooltip />
                  <Area type="monotone" dataKey="total_scans" name="Total Scans" stroke="#6366f1" fill="#6366f1" fillOpacity={0.2} />
                  <Area type="monotone" dataKey="high_risk_scans" name="High Risk" stroke="#ef4444" fill="#ef4444" fillOpacity={0.25} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
          <h2 className="text-base font-bold text-slate-900 dark:text-white mb-4">Most-Impersonated Brands</h2>
          {(insights?.most_impersonated_brands || []).length === 0 ? (
            <p className="text-xs text-slate-500 py-10 text-center">No targeted brand hits recorded yet.</p>
          ) : (
            <div className="h-60">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={insights.most_impersonated_brands}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.25} />
                  <XAxis dataKey="brand" tick={{ fontSize: 11 }} />
                  <YAxis tick={{ fontSize: 11 }} allowDecimals={false} />
                  <Tooltip />
                  <Bar dataKey="count" name="Mentions" fill="#f59e0b" radius={[6, 6, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* TLDs, Top Indicators, MITRE */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 shadow-sm">
          <h3 className="text-sm font-bold text-slate-900 dark:text-white mb-3">Common Suspicious TLDs</h3>
          {(insights?.common_suspicious_tlds || []).length === 0 ? (
            <p className="text-xs text-slate-500">No suspicious TLDs observed.</p>
          ) : (
            <ul className="space-y-2 text-xs">
              {insights.common_suspicious_tlds.map((t) => (
                <li key={t.tld} className="flex justify-between font-mono">
                  <span className="font-bold text-rose-600 dark:text-rose-400">{t.tld}</span>
                  <span>{t.count}</span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 shadow-sm">
          <h3 className="text-sm font-bold text-slate-900 dark:text-white mb-3">Top Security Indicators</h3>
          {(insights?.top_indicators || []).length === 0 ? (
            <p className="text-xs text-slate-500">No indicators triggered yet.</p>
          ) : (
            <ul className="space-y-2 text-xs">
              {insights.top_indicators.map((ind) => (
                <li key={ind.indicator} className="flex justify-between gap-2">
                  <span className="font-mono truncate text-slate-700 dark:text-slate-300">{ind.indicator}</span>
                  <span className="font-bold shrink-0">{ind.count}</span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 shadow-sm">
          <h3 className="text-sm font-bold text-slate-900 dark:text-white mb-3">MITRE ATT&amp;CK Frequency</h3>
          {(insights?.mitre_technique_frequency || []).length === 0 ? (
            <p className="text-xs text-slate-500">No MITRE techniques recorded yet.</p>
          ) : (
            <ul className="space-y-2 text-xs">
              {insights.mitre_technique_frequency.map((m) => (
                <li key={m.technique} className="flex justify-between gap-2">
                  <span className="truncate text-indigo-600 dark:text-indigo-400 font-semibold">{m.technique}</span>
                  <span className="font-bold shrink-0">{m.count}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>

      {/* Latest 10 High-Risk Items */}
      <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
        <h2 className="text-base font-bold text-slate-900 dark:text-white mb-4">
          Latest 10 High-Risk Detections
        </h2>
        {(insights?.latest_high_risk || []).length === 0 ? (
          <p className="text-xs text-slate-500">No high-risk detections logged in scan history yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 uppercase">
                  <th className="py-2 pr-4">ID</th>
                  <th className="py-2 px-4">URL</th>
                  <th className="py-2 px-4">Verdict</th>
                  <th className="py-2 px-4">Risk Score</th>
                  <th className="py-2 pl-4">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
                {insights.latest_high_risk.map((item) => (
                  <tr key={item.id}>
                    <td className="py-2.5 pr-4 font-mono">#{item.id}</td>
                    <td className="py-2.5 px-4 font-mono break-all text-slate-800 dark:text-slate-200">{item.url}</td>
                    <td className="py-2.5 px-4 font-bold text-rose-600 dark:text-rose-400">{item.verdict}</td>
                    <td className="py-2.5 px-4 font-bold">{item.risk_score}/100</td>
                    <td className="py-2.5 pl-4 text-slate-500 whitespace-nowrap">{item.created_at}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
