import React, { useState, useEffect } from 'react';
import { 
  PieChart, Pie, Cell, ResponsiveContainer, Tooltip, Legend 
} from 'recharts';
import { 
  Activity, AlertTriangle, ShieldCheck, ShieldAlert, 
  TrendingDown, CheckCircle, RefreshCw, BarChart2 
} from 'lucide-react';

export default function MonitoringPage() {
  const [telemetry, setTelemetry] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const fetchTelemetry = () => {
    setLoading(true);
    setError('');
    fetch('/api/monitoring')
      .then(async (res) => {
        if (!res.ok) throw new Error(`Backend returned HTTP ${res.status}. Telemetry stream unavailable.`);
        return res.json();
      })
      .then(data => setTelemetry(data))
      .catch(err => setError(err.message || "Error loading monitoring telemetry."))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    fetchTelemetry();
  }, []);

  if (loading) {
    return (
      <div className="py-24 text-center text-slate-500 font-mono text-sm animate-pulse">
        Loading real-time monitoring and security feedback telemetry...
      </div>
    );
  }

  if (error || !telemetry) {
    return (
      <div className="cyber-card p-6 border border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400 rounded-xl flex flex-wrap items-center justify-between gap-4">
        <div>
          <h3 className="font-bold text-base flex items-center space-x-2">
            <AlertTriangle className="w-5 h-5" />
            <span>Telemetry Stream Unavailable</span>
          </h3>
          <p className="text-xs mt-1 text-slate-600 dark:text-slate-300">
            {error || "Ensure the FastAPI backend is running on port 8000."}
          </p>
        </div>
        <button
          type="button"
          onClick={fetchTelemetry}
          className="flex items-center space-x-1.5 px-4 py-2 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-xs font-bold transition cursor-pointer shrink-0"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Retry</span>
        </button>
      </div>
    );
  }

  // Risk distribution data for Pie Chart
  const pieData = [
    { name: 'Low Risk (Safe)', value: telemetry.risk_distribution?.LOW || 0, color: '#10b981' },
    { name: 'Medium Risk (Suspicious)', value: telemetry.risk_distribution?.MEDIUM || 0, color: '#f59e0b' },
    { name: 'High Risk (Phishing)', value: telemetry.risk_distribution?.HIGH || 0, color: '#ef4444' },
  ].filter(d => d.value > 0);

  return (
    <div className="space-y-8 max-w-6xl mx-auto pb-16">
      
      {/* Title */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-3xl font-extrabold tracking-tight text-slate-900 dark:text-white">
            Operational Telemetry & Monitoring
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            Tracks False Positive / False Negative drift, risk classifications, and threat indicator trends.
          </p>
        </div>

        <button
          onClick={fetchTelemetry}
          className="flex items-center space-x-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-700"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Refresh Telemetry</span>
        </button>
      </div>

      {/* KPI Cards Grid */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        
        <div className="cyber-card p-5 bg-white dark:bg-slate-900">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-semibold uppercase tracking-wider">Total Inferences</span>
            <Activity className="w-4 h-4 text-blue-500" />
          </div>
          <span className="text-3xl font-black font-mono text-slate-900 dark:text-white mt-2 block">
            {telemetry.total_scans}
          </span>
          <span className="text-[11px] text-slate-500 mt-1 block">Live scanned URLs</span>
        </div>

        <div className="cyber-card p-5 bg-white dark:bg-slate-900">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-semibold uppercase tracking-wider">False Positives (FP)</span>
            <AlertTriangle className="w-4 h-4 text-amber-500" />
          </div>
          <span className="text-3xl font-black font-mono text-slate-900 dark:text-white mt-2 block">
            {telemetry.false_positives}
          </span>
          <span className="text-[11px] text-amber-600 dark:text-amber-400 mt-1 block font-mono">
            FPR: {telemetry.false_positive_rate}%
          </span>
        </div>

        <div className="cyber-card p-5 bg-white dark:bg-slate-900">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-semibold uppercase tracking-wider">False Negatives (FN)</span>
            <ShieldAlert className="w-4 h-4 text-rose-500" />
          </div>
          <span className="text-3xl font-black font-mono text-slate-900 dark:text-white mt-2 block">
            {telemetry.false_negatives}
          </span>
          <span className="text-[11px] text-rose-600 dark:text-rose-400 mt-1 block font-mono">
            FNR: {telemetry.false_negative_rate}%
          </span>
        </div>

        <div className="cyber-card p-5 bg-white dark:bg-slate-900">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-semibold uppercase tracking-wider">User Feedback Submissions</span>
            <CheckCircle className="w-4 h-4 text-emerald-500" />
          </div>
          <span className="text-3xl font-black font-mono text-slate-900 dark:text-white mt-2 block">
            {telemetry.total_feedback_submissions}
          </span>
          <span className="text-[11px] text-slate-500 mt-1 block">Audited by security analysts</span>
        </div>

      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        
        {/* Risk Level Distribution Pie */}
        <div className="cyber-card p-6 bg-white dark:bg-slate-900">
          <h3 className="font-bold text-base text-slate-900 dark:text-white mb-2">
            Risk-Level Classification Distribution
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
            Proportion of evaluated URLs categorized by low, medium, and high risk bands.
          </p>

          <div className="h-64 w-full">
            {pieData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={pieData}
                    cx="50%"
                    cy="50%"
                    innerRadius={55}
                    outerRadius={85}
                    paddingAngle={4}
                    dataKey="value"
                  >
                    {pieData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip 
                    formatter={(val) => [`${val} scans`, 'Volume']}
                    contentStyle={{ backgroundColor: '#111827', borderColor: '#374151', borderRadius: '8px', color: '#fff', fontSize: '12px' }}
                  />
                  <Legend wrapperStyle={{ fontSize: '12px' }} />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-400">
                No scan data logged yet.
              </div>
            )}
          </div>
        </div>

        {/* Top Triggered Indicators */}
        <div className="cyber-card p-6 bg-white dark:bg-slate-900">
          <h3 className="font-bold text-base text-slate-900 dark:text-white mb-2">
            Most Frequently Triggered Indicators
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
            Prevalent behavioral signals discovered during scanning cycles.
          </p>

          <div className="space-y-3">
            {telemetry.top_indicators && telemetry.top_indicators.length > 0 ? (
              telemetry.top_indicators.map((ind, idx) => (
                <div key={idx} className="flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-700 dark:text-slate-300 truncate max-w-xs">
                    {ind.name}
                  </span>
                  <div className="flex items-center space-x-2">
                    <div className="w-24 bg-slate-100 dark:bg-slate-800 h-2 rounded-full overflow-hidden">
                      <div 
                        className="bg-blue-600 h-full rounded-full" 
                        style={{ width: `${Math.min(100, ind.count * 15)}%` }}
                      />
                    </div>
                    <span className="font-mono text-slate-500 font-bold min-w-[24px] text-right">
                      {ind.count}
                    </span>
                  </div>
                </div>
              ))
            ) : (
              <div className="py-12 text-center text-xs text-slate-400">
                No threat indicators logged yet.
              </div>
            )}
          </div>
        </div>

      </div>

      {/* Covariate Feature Distribution Drift Monitor */}
      <div className="cyber-card p-6 bg-white dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div>
            <h3 className="font-bold text-base text-slate-900 dark:text-white flex items-center space-x-2">
              <TrendingDown className="w-4 h-4 text-indigo-500" />
              <span>Covariate Feature Drift Monitor</span>
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Compares the latest {telemetry.drift_sample_count || 0} live scan feature vectors against baseline training distribution (standardized z-shift).
            </p>
          </div>
          <span className={`px-3 py-1 rounded-full text-xs font-bold border ${
            telemetry.drift_status === 'HIGH_DRIFT'
              ? 'bg-rose-500/15 text-rose-500 border-rose-500/30'
              : telemetry.drift_status === 'MODERATE_DRIFT'
              ? 'bg-amber-500/15 text-amber-500 border-amber-500/30'
              : 'bg-emerald-500/15 text-emerald-500 border-emerald-500/30'
          }`}>
            Status: {telemetry.drift_status || 'NORMAL'}
          </span>
        </div>

        {telemetry.top_drifting_features && telemetry.top_drifting_features.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 font-semibold uppercase">
                <tr>
                  <th className="p-2.5">Feature Name</th>
                  <th className="p-2.5">Train Baseline Mean</th>
                  <th className="p-2.5">Recent Live Mean</th>
                  <th className="p-2.5">Z-Shift Magnitude</th>
                  <th className="p-2.5">Drift Band</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono">
                {telemetry.top_drifting_features.map((item) => (
                  <tr key={item.feature} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="p-2.5 font-semibold text-slate-800 dark:text-slate-200">{item.feature}</td>
                    <td className="p-2.5 text-slate-500">{item.train_mean.toFixed(3)}</td>
                    <td className="p-2.5 text-slate-700 dark:text-slate-300">{item.recent_mean.toFixed(3)}</td>
                    <td className="p-2.5 font-bold">{item.z_shift.toFixed(3)}σ</td>
                    <td className="p-2.5">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                        item.status === 'HIGH'
                          ? 'bg-rose-500/15 text-rose-500'
                          : item.status === 'MEDIUM'
                          ? 'bg-amber-500/15 text-amber-500'
                          : 'bg-emerald-500/15 text-emerald-500'
                      }`}>
                        {item.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="py-8 text-center text-xs text-slate-400">
            Perform URL scans to accumulate feature telemetry for drift analysis.
          </div>
        )}
      </div>

    </div>
  );
}
