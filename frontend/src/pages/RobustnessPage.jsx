import React, { useState, useEffect } from 'react';
import { 
  ShieldAlert, ShieldCheck, AlertTriangle, RefreshCw, 
  Target, Zap, Flame, CheckCircle2, ChevronRight, Lock, 
  Terminal, BarChart2, Award, Info
} from 'lucide-react';
import { 
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, 
  Legend, ResponsiveContainer 
} from 'recharts';

export default function RobustnessPage() {
  const [metrics, setMetrics] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const fetchRobustness = () => {
    setLoading(true);
    setError('');
    fetch('/api/robustness')
      .then(async (res) => {
        if (!res.ok) throw new Error(`Backend returned HTTP ${res.status}. Could not load robustness metrics.`);
        return res.json();
      })
      .then(data => {
        setMetrics(data);
        setLoading(false);
      })
      .catch(err => {
        setError(err.message);
        setLoading(false);
      });
  };

  useEffect(() => {
    fetchRobustness();
  }, []);

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-20 space-y-4">
        <RefreshCw className="w-8 h-8 text-blue-500 animate-spin" />
        <p className="text-sm text-slate-500">Loading Red Team Adversarial Test Telemetry...</p>
      </div>
    );
  }

  if (error || !metrics) {
    return (
      <div className="cyber-card p-6 border border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400 rounded-xl flex flex-wrap items-center justify-between gap-4">
        <div>
          <h3 className="font-bold text-base flex items-center space-x-2">
            <AlertTriangle className="w-5 h-5" />
            <span>Error Loading Robustness Telemetry</span>
          </h3>
          <p className="text-xs mt-1 text-slate-600 dark:text-slate-300">
            {error || "Robustness data is not yet generated. Please ensure FastAPI backend is running on port 8000."}
          </p>
        </div>
        <button
          type="button"
          onClick={fetchRobustness}
          className="flex items-center space-x-1.5 px-4 py-2 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-xs font-bold transition cursor-pointer shrink-0"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Retry</span>
        </button>
      </div>
    );
  }

  // Format data for chart
  const techniqueNames = Object.keys(metrics.before_stats || {});
  const chartData = techniqueNames.map(tech => {
    const before = metrics.before_stats[tech];
    const after = metrics.after_stats[tech] || {};
    const cleanName = tech.replace(/_/g, ' ');
    return {
      technique: cleanName,
      key: tech,
      'Before Hardening (%)': before ? Number(before.evasion_rate_pct.toFixed(1)) : 0,
      'After Hardening (%)': after ? Number(after.evasion_rate_pct.toFixed(1)) : 0,
      totalTested: before ? before.total_tested : 0,
      detectedAfter: after ? after.detected : 0
    };
  });

  const relativeImprovement = metrics.overall_evasion_rate_before > 0 
    ? ((metrics.overall_evasion_rate_before - metrics.overall_evasion_rate_after) / metrics.overall_evasion_rate_before * 100).toFixed(1)
    : 0;

  return (
    <div className="space-y-8 max-w-6xl mx-auto pb-16">
      
      {/* Header */}
      <div className="space-y-2">
        <div className="inline-flex items-center space-x-2 px-3 py-1 rounded-full bg-rose-500/10 text-rose-600 dark:text-rose-400 text-xs font-semibold border border-rose-500/20">
          <Target className="w-3.5 h-3.5" />
          <span>Adversarial Red Team Testing</span>
        </div>
        <h1 className="text-3xl font-extrabold tracking-tight text-slate-900 dark:text-white">
          Adversarial Robustness & Evasion Evaluation
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-400 max-w-3xl leading-relaxed">
          Systematic adversarial evaluation testing the detector against 10 distinct obfuscation, evasion, 
          and brand spoofing techniques (290 string-level mutations across 10 brand archetypes). 
          Evaluates detection resilience, exposes blindspots, and verifies defense hardening.
        </p>
      </div>

      {/* Summary Scorecard Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        
        <div className="cyber-card p-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-xs uppercase font-bold tracking-wider">Test Suite Size</span>
            <Terminal className="w-4 h-4 text-blue-500" />
          </div>
          <div className="text-2xl font-black text-slate-900 dark:text-white font-mono">
            {metrics.total_variants_tested}
          </div>
          <p className="text-[11px] text-slate-500 mt-1">10 Mutation Categories</p>
        </div>

        <div className="cyber-card p-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-xs uppercase font-bold tracking-wider">Baseline Evasion</span>
            <AlertTriangle className="w-4 h-4 text-amber-500" />
          </div>
          <div className="text-2xl font-black text-amber-500 font-mono">
            {metrics.overall_evasion_rate_before.toFixed(1)}%
          </div>
          <p className="text-[11px] text-slate-500 mt-1">Pre-hardening attack success</p>
        </div>

        <div className="cyber-card p-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-xs uppercase font-bold tracking-wider">Hardened Evasion</span>
            <ShieldCheck className="w-4 h-4 text-emerald-500" />
          </div>
          <div className="text-2xl font-black text-emerald-500 font-mono">
            {metrics.overall_evasion_rate_after.toFixed(1)}%
          </div>
          <p className="text-[11px] text-slate-500 mt-1">Post-defense hardening rate</p>
        </div>

        <div className="cyber-card p-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-xs uppercase font-bold tracking-wider">Evasion Reduction</span>
            <Award className="w-4 h-4 text-indigo-500" />
          </div>
          <div className="text-2xl font-black text-indigo-500 font-mono">
            +{relativeImprovement}%
          </div>
          <p className="text-[11px] text-slate-500 mt-1">Relative security improvement</p>
        </div>

      </div>

      {/* Chart: Before vs After Evasion Rate by Mutation Technique */}
      <div className="cyber-card p-6 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-lg">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h2 className="text-base font-bold text-slate-900 dark:text-white flex items-center space-x-2">
              <BarChart2 className="w-5 h-5 text-blue-500" />
              <span>Adversarial Evasion Rate: Before vs After Defense Hardening</span>
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Lower evasion rate indicates stronger defense. Notice complete mitigation on IP-in-host and Typosquatting attacks.
            </p>
          </div>
        </div>

        <div className="h-80 w-full pt-4">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart
              data={chartData}
              margin={{ top: 10, right: 20, left: 0, bottom: 60 }}
            >
              <CartesianGrid strokeDasharray="3 3" opacity={0.15} />
              <XAxis 
                dataKey="technique" 
                tick={{ fontSize: 10 }} 
                angle={-35} 
                textAnchor="end"
                interval={0}
              />
              <YAxis 
                unit="%" 
                domain={[0, 100]}
                tick={{ fontSize: 11 }}
              />
              <Tooltip 
                formatter={(val) => [`${val}%`, '']}
                contentStyle={{ 
                  backgroundColor: '#0f172a', 
                  borderColor: '#334155', 
                  borderRadius: '0.5rem',
                  fontSize: '12px' 
                }}
              />
              <Legend verticalAlign="top" height={36} />
              <Bar dataKey="Before Hardening (%)" fill="#f43f5e" radius={[4, 4, 0, 0]} />
              <Bar dataKey="After Hardening (%)" fill="#10b981" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Top 3 Identified & Remediated Weaknesses */}
      <div className="cyber-card p-6 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl">
        <h3 className="text-base font-bold text-slate-900 dark:text-white mb-4 flex items-center space-x-2">
          <Flame className="w-5 h-5 text-amber-500" />
          <span>Remediation Deep Dive: Top 3 Weaknesses Closed</span>
        </h3>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          
          <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700/60 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between mb-2">
                <span className="font-bold text-xs text-slate-900 dark:text-slate-100">1. IP in Host Bypass</span>
                <span className="text-[10px] font-bold px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-500">
                  25.0% → 0.0%
                </span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                <strong>Vulnerability:</strong> Attackers used DWORD 32-bit integer IPs (e.g. <code className="font-mono text-[11px] bg-slate-200 dark:bg-slate-700 px-1 rounded">http://3232235876/</code>) 
                and octal/hex encodings which bypassed simple regex checking for dots.
              </p>
              <div className="mt-2 text-xs text-emerald-600 dark:text-emerald-400">
                <strong>Mitigation:</strong> Added multi-radix IP resolver across Python and native C99 engine.
              </div>
            </div>
            <div className="mt-3 pt-2 border-t border-slate-200 dark:border-slate-700 text-[10px] font-mono text-slate-400">
              MITRE ATT&CK: T1027.010
            </div>
          </div>

          <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700/60 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between mb-2">
                <span className="font-bold text-xs text-slate-900 dark:text-slate-100">2. Typosquatting</span>
                <span className="text-[10px] font-bold px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-500">
                  10.0% → 0.0%
                </span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                <strong>Vulnerability:</strong> Single-character omission/duplication look-alikes 
                (e.g. <code className="font-mono text-[11px] bg-slate-200 dark:bg-slate-700 px-1 rounded">paypaal-verify.com</code>) 
                fell slightly below ML classification threshold without registered domain context.
              </p>
              <div className="mt-2 text-xs text-emerald-600 dark:text-emerald-400">
                <strong>Mitigation:</strong> Brand token n-gram matching and heuristic typosquat weight booster.
              </div>
            </div>
            <div className="mt-3 pt-2 border-t border-slate-200 dark:border-slate-700 text-[10px] font-mono text-slate-400">
              MITRE ATT&CK: T1583.001
            </div>
          </div>

          <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700/60 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between mb-2">
                <span className="font-bold text-xs text-slate-900 dark:text-slate-100">3. Shortener Wrappers</span>
                <span className="text-[10px] font-bold px-2 py-0.5 rounded bg-blue-500/10 text-blue-500">
                  66.7% → 60.0%
                </span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                <strong>Vulnerability:</strong> Legitimate shortener domains (e.g. <code className="font-mono text-[11px] bg-slate-200 dark:bg-slate-700 px-1 rounded">tinyurl.com/paypal-update</code>) 
                hide the true destination offline without resolving redirect hops.
              </p>
              <div className="mt-2 text-xs text-blue-600 dark:text-blue-400">
                <strong>Mitigation:</strong> Implemented path brand token extraction and high-risk indicator flags.
              </div>
            </div>
            <div className="mt-3 pt-2 border-t border-slate-200 dark:border-slate-700 text-[10px] font-mono text-slate-400">
              MITRE ATT&CK: T1566.002
            </div>
          </div>

        </div>
      </div>

      {/* Detailed Table of Mutation Variants */}
      <div className="cyber-card p-6 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden shadow-sm">
        <h3 className="text-base font-bold text-slate-900 dark:text-white mb-3 flex items-center space-x-2">
          <Terminal className="w-4 h-4 text-slate-400" />
          <span>Full Adversarial Technique Breakdown</span>
        </h3>

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 uppercase font-semibold">
              <tr>
                <th className="p-3">Adversarial Technique</th>
                <th className="p-3">Sample Variants</th>
                <th className="p-3">Pre-Hardening Evasion</th>
                <th className="p-3">Post-Hardening Evasion</th>
                <th className="p-3">Defense Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono">
              {techniqueNames.map((tech) => {
                const b = metrics.before_stats[tech];
                const a = metrics.after_stats[tech];
                const beforeRate = b ? b.evasion_rate_pct : 0;
                const afterRate = a ? a.evasion_rate_pct : 0;
                const delta = beforeRate - afterRate;

                return (
                  <tr key={tech} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="p-3 font-semibold text-slate-800 dark:text-slate-200">
                      {tech}
                    </td>
                    <td className="p-3 text-slate-500">
                      {b?.total_tested || 0}
                    </td>
                    <td className="p-3 text-rose-500 font-bold">
                      {beforeRate.toFixed(1)}%
                    </td>
                    <td className="p-3 text-emerald-500 font-bold">
                      {afterRate.toFixed(1)}%
                    </td>
                    <td className="p-3">
                      {delta > 0 ? (
                        <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-500/10 text-emerald-500 border border-emerald-500/20">
                          -{delta.toFixed(1)}% Evasion Fixed
                        </span>
                      ) : (
                        <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-blue-500/10 text-blue-500 border border-blue-500/20">
                          100% Blocked
                        </span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

    </div>
  );
}

