import React, { useState, useEffect } from 'react';
import { 
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, 
  Legend, ResponsiveContainer, Cell 
} from 'recharts';
import { Trophy, CheckCircle, BarChart3, HelpCircle, Layers, ShieldCheck, Zap, RefreshCw, AlertTriangle } from 'lucide-react';

export default function ModelPerformancePage() {
  const [metrics, setMetrics] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [activeModelTab, setActiveModelTab] = useState('Random Forest');

  const fetchMetrics = () => {
    setLoading(true);
    setError('');
    fetch('/api/metrics')
      .then(async (res) => {
        if (!res.ok) throw new Error(`Backend returned HTTP ${res.status}. Could not load model metrics.`);
        return res.json();
      })
      .then(data => {
        setMetrics(data);
        if (data.champion_model) {
          setActiveModelTab(data.champion_model);
        }
      })
      .catch(err => setError(err.message || "Error loading metrics."))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    fetchMetrics();
  }, []);

  if (loading) {
    return (
      <div className="py-24 text-center text-slate-500 font-mono text-sm animate-pulse">
        Loading ML model telemetry and evaluation artifacts...
      </div>
    );
  }

  if (error || !metrics || !metrics.models) {
    return (
      <div className="cyber-card p-6 border border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400 rounded-xl flex flex-wrap items-center justify-between gap-4">
        <div>
          <h3 className="font-bold text-base flex items-center space-x-2">
            <AlertTriangle className="w-5 h-5" />
            <span>Error Loading Model Evaluation Metrics</span>
          </h3>
          <p className="text-xs mt-1 text-slate-600 dark:text-slate-300">
            {error || "No evaluation metrics found. Please ensure the FastAPI backend is running on port 8000."}
          </p>
        </div>
        <button
          type="button"
          onClick={fetchMetrics}
          className="flex items-center space-x-1.5 px-4 py-2 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-xs font-bold transition cursor-pointer shrink-0"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Retry</span>
        </button>
      </div>
    );
  }

  // Prepare chart comparison data
  const modelNames = Object.keys(metrics.models);
  const modelColors = ['#3b82f6', '#10b981', '#f59e0b', '#8b5cf6', '#ec4899', '#06b6d4'];
  const chartData = [
    { metric: 'Accuracy', ...Object.fromEntries(Object.entries(metrics.models).map(([k, v]) => [k, v.test_metrics.accuracy])) },
    { metric: 'Precision', ...Object.fromEntries(Object.entries(metrics.models).map(([k, v]) => [k, v.test_metrics.precision])) },
    { metric: 'Recall (Phish)', ...Object.fromEntries(Object.entries(metrics.models).map(([k, v]) => [k, v.test_metrics.recall])) },
    { metric: 'F1-Score', ...Object.fromEntries(Object.entries(metrics.models).map(([k, v]) => [k, v.test_metrics.f1])) },
    { metric: 'ROC-AUC', ...Object.fromEntries(Object.entries(metrics.models).map(([k, v]) => [k, v.test_metrics.roc_auc])) },
    { metric: 'PR-AUC', ...Object.fromEntries(Object.entries(metrics.models).map(([k, v]) => [k, v.test_metrics.pr_auc ?? v.test_metrics.roc_auc])) },
  ];

  const currentModelData = metrics.models[activeModelTab];
  const cm = currentModelData?.confusion_matrix || [[0, 0], [0, 0]];
  const tn = cm[0][0];
  const fp = cm[0][1];
  const fn = cm[1][0];
  const tp = cm[1][1];

  return (
    <div className="space-y-8 max-w-6xl mx-auto pb-16">
      
      {/* Title */}
      <div>
        <h1 className="text-3xl font-extrabold tracking-tight text-slate-900 dark:text-white">
          Machine Learning Evaluation & Diagnostics
        </h1>
        <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
          Rigorous benchmarking on held-out test data ({(metrics.models[metrics.champion_model]?.confusion_matrix?.flat().reduce((a, b) => a + b, 0) || 'held-out')} URLs) with zero registered domain leakage.
        </p>
      </div>

      {/* Champion Model Callout */}
      <div className="cyber-card p-6 bg-gradient-to-br from-blue-600/10 via-indigo-600/5 to-cyan-500/10 border-blue-500/30">
        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
          <div className="flex items-center space-x-3">
            <div className="w-12 h-12 rounded-xl bg-blue-600 text-white flex items-center justify-center shadow-lg shadow-blue-500/30 shrink-0">
              <Trophy className="w-6 h-6" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs uppercase font-bold tracking-wider text-blue-600 dark:text-blue-400">
                  Selected Champion Model
                </span>
                <span className="text-xs font-bold px-2 py-0.5 rounded-full bg-emerald-500/20 text-emerald-600 dark:text-emerald-400 border border-emerald-500/30">
                  Production Active
                </span>
                {metrics.model_version && (
                  <span className="text-[11px] font-mono font-semibold px-2 py-0.5 rounded-full bg-blue-500/15 text-blue-600 dark:text-blue-300 border border-blue-500/25">
                    {metrics.model_version}
                    {metrics.trained_at ? ` · Trained on ${String(metrics.trained_at).slice(0, 10)}` : ''}
                  </span>
                )}
              </div>
              <h2 className="text-2xl font-black text-slate-900 dark:text-white">
                {metrics.champion_model}
              </h2>
            </div>
          </div>
          
          <div className="flex flex-wrap gap-6 text-right sm:text-right">
            <div>
              <span className="text-xs text-slate-500 block">Test Accuracy</span>
              <span className="text-2xl font-mono font-bold text-blue-600 dark:text-blue-400">
                {(metrics.models[metrics.champion_model]?.test_metrics.accuracy * 100).toFixed(2)}%
              </span>
            </div>
            <div>
              <span className="text-xs text-slate-500 block">Phish Recall</span>
              <span className="text-2xl font-mono font-bold text-slate-900 dark:text-white">
                {(metrics.models[metrics.champion_model]?.test_metrics.recall * 100).toFixed(1)}%
              </span>
            </div>
            <div>
              <span className="text-xs text-slate-500 block">F1-Score</span>
              <span className="text-2xl font-mono font-bold text-slate-900 dark:text-white">
                {(metrics.models[metrics.champion_model]?.test_metrics.f1 * 100).toFixed(1)}%
              </span>
            </div>
            <div>
              <span className="text-xs text-slate-500 block">ROC-AUC</span>
              <span className="text-2xl font-mono font-bold text-slate-900 dark:text-white">
                {(metrics.models[metrics.champion_model]?.test_metrics.roc_auc * 100).toFixed(1)}%
              </span>
            </div>
          </div>
        </div>

        <p className="mt-4 text-xs text-slate-600 dark:text-slate-300 leading-relaxed border-t border-slate-200 dark:border-slate-800/80 pt-3">
          <strong>Justification: </strong>
          {metrics.selection_justification}
        </p>
      </div>

      {/* Comparison Table */}
      <div className="cyber-card p-6 bg-white dark:bg-slate-900">
        <h3 className="font-bold text-base text-slate-900 dark:text-white mb-3">
          Held-Out Test Set Performance Comparison
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 font-semibold uppercase">
              <tr>
                <th className="p-3">Model Architecture</th>
                <th className="p-3">Accuracy</th>
                <th className="p-3">Precision</th>
                <th className="p-3">Recall (Phish)</th>
                <th className="p-3">F1-Score</th>
                <th className="p-3">ROC-AUC</th>
                <th className="p-3">PR-AUC</th>
                <th className="p-3">Train Time</th>
                <th className="p-3">Latency p50</th>
                <th className="p-3">F1 Gap</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono">
              {Object.entries(metrics.models)
                .sort((a, b) => (b[1]?.test_metrics?.accuracy ?? 0) - (a[1]?.test_metrics?.accuracy ?? 0))
                .map(([name, data]) => {
                const isChampion = name === metrics.champion_model;
                return (
                  <tr 
                    key={name}
                    className={isChampion ? 'bg-blue-50/50 dark:bg-blue-500/5 font-semibold' : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'}
                  >
                    <td className="p-3 font-sans flex items-center space-x-2">
                      <span>{name}</span>
                      {isChampion && (
                        <span className="px-1.5 py-0.5 rounded text-[10px] bg-blue-600 text-white font-mono">
                          CHAMPION
                        </span>
                      )}
                    </td>
                    <td className="p-3">{(data.test_metrics.accuracy * 100).toFixed(2)}%</td>
                    <td className="p-3">{(data.test_metrics.precision * 100).toFixed(2)}%</td>
                    <td className="p-3 text-emerald-600 dark:text-emerald-400 font-bold">
                      {(data.test_metrics.recall * 100).toFixed(2)}%
                    </td>
                    <td className="p-3 text-blue-600 dark:text-blue-400 font-bold">
                      {(data.test_metrics.f1 * 100).toFixed(2)}%
                    </td>
                    <td className="p-3">{(data.test_metrics.roc_auc * 100).toFixed(2)}%</td>
                    <td className="p-3">{((data.test_metrics.pr_auc ?? 0) * 100).toFixed(2)}%</td>
                    <td className="p-3 text-slate-500">{(data.training_time_sec ?? 0).toFixed(2)}s</td>
                    <td className="p-3 text-slate-500">{(data.inference_latency_ms ?? 0).toFixed(2)}ms</td>
                    <td className="p-3 text-slate-500">
                      {(data.overfit_gap?.f1_gap * 100).toFixed(2)}%
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Metrics Grouped Bar Chart */}
      <div className="cyber-card p-6 bg-white dark:bg-slate-900">
        <h3 className="font-bold text-base text-slate-900 dark:text-white mb-4">
          Comparative Evaluation Across Diagnostic Metrics
        </h3>
        <div className="h-80 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={chartData} margin={{ top: 10, right: 20, left: -10, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" opacity={0.2} />
              <XAxis dataKey="metric" stroke="#888888" fontSize={12} />
              <YAxis domain={[0.85, 1.0]} stroke="#888888" fontSize={12} tickFormatter={(v) => `${(v * 100).toFixed(0)}%`} />
              <Tooltip 
                formatter={(val) => `${(val * 100).toFixed(2)}%`}
                contentStyle={{ backgroundColor: '#111827', borderColor: '#374151', borderRadius: '8px', color: '#fff', fontSize: '12px' }}
              />
              <Legend wrapperStyle={{ fontSize: '12px' }} />
              {modelNames.map((mName, idx) => (
                <Bar key={mName} dataKey={mName} fill={modelColors[idx % modelColors.length]} radius={[4, 4, 0, 0]} />
              ))}
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Interactive Confusion Matrix & Overfitting Gap */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        
        {/* Confusion Matrix Card */}
        <div className="cyber-card p-6 bg-white dark:bg-slate-900">
          <div className="flex items-center justify-between mb-4">
            <h3 className="font-bold text-base text-slate-900 dark:text-white">
              Confusion Matrix Heatmap
            </h3>
            <select
              value={activeModelTab}
              onChange={(e) => setActiveModelTab(e.target.value)}
              className="text-xs bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg px-2.5 py-1 text-slate-800 dark:text-slate-200"
            >
              {Object.keys(metrics.models).map((m) => (
                <option key={m} value={m}>{m}</option>
              ))}
            </select>
          </div>

          <div className="grid grid-cols-2 gap-3 text-center font-mono my-2">
            <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/20">
              <span className="text-2xl font-black text-emerald-600 dark:text-emerald-400 block">{tn}</span>
              <span className="text-[11px] font-sans text-slate-500">True Negatives (Legit Correct)</span>
            </div>
            <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/20">
              <span className="text-2xl font-black text-amber-500 block">{fp}</span>
              <span className="text-[11px] font-sans text-slate-500">False Positives (False Alarm)</span>
            </div>
            <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/20">
              <span className="text-2xl font-black text-rose-500 block">{fn}</span>
              <span className="text-[11px] font-sans text-slate-500">False Negatives (Missed Phish)</span>
            </div>
            <div className="p-4 rounded-xl bg-blue-500/10 border border-blue-500/20">
              <span className="text-2xl font-black text-blue-600 dark:text-blue-400 block">{tp}</span>
              <span className="text-[11px] font-sans text-slate-500">True Positives (Phish Blocked)</span>
            </div>
          </div>
          <p className="text-[11px] text-slate-400 text-center mt-3">
            Total Test Samples: {tn + fp + fn + tp} URLs
          </p>
        </div>

        {/* Overfitting Analysis & Diagnostic Checks */}
        <div className="cyber-card p-6 bg-white dark:bg-slate-900 flex flex-col justify-between">
          <div>
            <h3 className="font-bold text-base text-slate-900 dark:text-white mb-2">
              Overfitting & Generalization Diagnosis
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
              Evaluates generalization degradation between training cross-validation and held-out test groups.
            </p>

            <div className="space-y-3 text-xs">
              {Object.entries(metrics.models)
                .sort((a, b) => (b[1]?.test_metrics?.accuracy ?? 0) - (a[1]?.test_metrics?.accuracy ?? 0))
                .map(([name, data]) => {
                const gapPct = ((data.overfit_gap?.f1_gap ?? 0) * 100).toFixed(2);
                const trainF1 = data.train_metrics?.f1 !== undefined ? data.train_metrics.f1.toFixed(4) : 'N/A';
                const testF1 = data.test_metrics?.f1 !== undefined ? data.test_metrics.f1.toFixed(4) : 'N/A';
                const interp = data.overfit_gap?.interpretation || 'Generalization within bounds';
                return (
                  <div key={name} className="p-3 rounded-lg bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700">
                    <div className="flex justify-between font-bold text-slate-800 dark:text-slate-200">
                      <span>{name} Generalization Gap:</span>
                      <span className="text-emerald-500">{gapPct}% ({interp.split(' ')[0]})</span>
                    </div>
                    <p className="text-slate-500 mt-1 text-[11px]">
                      Train F1 ({trainF1}) vs Held-Out Test F1 ({testF1}). Zero domain overlap guarantees models did not memorize hostnames.
                    </p>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="mt-4 pt-3 border-t border-slate-100 dark:border-slate-800 flex items-center justify-between text-xs text-slate-500">
            <span>Stratified 5-Fold Cross Validation</span>
            <span className="font-mono text-emerald-500">Fixed Seed: 42</span>
          </div>
        </div>

      </div>

      {/* Zero-Day & Latency Benchmark Section */}
      {metrics.zero_day_evaluation && metrics.zero_day_evaluation.models && (
        <div className="cyber-card p-6 bg-white dark:bg-slate-900">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <div>
              <h3 className="font-bold text-base text-slate-900 dark:text-white">
                Cross-Dataset / Zero-Day Generalization &amp; Latency Benchmark
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {metrics.zero_day_evaluation.corpus_size} unseen URLs across {metrics.zero_day_evaluation.unique_domains} unseen domains (0 overlap with training set).
              </p>
            </div>
            <span className="text-[11px] font-mono px-2.5 py-1 rounded bg-emerald-500/10 text-emerald-500 border border-emerald-500/20">
              0 Shared Training Domains
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 font-semibold uppercase">
                <tr>
                  <th className="p-2.5">Model</th>
                  <th className="p-2.5">Zero-Day Acc</th>
                  <th className="p-2.5">Zero-Day Recall</th>
                  <th className="p-2.5">Zero-Day F1</th>
                  <th className="p-2.5">PR-AUC</th>
                  <th className="p-2.5">Latency p50 / p95</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono">
                {Object.entries(metrics.zero_day_evaluation.models).map(([mName, mVal]) => (
                  <tr key={mName} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="p-2.5 font-sans font-semibold">{mName}</td>
                    <td className="p-2.5">{(mVal.accuracy * 100).toFixed(2)}%</td>
                    <td className="p-2.5 text-emerald-500 font-bold">{(mVal.recall * 100).toFixed(2)}%</td>
                    <td className="p-2.5 text-blue-500 font-bold">{(mVal.f1 * 100).toFixed(2)}%</td>
                    <td className="p-2.5">{(mVal.pr_auc * 100).toFixed(2)}%</td>
                    <td className="p-2.5 text-slate-500">{mVal.latency_p50_ms} / {mVal.latency_p95_ms} ms</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Feature Importance Chart */}
      {metrics.top_features && metrics.top_features.length > 0 && (
        <div className="cyber-card p-6 bg-white dark:bg-slate-900">
          <h3 className="font-bold text-base text-slate-900 dark:text-white mb-2">
            Top 15 Feature Importances (Random Forest Gini Impurity)
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
            Highlights which lexical and domain characteristics most strongly signal social engineering traps.
          </p>

          <div className="h-80 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart 
                data={metrics.top_features} 
                layout="vertical"
                margin={{ top: 5, right: 30, left: 100, bottom: 5 }}
              >
                <CartesianGrid strokeDasharray="3 3" opacity={0.2} />
                <XAxis type="number" domain={[0, 'dataMax + 0.05']} stroke="#888888" fontSize={11} />
                <YAxis dataKey="feature" type="category" stroke="#888888" fontSize={11} />
                <Tooltip 
                  formatter={(val) => val.toFixed(4)}
                  contentStyle={{ backgroundColor: '#111827', borderColor: '#374151', borderRadius: '8px', color: '#fff', fontSize: '12px' }}
                />
                <Bar dataKey="importance" fill="#06b6d4" radius={[0, 4, 4, 0]}>
                  {metrics.top_features.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={index < 3 ? '#3b82f6' : '#06b6d4'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}

    </div>
  );
}
