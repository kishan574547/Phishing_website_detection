import React, { useState, useEffect } from 'react';
import { 
  Search, Filter, ShieldAlert, ShieldCheck, AlertTriangle, 
  Check, RefreshCw, ThumbsDown, Clock, ChevronRight, X 
} from 'lucide-react';

export default function HistoryPage() {
  const [history, setHistory] = useState([]);
  const [loading, setLoading] = useState(true);
  const [searchTerm, setSearchTerm] = useState('');
  const [riskFilter, setRiskFilter] = useState('ALL');
  const [selectedScan, setSelectedScan] = useState(null);
  const [toastMessage, setToastMessage] = useState('');

  const loadHistory = () => {
    setLoading(true);
    const url = searchTerm ? `/api/history?search=${encodeURIComponent(searchTerm)}` : '/api/history';
    fetch(url)
      .then(async (res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
      })
      .then(data => setHistory(data.history || []))
      .catch(err => {
        console.error("Error loading scan history:", err);
        setToastMessage("Backend unavailable. Unable to load scan history.");
      })
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    loadHistory();
  }, [searchTerm]);

  const handleFeedback = async (analysisId, currentLabel) => {
    // If current predicted label is 1 (Phishing), the correction is 0 (Legitimate), and vice-versa
    const correctLabel = currentLabel === 1 ? 0 : 1;
    try {
      const res = await fetch('/api/feedback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ analysis_id: analysisId, correct_label: correctLabel })
      });
      const data = await res.json();
      if (res.ok) {
        setToastMessage(`Feedback saved! Marked as ${correctLabel === 1 ? 'Phishing' : 'Legitimate'}.`);
        loadHistory();
        setTimeout(() => setToastMessage(''), 3500);
      }
    } catch (err) {
      console.error("Feedback submission error:", err);
    }
  };

  const filteredHistory = history.filter(item => {
    if (riskFilter !== 'ALL' && item.risk_level !== riskFilter) {
      return false;
    }
    return true;
  });

  return (
    <div className="space-y-6 max-w-6xl mx-auto pb-16">
      
      {/* Toast Alert */}
      {toastMessage && (
        <div className="fixed bottom-6 right-6 z-50 p-4 rounded-xl bg-blue-600 text-white shadow-xl text-xs font-medium flex items-center space-x-2 animate-bounce">
          <Check className="w-4 h-4" />
          <span>{toastMessage}</span>
        </div>
      )}

      {/* Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-3xl font-extrabold tracking-tight text-slate-900 dark:text-white">
            Audit Scan History
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            Search past analyses, inspect structural features, and provide feedback on predictions.
          </p>
        </div>

        <button
          onClick={loadHistory}
          className="flex items-center space-x-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-700"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Refresh Audits</span>
        </button>
      </div>

      {/* Search and Filters */}
      <div className="cyber-card p-4 bg-white dark:bg-slate-900 flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 absolute left-3 top-3 text-slate-400" />
          <input
            type="text"
            placeholder="Search by URL substring..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full pl-9 pr-4 py-2 bg-slate-50 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg text-xs font-mono text-slate-900 dark:text-white focus:outline-none focus:ring-1 focus:ring-blue-500"
          />
        </div>

        <div className="flex items-center space-x-2">
          <Filter className="w-4 h-4 text-slate-400" />
          <select
            value={riskFilter}
            onChange={(e) => setRiskFilter(e.target.value)}
            className="bg-slate-50 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-800 dark:text-slate-200 focus:outline-none"
          >
            <option value="ALL">All Risk Levels</option>
            <option value="HIGH">High Risk Only</option>
            <option value="MEDIUM">Medium Risk Only</option>
            <option value="LOW">Low Risk Only</option>
          </select>
        </div>
      </div>

      {/* History Table */}
      <div className="cyber-card overflow-hidden bg-white dark:bg-slate-900">
        {loading ? (
          <div className="py-20 text-center text-slate-400 text-xs font-mono animate-pulse">
            Fetching scan history...
          </div>
        ) : filteredHistory.length === 0 ? (
          <div className="py-20 text-center text-slate-400 text-xs">
            No past scans match your current filter criteria.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-400 font-semibold uppercase">
                <tr>
                  <th className="p-3">ID</th>
                  <th className="p-3">Scanned URL</th>
                  <th className="p-3">Verdict</th>
                  <th className="p-3">Risk Score</th>
                  <th className="p-3">Findings</th>
                  <th className="p-3">Scan Time</th>
                  <th className="p-3 text-right">User Feedback</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {filteredHistory.map((scan) => {
                  const isPhish = scan.predicted_label === 1;
                  return (
                    <tr 
                      key={scan.id}
                      className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition"
                    >
                      <td className="p-3 font-mono text-slate-400">#{scan.id}</td>
                      <td className="p-3 font-mono truncate max-w-xs font-medium text-slate-800 dark:text-slate-200">
                        {scan.url}
                      </td>
                      <td className="p-3">
                        <span className={`px-2 py-0.5 rounded text-[11px] font-bold ${
                          scan.risk_level === 'HIGH'
                            ? 'bg-rose-500/10 text-rose-500 border border-rose-500/20'
                            : scan.risk_level === 'MEDIUM'
                            ? 'bg-amber-500/10 text-amber-500 border border-amber-500/20'
                            : 'bg-emerald-500/10 text-emerald-500 border border-emerald-500/20'
                        }`}>
                          {scan.verdict}
                        </span>
                      </td>
                      <td className="p-3 font-mono font-bold">
                        {scan.risk_score}/100
                      </td>
                      <td className="p-3 text-slate-500">
                        {scan.indicators?.length || 0} indicator(s)
                      </td>
                      <td className="p-3 text-slate-400 whitespace-nowrap text-[11px]">
                        {new Date(scan.created_at).toLocaleString()}
                      </td>
                      <td className="p-3 text-right">
                        {scan.is_corrected ? (
                          <span className="inline-flex items-center space-x-1 text-[11px] font-semibold text-blue-600 dark:text-blue-400 bg-blue-500/10 px-2 py-0.5 rounded">
                            <Check className="w-3 h-3" />
                            <span>Corrected ({scan.feedback_label === 1 ? 'Phish' : 'Legit'})</span>
                          </span>
                        ) : (
                          <button
                            onClick={() => handleFeedback(scan.id, scan.predicted_label)}
                            className="inline-flex items-center space-x-1 text-[11px] font-medium text-slate-500 hover:text-rose-500 border border-slate-200 dark:border-slate-700 hover:border-rose-500/40 px-2.5 py-1 rounded transition"
                            title={`Flag this prediction as false ${isPhish ? 'positive' : 'negative'}`}
                          >
                            <ThumbsDown className="w-3 h-3" />
                            <span>Mark Incorrect</span>
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

    </div>
  );
}
