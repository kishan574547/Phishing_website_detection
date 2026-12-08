import React, { useState, useEffect } from 'react';
import { Flag, ShieldCheck, Loader2, AlertTriangle } from 'lucide-react';
import ReportChannelsFlow from './ReportChannelsFlow';
import { FALLBACK_CHANNELS_DATA } from './reportUtils';

export default function ReportFraudPage() {
  const [channelsData, setChannelsData] = useState(FALLBACK_CHANNELS_DATA);
  const [channelsLoading, setChannelsLoading] = useState(true);
  const [channelsNotice, setChannelsNotice] = useState('');

  const [historyScans, setHistoryScans] = useState([]);
  const [selectedScanId, setSelectedScanId] = useState('');
  const [historyLoading, setHistoryLoading] = useState(true);
  const [historyError, setHistoryError] = useState('');

  useEffect(() => {
    setChannelsLoading(true);
    fetch('/api/plus/report-channels')
      .then((res) => (res.ok ? res.json() : Promise.reject(new Error(`HTTP ${res.status}`))))
      .then((data) => {
        if (data?.countries) {
          setChannelsData(data);
          setChannelsNotice('');
        }
      })
      .catch(() => {
        setChannelsNotice('Loaded offline built-in reporting channel directory.');
      })
      .finally(() => setChannelsLoading(false));

    setHistoryLoading(true);
    fetch('/api/history?limit=15')
      .then((res) => (res.ok ? res.json() : Promise.reject(new Error(`HTTP ${res.status}`))))
      .then((data) => {
        const list = data?.history || [];
        setHistoryScans(list);
        if (list.length > 0) {
          setSelectedScanId(String(list[0].id));
        }
        setHistoryError('');
      })
      .catch((err) => {
        setHistoryError(`Could not load recent scan history (${err.message}). Run a scan first or check API authentication.`);
      })
      .finally(() => setHistoryLoading(false));
  }, []);

  const selectedScan =
    historyScans.find((s) => String(s.id) === String(selectedScanId)) || null;

  return (
    <div className="space-y-6 max-w-5xl mx-auto">
      {/* Header Card */}
      <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <span className="inline-flex items-center space-x-1.5 text-xs font-bold uppercase tracking-wider px-2.5 py-1 rounded-full bg-blue-500/10 text-blue-700 dark:text-blue-300 border border-blue-500/25">
              <Flag className="w-3.5 h-3.5" />
              <span>Official Cybercrime Reporting Directory</span>
            </span>
            <h1 className="text-2xl sm:text-3xl font-extrabold text-slate-900 dark:text-white mt-2">
              Report Fraud &amp; Suspicious Threats
            </h1>
            <p className="text-sm text-slate-700 dark:text-slate-300 mt-1.5">
              These buttons open official government websites. PhishShield does not file complaints for you and is not affiliated with the government.
            </p>
          </div>
          <div className="inline-flex items-center space-x-2 text-xs font-semibold px-3 py-2 rounded-xl bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border border-emerald-500/25 shrink-0">
            <ShieldCheck className="w-4 h-4" />
            <span>Zero Auto-Submission</span>
          </div>
        </div>

        {channelsNotice && (
          <div className="mt-3 text-xs text-amber-700 dark:text-amber-300 flex items-center space-x-1.5">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
            <span>{channelsNotice}</span>
          </div>
        )}
      </div>

      {/* Main Flow Card */}
      <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 sm:p-6 shadow-sm">
        {channelsLoading ? (
          <div className="py-10 text-center text-sm text-slate-500">
            <Loader2 className="w-6 h-6 animate-spin mx-auto mb-2 text-blue-500" />
            Loading official reporting channels...
          </div>
        ) : (
          <ReportChannelsFlow
            channelsData={channelsData}
            selectedScan={selectedScan}
            scanChoices={historyScans}
            onSelectScanId={(id) => setSelectedScanId(id)}
            historyLoading={historyLoading}
            historyError={historyError}
          />
        )}
      </div>

      {/* Verification Footer Note */}
      <p className="text-center text-xs font-semibold text-slate-600 dark:text-slate-400 pb-2">
        Always check the address bar shows the official .gov.in domain before entering any details.
      </p>
    </div>
  );
}
