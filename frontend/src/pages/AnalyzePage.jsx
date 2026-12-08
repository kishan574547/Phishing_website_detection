import React, { useState, useEffect, useCallback } from 'react';
import { 
  ShieldAlert, ShieldCheck, AlertTriangle, AlertOctagon, 
  CheckCircle2, ChevronDown, ChevronUp, 
  Sparkles, RefreshCw, Upload, Globe, Bug, ArrowRight,
  Smartphone, Flame, Tag, Layers, Download, WifiOff, QrCode, ExternalLink
} from 'lucide-react';
import RiskGauge from '../components/RiskGauge';
import ReportThreatButton from '../plus/report/ReportThreatButton';

// Offline-first fallback benchmark URLs so demo samples are always visible immediately
const DEFAULT_SAMPLE_URLS = {
  phishing: [
    {
      name: "PayPal Brand Impersonation in Subdomain",
      url: "http://paypal.com.account-update.xyz/login.php?cmd=verify",
      tactic: "Authority Impersonation & Credential Harvesting"
    },
    {
      name: "Apple ID Billing Verification Phish",
      url: "https://appleid.apple.com.verify-billing-notice.com/account/login",
      tactic: "Deceptive Subdomain Mimicry"
    },
    {
      name: "Chase Online Banking Auth Trap",
      url: "http://chaseonline-banking-auth.xyz/signin?token=93821",
      tactic: "Financial Credential Harvesting"
    },
    {
      name: "Wells Fargo Customer Support Phish",
      url: "http://wellsfargocustomersupport.top/verify.html",
      tactic: "Support Impersonation & Suspicious TLD"
    },
    {
      name: "Raw IP Address Banking Phish",
      url: "http://192.168.1.100/secure-bank-login/index.html",
      tactic: "Evasion & Non-DNS Hosting"
    },
    {
      name: "Binance Crypto Wallet Drainer Phish",
      url: "http://binance-account-recovery.support-verification.info/auth",
      tactic: "Urgency & Crypto Asset Theft"
    },
    {
      name: "Netflix Billing Renewal Lockout",
      url: "http://netflix-billing-renewal-help.cam/update/card",
      tactic: "Payment Card Theft & Suspicious TLD"
    },
    {
      name: "Google Drive Shared Document Phish",
      url: "https://google-drive-security-auth.cf/document/view?id=992",
      tactic: "Cloud Credential Harvesting"
    },
    {
      name: "MetaMask Recovery Seed Phrase Trap",
      url: "http://metamask-recovery-seed-phrase.click/import/vault.php",
      tactic: "Private Key / Seed Extraction"
    },
    {
      name: "Bank of America Account Alert Scam",
      url: "http://bankofamerica-alert-account-lock.vip/login/index.html",
      tactic: "Fear-Induced Panic & Urgency"
    }
  ],
  legitimate: [
    {
      name: "Google Search Engine",
      url: "https://www.google.com/search?q=machine+learning+security",
      category: "Search & Tech"
    },
    {
      name: "Wikipedia Cybersecurity Article",
      url: "https://en.wikipedia.org/wiki/Phishing",
      category: "Reference & Encyclopedia"
    },
    {
      name: "Official GitHub Repository",
      url: "https://github.com/scikit-learn/scikit-learn",
      category: "Developer Platform"
    },
    {
      name: "Official Chase Bank Portal",
      url: "https://www.chase.com",
      category: "Verified Financial Institution"
    },
    {
      name: "Official PayPal Global Site",
      url: "https://www.paypal.com/us/home",
      category: "Verified Payment Provider"
    },
    {
      name: "Python Software Foundation Documentation",
      url: "https://docs.python.org/3/library/urllib.parse.html",
      category: "Technical Documentation"
    },
    {
      name: "Massachusetts Institute of Technology (MIT)",
      url: "https://web.mit.edu/education",
      category: "Academic Institution (.edu)"
    },
    {
      name: "World Health Organization (WHO)",
      url: "https://www.who.int/emergencies/disease-outbreak-news",
      category: "International Organization (.int)"
    },
    {
      name: "National Aeronautics and Space Administration (NASA)",
      url: "https://www.nasa.gov/missions",
      category: "Government Agency (.gov)"
    },
    {
      name: "Mozilla Developer Network (MDN Web Docs)",
      url: "https://developer.mozilla.org/en-US/docs/Web/Security",
      category: "Web Security Reference"
    }
  ]
};

async function parseJsonSafe(res) {
  const raw = await res.text();
  if (!raw) {
    throw new Error(`Backend service unavailable (HTTP ${res.status}). Ensure FastAPI server is running on port 8000.`);
  }
  try {
    return JSON.parse(raw);
  } catch {
    throw new Error(`Backend returned invalid response (HTTP ${res.status}). Ensure FastAPI server is running on port 8000.`);
  }
}

export default function AnalyzePage({ onScanCompleted }) {
  const [activeMode, setActiveMode] = useState('url'); // 'url' | 'message' | 'qr'
  const [urlInput, setUrlInput] = useState('');
  const [includeHtml, setIncludeHtml] = useState(false);
  const [enableRedirect, setEnableRedirect] = useState(false);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [errorMsg, setErrorMsg] = useState('');
  const [showFeatures, setShowFeatures] = useState(false);
  const [sampleUrls, setSampleUrls] = useState(DEFAULT_SAMPLE_URLS);
  const [activeTabSample, setActiveTabSample] = useState('phishing');
  const [backendOnline, setBackendOnline] = useState(true);
  const [batchFile, setBatchFile] = useState(null);
  const [batchResults, setBatchResults] = useState(null);

  // QR Scanner state
  const [qrLoading, setQrLoading] = useState(false);
  const [qrResult, setQrResult] = useState(null);
  const [qrError, setQrError] = useState('');
  const [qrFilename, setQrFilename] = useState('');
  const [messageInput, setMessageInput] = useState('');
  const [messageLoading, setMessageLoading] = useState(false);
  const [messageResult, setMessageResult] = useState(null);
  const [messageError, setMessageError] = useState('');

  // Sample SMS/WhatsApp messages for demo
  const sampleMessages = [
    {
      label: "Bank Account Suspension",
      text: "URGENT: Your Chase bank account has been suspended due to unauthorized login attempts. Verify your identity immediately at http://chase-security-verify.com/login or your account will be permanently closed within 24 hours."
    },
    {
      label: "Delivery Notification Trap",
      text: "Action required immediately! Your postal package #US8821 could not be delivered due to missing address info. Click here to confirm payment of $1.99 redelivery fee: http://fedx-package-claims.xyz/track"
    },
    {
      label: "Legitimate Corporate Invite",
      text: "Hi team, looking forward to tomorrow's project presentation at 10 AM. You can join via Google Meet at https://meet.google.com/xyz-abcd-efg. See you there!"
    }
  ];

  // Load benchmark test samples from API (with offline fallback intact)
  const loadSampleUrls = useCallback(() => {
    fetch('/api/sample-urls')
      .then(async (res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await parseJsonSafe(res);
        if (data?.phishing?.length && data?.legitimate?.length) {
          setSampleUrls(data);
        }
        setBackendOnline(true);
      })
      .catch((err) => {
        console.error("Could not fetch sample URLs from API, using bundled fallback:", err);
        setBackendOnline(false);
      });
  }, []);

  useEffect(() => {
    loadSampleUrls();
  }, [loadSampleUrls]);

  const handleAnalyze = async (targetUrl = null) => {
    const urlToScan = (typeof targetUrl === 'string' ? targetUrl : urlInput).trim();
    if (!urlToScan) {
      setErrorMsg("Please enter a URL to scan.");
      return;
    }
    setErrorMsg('');
    setLoading(true);
    setResult(null);

    try {
      const res = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: urlToScan, include_html: includeHtml, enable_redirect: enableRedirect })
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) {
        throw new Error(data.detail || "Analysis failed.");
      }
      setBackendOnline(true);
      setResult(data);
      if (onScanCompleted) onScanCompleted();
    } catch (err) {
      setErrorMsg(err.message || "Unable to connect to the backend analysis engine.");
    } finally {
      setLoading(false);
    }
  };

  const handleCsvUpload = async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    setBatchFile(file.name);
    setLoading(true);
    setErrorMsg('');

    const formData = new FormData();
    formData.append("file", file);

    try {
      const res = await fetch('/api/analyze/upload-csv', {
        method: 'POST',
        body: formData
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.detail || "Batch upload failed");
      setBackendOnline(true);
      setBatchResults(data);
      if (onScanCompleted) onScanCompleted();
    } catch (err) {
      setErrorMsg(err.message || "Batch upload failed.");
    } finally {
      setLoading(false);
      e.target.value = '';
    }
  };

  const handleMessageScan = async (sampleText = null) => {
    const textToScan = typeof sampleText === 'string' ? sampleText : messageInput;
    if (!textToScan.trim()) {
      setMessageError("Please enter message text to scan.");
      return;
    }
    setMessageError('');
    setMessageLoading(true);
    setMessageResult(null);

    try {
      const res = await fetch('/api/message-scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: textToScan, include_html: false })
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.detail || "Message scan failed.");
      setBackendOnline(true);
      setMessageResult(data);
    } catch (err) {
      setMessageError(err.message || "Message scan failed.");
    } finally {
      setMessageLoading(false);
    }
  };

  const handleQrUpload = async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    setQrFilename(file.name);
    setQrError('');
    setQrLoading(true);
    setQrResult(null);

    const formData = new FormData();
    formData.append("file", file);

    try {
      const res = await fetch('/api/qr-scan', {
        method: 'POST',
        body: formData
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.detail || "QR decoding failed.");
      setBackendOnline(true);
      setQrResult(data);
      if (data.analysis && onScanCompleted) onScanCompleted();
    } catch (err) {
      setQrError(err.message || "Failed to scan QR image.");
    } finally {
      setQrLoading(false);
      e.target.value = '';
    }
  };

  const handleExportReport = async () => {
    if (!result) return;
    if (result.id) {
      window.open(`/api/reports/export/${result.id}`, '_blank');
    } else {
      try {
        const res = await fetch('/api/reports/export-direct', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(result)
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const html = await res.text();
        const blob = new Blob([html], { type: 'text/html' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `Incident_Security_Report_${Date.now()}.html`;
        a.click();
        URL.revokeObjectURL(url);
      } catch (err) {
        setErrorMsg("Failed to export report: " + err.message);
      }
    }
  };

  const currentSamples = sampleUrls?.[activeTabSample] || [];

  return (
    <div className="space-y-8 max-w-5xl mx-auto pb-12">
      
      {/* Backend Connectivity Warning (if offline) */}
      {!backendOnline && (
        <div className="p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/30 text-amber-700 dark:text-amber-300 text-xs flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center space-x-2.5">
            <WifiOff className="w-4 h-4 shrink-0 text-amber-500" />
            <span>
              <strong>Backend API disconnected:</strong> Ensure FastAPI is running on <code className="font-mono px-1 py-0.5 rounded bg-amber-500/15">http://127.0.0.1:8000</code> to execute live scans.
            </span>
          </div>
          <button
            type="button"
            onClick={loadSampleUrls}
            className="px-3 py-1 rounded-lg bg-amber-600 hover:bg-amber-700 text-white font-semibold transition cursor-pointer shrink-0"
          >
            Reconnect Backend
          </button>
        </div>
      )}

      {/* Hero Header */}
      <div className="text-center space-y-2">
        <div className="inline-flex items-center space-x-2 px-3 py-1 rounded-full bg-blue-500/10 text-blue-600 dark:text-blue-400 text-xs font-semibold border border-blue-500/20">
          <Sparkles className="w-3.5 h-3.5" />
          <span>Multi-Layer ML + Threat Intel + MITRE ATT&CK Mapping</span>
        </div>
        <h1 className="text-3xl sm:text-4xl font-extrabold tracking-tight text-slate-900 dark:text-white">
          Social Engineering & Phishing Detection Platform
        </h1>
        <p className="text-sm sm:text-base text-slate-600 dark:text-slate-400 max-w-2xl mx-auto">
          Defensive countermeasure analyzing suspicious web links and smishing communications in real time with 
          calibrated ML, C99 lexical parsing, and psychological trigger detection.
        </p>

        {/* Mode Selector Tabs */}
        <div className="flex justify-center pt-2">
          <div className="inline-flex p-1 rounded-xl bg-slate-200/80 dark:bg-slate-800/80 border border-slate-300 dark:border-slate-700">
            <button
              type="button"
              onClick={() => setActiveMode('url')}
              className={`flex items-center space-x-2 px-4 py-2 rounded-lg text-xs font-bold transition cursor-pointer whitespace-nowrap ${
                activeMode === 'url'
                  ? 'bg-blue-600 text-white shadow'
                  : 'text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <Globe className="w-4 h-4 shrink-0" />
              <span>URL Scanner</span>
            </button>
            <button
              type="button"
              onClick={() => setActiveMode('message')}
              className={`flex items-center space-x-2 px-4 py-2 rounded-lg text-xs font-bold transition cursor-pointer whitespace-nowrap ${
                activeMode === 'message'
                  ? 'bg-blue-600 text-white shadow'
                  : 'text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <Smartphone className="w-4 h-4 shrink-0" />
              <span>SMS / WhatsApp Message Scanner</span>
            </button>
            <button
              type="button"
              onClick={() => setActiveMode('qr')}
              className={`flex items-center space-x-2 px-4 py-2 rounded-lg text-xs font-bold transition cursor-pointer whitespace-nowrap ${
                activeMode === 'qr'
                  ? 'bg-blue-600 text-white shadow'
                  : 'text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <QrCode className="w-4 h-4 shrink-0" />
              <span>QR Code Scanner</span>
            </button>
          </div>
        </div>
      </div>

      {/* URL SCANNER MODE */}
      {activeMode === 'url' && (
        <>
          {/* Main URL Input Card */}
          <div className="cyber-card p-6 shadow-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/90 rounded-2xl">
            <form onSubmit={(e) => { e.preventDefault(); handleAnalyze(); }} className="space-y-4">
              <div className="flex flex-col sm:flex-row gap-3">
                <div className="relative flex-1">
                  <div className="absolute inset-y-0 left-0 pl-4 flex items-center pointer-events-none text-slate-400">
                    <Globe className="w-5 h-5" />
                  </div>
                  <input
                    type="text"
                    id="url-input"
                    value={urlInput}
                    onChange={(e) => setUrlInput(e.target.value)}
                    placeholder="e.g. http://paypal.com.verify-billing.xyz/signin or https://example.com"
                    className="w-full pl-11 pr-4 py-3.5 bg-slate-50 dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700 rounded-xl text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500 text-sm font-mono transition"
                  />
                </div>
                <button
                  type="submit"
                  disabled={loading}
                  id="analyze-submit-button"
                  className="px-7 py-3.5 bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-500 hover:to-indigo-500 text-white font-bold text-sm rounded-xl shadow-lg shadow-blue-500/25 transition disabled:opacity-50 flex items-center justify-center space-x-2 shrink-0 cursor-pointer"
                >
                  {loading ? (
                    <>
                      <RefreshCw className="w-4 h-4 animate-spin shrink-0" />
                      <span>Scanning...</span>
                    </>
                  ) : (
                    <>
                      <span>Analyze URL</span>
                      <ArrowRight className="w-4 h-4 shrink-0" />
                    </>
                  )}
                </button>
              </div>

              {/* Options & Batch upload row */}
              <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-600 dark:text-slate-400 pt-1">
                <div className="flex flex-wrap items-center gap-4">
                  <label className="flex items-center space-x-2 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={includeHtml}
                      onChange={(e) => setIncludeHtml(e.target.checked)}
                      className="rounded border-slate-300 dark:border-slate-700 text-blue-600 focus:ring-blue-500 h-4 w-4"
                    />
                    <span>Static HTML DOM Inspection (Opt-In — Skipped when OFFLINE_MODE=True)</span>
                  </label>
                  <label className="flex items-center space-x-2 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={enableRedirect}
                      onChange={(e) => setEnableRedirect(e.target.checked)}
                      className="rounded border-slate-300 dark:border-slate-700 text-blue-600 focus:ring-blue-500 h-4 w-4"
                    />
                    <span>Redirect Chain Inspection (Opt-In, SSRF-Safe, Offline-Guarded)</span>
                  </label>
                </div>

                <label className="inline-flex items-center space-x-1.5 cursor-pointer px-3 py-1.5 rounded-lg border border-blue-500/30 bg-blue-500/10 text-blue-600 dark:text-blue-400 hover:bg-blue-500/20 font-semibold transition">
                  <Upload className="w-3.5 h-3.5 shrink-0" />
                  <span>{batchFile ? `Batch: ${batchFile}` : 'Batch Scan CSV File'}</span>
                  <input
                    type="file"
                    accept=".csv"
                    onChange={handleCsvUpload}
                    className="hidden"
                  />
                </label>
              </div>
            </form>

            {errorMsg && (
              <div className="mt-4 p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-600 dark:text-rose-400 text-xs flex items-center space-x-2">
                <AlertOctagon className="w-4 h-4 shrink-0" />
                <span>{errorMsg}</span>
              </div>
            )}
          </div>

          {/* Quick Benchmark Demo URLs */}
          <div className="cyber-card p-5 bg-slate-50 dark:bg-slate-900/60 border border-slate-200 dark:border-slate-800 rounded-2xl">
            <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
              <div className="flex items-center space-x-2">
                <span className="text-xs font-bold uppercase tracking-wider text-slate-600 dark:text-slate-300">
                  Instant Demo Benchmark Websites:
                </span>
              </div>
              <div className="flex space-x-1.5 bg-slate-200 dark:bg-slate-800 p-1 rounded-xl text-xs border border-slate-300 dark:border-slate-700">
                <button
                  type="button"
                  onClick={() => setActiveTabSample('phishing')}
                  className={`px-3.5 py-1.5 rounded-lg font-bold transition cursor-pointer whitespace-nowrap ${
                    activeTabSample === 'phishing'
                      ? 'bg-rose-600 text-white shadow-sm'
                      : 'text-slate-700 dark:text-slate-300 hover:bg-slate-300/60 dark:hover:bg-slate-700'
                  }`}
                >
                  Phishing Samples ({sampleUrls.phishing?.length || 0})
                </button>
                <button
                  type="button"
                  onClick={() => setActiveTabSample('legitimate')}
                  className={`px-3.5 py-1.5 rounded-lg font-bold transition cursor-pointer whitespace-nowrap ${
                    activeTabSample === 'legitimate'
                      ? 'bg-emerald-600 text-white shadow-sm'
                      : 'text-slate-700 dark:text-slate-300 hover:bg-slate-300/60 dark:hover:bg-slate-700'
                  }`}
                >
                  Legitimate Samples ({sampleUrls.legitimate?.length || 0})
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              {currentSamples.map((item, idx) => (
                <button
                  type="button"
                  key={idx}
                  onClick={() => {
                    setUrlInput(item.url);
                    handleAnalyze(item.url);
                  }}
                  className="flex items-center justify-between p-3 rounded-xl text-left bg-white dark:bg-slate-800/90 border border-slate-200 dark:border-slate-700/80 hover:border-blue-500 dark:hover:border-blue-500 hover:shadow-md transition group text-xs cursor-pointer"
                >
                  <div className="min-w-0 flex-1 pr-3">
                    <span className="font-bold text-slate-800 dark:text-slate-100 block truncate">
                      {item.name}
                    </span>
                    <span className="text-slate-500 dark:text-slate-400 font-mono text-[11px] truncate block mt-0.5">
                      {item.url}
                    </span>
                  </div>
                  <span className="shrink-0 text-[11px] px-2.5 py-1 rounded-lg font-mono font-bold bg-blue-600/10 text-blue-600 dark:text-blue-400 border border-blue-500/20 group-hover:bg-blue-600 group-hover:text-white transition whitespace-nowrap">
                    Test ↗
                  </span>
                </button>
              ))}
            </div>
          </div>

          {/* Batch CSV Results */}
          {batchResults && (
            <div className="cyber-card p-6 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl">
              <h3 className="font-bold text-base text-slate-900 dark:text-white mb-3">
                Batch Scan Results ({batchResults.scanned_count} URLs Processed)
              </h3>
              <div className="overflow-x-auto max-h-72">
                <table className="w-full text-xs text-left">
                  <thead className="bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 font-semibold uppercase">
                    <tr>
                      <th className="p-2.5">URL</th>
                      <th className="p-2.5">Verdict</th>
                      <th className="p-2.5">Risk Score</th>
                      <th className="p-2.5">Indicators</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {batchResults.results.map((r, i) => (
                      <tr key={i} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                        <td className="p-2.5 font-mono truncate max-w-xs">{r.url}</td>
                        <td className="p-2.5 font-semibold">
                          <span className={`px-2 py-0.5 rounded text-[11px] ${
                            r.label === 1 
                              ? 'bg-rose-500/10 text-rose-500 border border-rose-500/20' 
                              : 'bg-emerald-500/10 text-emerald-500 border border-emerald-500/20'
                          }`}>
                            {r.verdict}
                          </span>
                        </td>
                        <td className="p-2.5 font-mono font-bold">{r.risk_score}/100</td>
                        <td className="p-2.5 text-slate-500">{r.indicators?.length || 0} finding(s)</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Primary Scan Result Card */}
          {result && (
            <div className="cyber-card overflow-hidden border-2 border-slate-200 dark:border-slate-800 shadow-2xl bg-white dark:bg-slate-900 rounded-2xl">
              
              {/* Header Banner */}
              <div className={`p-4 text-white flex flex-wrap items-center justify-between gap-3 ${
                result.risk_level === 'HIGH' 
                  ? 'bg-gradient-to-r from-rose-600 to-red-700' 
                  : result.risk_level === 'MEDIUM'
                  ? 'bg-gradient-to-r from-amber-500 to-orange-600'
                  : 'bg-gradient-to-r from-emerald-600 to-teal-700'
              }`}>
                <div className="flex items-center space-x-3 min-w-0">
                  {result.risk_level === 'HIGH' ? (
                    <ShieldAlert className="w-7 h-7 shrink-0" />
                  ) : result.risk_level === 'MEDIUM' ? (
                    <AlertTriangle className="w-7 h-7 shrink-0" />
                  ) : (
                    <ShieldCheck className="w-7 h-7 shrink-0" />
                  )}
                  <div className="min-w-0">
                    <h2 className="text-xl font-bold tracking-tight">{result.verdict}</h2>
                    <p className="text-xs opacity-90 font-mono truncate max-w-md">{result.url}</p>
                  </div>
                </div>
                <div className="flex items-center space-x-4 shrink-0">
                  {(result.label === 1 || result.risk_level === 'HIGH') && <ReportThreatButton result={result} />}
                  <button
                    type="button"
                    onClick={handleExportReport}
                    className="flex items-center space-x-1.5 px-3.5 py-2 rounded-lg bg-white/20 hover:bg-white/30 text-white text-xs font-bold backdrop-blur transition shadow-sm cursor-pointer whitespace-nowrap border border-white/25"
                  >
                    <Download className="w-3.5 h-3.5 shrink-0" />
                    <span>Export PDF/HTML Report</span>
                  </button>
                  <div className="text-right">
                    <span className="text-2xl font-black font-mono">{result.risk_score}</span>
                    <span className="text-xs opacity-80 block">/ 100 Risk</span>
                  </div>
                </div>
              </div>

              <div className="p-6 grid grid-cols-1 md:grid-cols-3 gap-6 items-center">
                {/* Risk Gauge */}
                <div className="flex flex-col items-center justify-center border-b md:border-b-0 md:border-r border-slate-200 dark:border-slate-800 pb-4 md:pb-0">
                  <RiskGauge score={result.risk_score} level={result.risk_level} />
                  <div className="text-center mt-2">
                    <span className="text-xs text-slate-500 dark:text-slate-400">
                      Calibrated Phish Probability: <strong className="font-mono text-slate-800 dark:text-slate-200">{(result.probability * 100).toFixed(1)}%</strong>
                    </span>
                    <span className="block text-[10px] text-slate-400">
                      Threshold Applied: T* = {result.threshold_applied ?? 0.45}
                    </span>
                  </div>
                </div>

                {/* Warning & Advice */}
                <div className="md:col-span-2 space-y-4">
                  {/* HTML Skipped Offline Notice */}
                  {result.html_skipped_offline && (
                    <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 flex items-start space-x-2.5 text-xs text-amber-700 dark:text-amber-300">
                      <WifiOff className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
                      <div>
                        <strong>HTML DOM Fetch Skipped (OFFLINE_MODE=True):</strong> Remote HTML inspection was bypassed to uphold offline defensive boundaries.
                      </div>
                    </div>
                  )}

                  {/* Homoglyph / Confusable Notice */}
                  {result.homoglyph_analysis?.confusable_brand_match && (
                    <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 flex items-start space-x-2.5 text-xs text-rose-700 dark:text-rose-300">
                      <AlertTriangle className="w-4 h-4 text-rose-500 shrink-0 mt-0.5" />
                      <div>
                        <strong>Homoglyph / Visual Confusable Match:</strong> Token{' '}
                        <code className="font-mono">{result.homoglyph_analysis.confusable_brand_match.suspicious_token}</code>{' '}
                        normalizes to{' '}
                        <code className="font-mono">{result.homoglyph_analysis.confusable_brand_match.normalized_token}</code>{' '}
                        (mimicking <strong>{result.homoglyph_analysis.confusable_brand_match.matched_brand}</strong>).
                      </div>
                    </div>
                  )}

                  {/* Redirect Chain telemetry (when analyzed) */}
                  {result.redirect_analysis?.analyzed && (
                    <div className="p-3 rounded-xl bg-blue-500/10 border border-blue-500/30 flex items-start space-x-2.5 text-xs text-blue-700 dark:text-blue-300">
                      <ExternalLink className="w-4 h-4 text-blue-500 shrink-0 mt-0.5" />
                      <div>
                        <strong>Redirect Trace:</strong> {result.redirect_analysis.hop_count} hop(s),{' '}
                        {result.redirect_analysis.cross_domain_hops} cross-domain jump(s), final domain:{' '}
                        <code className="font-mono">{result.redirect_analysis.final_domain}</code>
                        {result.redirect_analysis.ssrf_blocked && (
                          <span className="ml-2 text-rose-500 font-bold">(SSRF Blocked)</span>
                        )}
                      </div>
                    </div>
                  )}

                  {/* Threat Intel Match Alert (if any) */}
                  {result.threat_intel_match?.match && (
                    <div className="p-3.5 rounded-xl bg-rose-500/10 border border-rose-500/30 flex items-start space-x-3">
                      <Bug className="w-5 h-5 text-rose-500 shrink-0 mt-0.5" />
                      <div>
                        <h4 className="text-sm font-bold text-rose-600 dark:text-rose-400">
                          Threat Intelligence Feed Match
                        </h4>
                        <p className="text-xs text-rose-700/80 dark:text-rose-300/80 mt-0.5">
                          {result.threat_intel_match.description} ({result.threat_intel_match.source})
                        </p>
                      </div>
                    </div>
                  )}

                  {/* Warning Advisory */}
                  <div className="space-y-1">
                    <h3 className="text-base font-bold text-slate-900 dark:text-white">
                      {result.warning?.headline}
                    </h3>
                    <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                      {result.warning?.summary}
                    </p>
                  </div>

                  {/* Action recommendations */}
                  <div>
                    <h4 className="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-2">
                      Recommended Immediate Security Actions:
                    </h4>
                    <ul className="space-y-1.5">
                      {result.warning?.recommended_actions?.map((act, idx) => (
                        <li key={idx} className="flex items-start space-x-2 text-xs text-slate-700 dark:text-slate-300">
                          <span className="text-blue-500 font-bold shrink-0">•</span>
                          <span>{act}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>
              </div>

              {/* MITRE ATT&CK & Social Engineering Framework Mapping */}
              <div className="border-t border-slate-200 dark:border-slate-800 p-6 bg-slate-50/70 dark:bg-slate-900/60">
                <div className="flex items-center justify-between mb-3">
                  <h3 className="text-sm font-bold text-slate-900 dark:text-white flex items-center space-x-2">
                    <Layers className="w-4 h-4 text-indigo-500" />
                    <span>MITRE ATT&CK® & Psychological Framework Mapping</span>
                  </h3>
                  <span className="text-[11px] font-mono text-slate-500">
                    Tactical Threat Classification
                  </span>
                </div>

                {/* MITRE ATT&CK Badges */}
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-semibold text-slate-500 dark:text-slate-400">ATT&CK Techniques:</span>
                    {result.mitre_techniques && result.mitre_techniques.length > 0 ? (
                      result.mitre_techniques.map((tech, idx) => {
                        const techId = tech.technique_id || tech.id;
                        const techName = tech.technique_name || tech.name;
                        const tacticLabel = tech.tactic || (tech.tactics ? tech.tactics.join(', ') : '');
                        return (
                          <span 
                            key={techId || idx} 
                            className="inline-flex items-center space-x-1.5 px-2.5 py-1 rounded-md bg-indigo-500/10 text-indigo-600 dark:text-indigo-400 border border-indigo-500/20 text-xs font-mono font-medium"
                            title={tacticLabel}
                          >
                            <Tag className="w-3 h-3 shrink-0" />
                            <span>{techId}: {techName}</span>
                          </span>
                        );
                      })
                    ) : (
                      <span className="text-xs text-slate-400">None mapped (Benign sample)</span>
                    )}
                  </div>

                  {/* Social Engineering Principles */}
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <span className="text-xs font-semibold text-slate-500 dark:text-slate-400">Psychological Principles:</span>
                    {result.social_engineering_principles && result.social_engineering_principles.length > 0 ? (
                      result.social_engineering_principles.map((principle) => (
                        <span 
                          key={principle} 
                          className="px-2.5 py-0.5 rounded-full bg-amber-500/10 text-amber-600 dark:text-amber-400 border border-amber-500/20 text-xs font-semibold"
                        >
                          {principle}
                        </span>
                      ))
                    ) : (
                      <span className="text-xs text-slate-400">None triggered</span>
                    )}
                  </div>
                </div>
              </div>

              {/* Top 5 Contributing Model Features (Explainability) */}
              {result.top_contributing_features && result.top_contributing_features.length > 0 && (
                <div className="border-t border-slate-200 dark:border-slate-800 p-6 bg-white dark:bg-slate-900">
                  <div className="flex items-center justify-between mb-3">
                    <h3 className="text-sm font-bold text-slate-900 dark:text-white flex items-center space-x-2">
                      <Sparkles className="w-4 h-4 text-amber-500" />
                      <span>Model Explainability: Top 5 Contributing Features</span>
                    </h3>
                    <span className="text-[11px] text-slate-500">
                      Normalized Feature Weight & Impact
                    </span>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
                    {result.top_contributing_features.map((feat, idx) => {
                      const isPhishingSignal = String(feat.direction || '').toLowerCase().includes('phish');
                      return (
                        <div 
                          key={idx} 
                          className={`p-3 rounded-xl border text-xs flex flex-col justify-between ${
                            isPhishingSignal
                              ? 'bg-rose-500/5 border-rose-500/25'
                              : 'bg-emerald-500/5 border-emerald-500/25'
                          }`}
                        >
                          <div>
                            <div className="flex items-center justify-between gap-1 mb-1">
                              <span className="font-mono font-bold text-[11px] truncate text-slate-800 dark:text-slate-200" title={feat.feature}>
                                {feat.feature_name || feat.feature}
                              </span>
                              <span className={`text-[9px] font-bold px-1.5 py-0.5 rounded uppercase shrink-0 ${
                                isPhishingSignal
                                  ? 'bg-rose-500/15 text-rose-500'
                                  : 'bg-emerald-500/15 text-emerald-500'
                              }`}>
                                {isPhishingSignal ? 'Phish' : 'Safe'}
                              </span>
                            </div>
                            <p className="text-[11px] text-slate-600 dark:text-slate-400 leading-tight mt-1">
                              {feat.description || feat.explanation}
                            </p>
                          </div>
                          <div className="mt-2 pt-1 border-t border-slate-200/50 dark:border-slate-700/50 flex justify-between font-mono text-[10px] text-slate-500 dark:text-slate-400">
                            <span>Val: <strong>{typeof feat.value === 'number' ? feat.value.toFixed(2) : feat.value}</strong></span>
                            <span>Wt: {typeof feat.contribution === 'number' ? feat.contribution.toFixed(3) : 'N/A'}</span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Social Engineering & Threat Indicators List */}
              <div className="border-t border-slate-200 dark:border-slate-800 p-6 bg-slate-50/50 dark:bg-slate-900/50">
                <div className="flex items-center justify-between mb-4">
                  <h3 className="text-sm font-bold text-slate-900 dark:text-white flex items-center space-x-2">
                    <ShieldAlert className="w-4 h-4 text-amber-500" />
                    <span>Detected Indicators ({result.indicators?.length || 0})</span>
                  </h3>
                  <span className="text-xs text-slate-500">
                    Structural & Behavioral Findings
                  </span>
                </div>

                {result.indicators && result.indicators.length > 0 ? (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    {result.indicators.map((ind, i) => (
                      <div 
                        key={i} 
                        className="p-3.5 rounded-xl bg-white dark:bg-slate-800/70 border border-slate-200 dark:border-slate-700/60 shadow-sm flex flex-col justify-between"
                      >
                        <div>
                          <div className="flex items-center justify-between mb-1.5">
                            <span className="font-bold text-xs text-slate-900 dark:text-slate-100">
                              {ind.name}
                            </span>
                            <span className={`text-[10px] font-bold px-2 py-0.5 rounded-full ${
                              ind.severity === 'CRITICAL' 
                                ? 'bg-rose-500/20 text-rose-500'
                                : ind.severity === 'HIGH'
                                ? 'bg-red-500/10 text-red-500'
                                : 'bg-amber-500/10 text-amber-500'
                            }`}>
                              {ind.severity}
                            </span>
                          </div>
                          <p className="text-xs text-slate-600 dark:text-slate-300 leading-normal">
                            {ind.explanation}
                          </p>
                        </div>
                        
                        <div className="mt-3 pt-2 border-t border-slate-100 dark:border-slate-700/50 flex items-center justify-between text-[11px]">
                          <span className="text-slate-400">Social Engineering Tactic:</span>
                          <span className="font-semibold text-blue-600 dark:text-blue-400 bg-blue-500/10 px-2 py-0.5 rounded">
                            {ind.social_engineering_tactic}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="text-center py-6 text-xs text-slate-500">
                    <CheckCircle2 className="w-6 h-6 text-emerald-500 mx-auto mb-1" />
                    <span>No high-risk malicious indicators detected for this URL.</span>
                  </div>
                )}
              </div>

              {/* Expandable Feature Details Section */}
              <div className="border-t border-slate-200 dark:border-slate-800">
                <button
                  type="button"
                  onClick={() => setShowFeatures(!showFeatures)}
                  className="w-full px-6 py-3.5 flex items-center justify-between bg-slate-100/60 dark:bg-slate-800/40 text-xs font-semibold text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition cursor-pointer"
                >
                  <span>Inspect All Extracted Feature Metrics ({Object.keys(result.features || {}).length} features)</span>
                  {showFeatures ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                </button>

                {showFeatures && (
                  <div className="p-6 bg-white dark:bg-slate-900 grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-3 text-xs font-mono">
                    {Object.entries(result.features || {}).map(([key, val]) => (
                      <div key={key} className="p-2.5 rounded-lg bg-slate-50 dark:bg-slate-800/50 border border-slate-200/80 dark:border-slate-700/50">
                        <span className="text-slate-400 dark:text-slate-500 block truncate text-[11px]">{key}</span>
                        <span className="text-slate-900 dark:text-slate-100 font-bold text-sm">
                          {typeof val === 'number' ? (Number.isInteger(val) ? val : val.toFixed(3)) : String(val)}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

            </div>
          )}
        </>
      )}

      {/* SMS / WHATSAPP MESSAGE SCANNER MODE */}
      {activeMode === 'message' && (
        <div className="space-y-6">
          <div className="cyber-card p-6 shadow-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/90 rounded-2xl">
            <h2 className="text-base font-bold text-slate-900 dark:text-white mb-2 flex items-center space-x-2">
              <Smartphone className="w-5 h-5 text-blue-500 shrink-0" />
              <span>SMS / WhatsApp Smishing & Social Engineering Scanner</span>
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
              Paste suspicious SMS messages, WhatsApp chats, or email snippets. The scanner parses embedded URLs,
              identifies psychological urgency and fear triggers, and evaluates the composite threat level offline.
            </p>

            {/* Quick Demo Pre-sets */}
            <div className="mb-4 flex flex-wrap items-center gap-2">
              <span className="text-xs font-bold text-slate-500 dark:text-slate-400">Try Sample:</span>
              {sampleMessages.map((sample, idx) => (
                <button
                  type="button"
                  key={idx}
                  onClick={() => {
                    setMessageInput(sample.text);
                    handleMessageScan(sample.text);
                  }}
                  className="px-3 py-1.5 rounded-lg bg-slate-100 dark:bg-slate-800 hover:bg-blue-600 hover:text-white text-slate-700 dark:text-slate-200 text-xs font-semibold transition border border-slate-200 dark:border-slate-700 cursor-pointer"
                >
                  {sample.label}
                </button>
              ))}
            </div>

            <textarea
              rows={4}
              value={messageInput}
              onChange={(e) => setMessageInput(e.target.value)}
              placeholder="Paste raw SMS or WhatsApp message here..."
              className="w-full p-4 bg-slate-50 dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700 rounded-xl text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500 text-sm font-sans transition resize-none"
            />

            <div className="mt-4 flex justify-end">
              <button
                type="button"
                onClick={() => handleMessageScan()}
                disabled={messageLoading}
                className="px-6 py-2.5 bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-500 hover:to-indigo-500 text-white font-bold text-xs rounded-lg shadow-md transition disabled:opacity-50 flex items-center space-x-2 cursor-pointer"
              >
                {messageLoading ? (
                  <>
                    <RefreshCw className="w-4 h-4 animate-spin" />
                    <span>Analyzing Message...</span>
                  </>
                ) : (
                  <>
                    <ShieldAlert className="w-4 h-4" />
                    <span>Scan Message Threats</span>
                  </>
                )}
              </button>
            </div>

            {messageError && (
              <div className="mt-4 p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-600 dark:text-rose-400 text-xs flex items-center space-x-2">
                <AlertOctagon className="w-4 h-4 shrink-0" />
                <span>{messageError}</span>
              </div>
            )}
          </div>

          {/* Message Scan Results */}
          {messageResult && (() => {
            const verdictUpper = String(messageResult.message_risk_verdict || '').toUpperCase();
            const isCritical = verdictUpper.includes('CRITICAL') || verdictUpper.includes('HIGH') || verdictUpper.includes('SMISHING');
            const isSuspicious = !isCritical && verdictUpper.includes('SUSPICIOUS');

            return (
              <div className="cyber-card p-6 shadow-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-2xl space-y-6">
                
                {/* Threat Banner */}
                <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 p-4 rounded-xl bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700">
                  <div className="flex items-center space-x-3">
                    {isCritical ? (
                      <ShieldAlert className="w-8 h-8 text-rose-500 shrink-0" />
                    ) : isSuspicious ? (
                      <AlertTriangle className="w-8 h-8 text-amber-500 shrink-0" />
                    ) : (
                      <ShieldCheck className="w-8 h-8 text-emerald-500 shrink-0" />
                    )}
                    <div>
                      <span className="text-xs font-bold uppercase tracking-wider text-slate-400">
                        Message Threat Assessment
                      </span>
                      <h3 className={`text-lg font-black ${
                        isCritical
                          ? 'text-rose-500' 
                          : isSuspicious
                          ? 'text-amber-500'
                          : 'text-emerald-500'
                      }`}>
                        {messageResult.message_risk_verdict}
                      </h3>
                    </div>
                  </div>

                  <div className="flex items-center space-x-3 shrink-0">
                    {(isCritical || messageResult.composite_risk_score >= 67) && <ReportThreatButton result={messageResult} />}
                    <div className="text-right">
                      <span className="text-2xl font-black font-mono text-slate-900 dark:text-white">
                        {messageResult.composite_risk_score}
                      </span>
                      <span className="text-xs text-slate-500 block">/ 100 Composite Risk</span>
                    </div>
                  </div>
                </div>

                {/* Urgency & Fear Psychological Cues */}
                <div>
                  <h4 className="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-2 flex items-center space-x-1.5">
                    <Flame className="w-4 h-4 text-rose-500" />
                    <span>Psychological Urgency & Fear Triggers ({messageResult.detected_keywords?.length || 0})</span>
                  </h4>
                  {messageResult.detected_keywords && messageResult.detected_keywords.length > 0 ? (
                    <div className="flex flex-wrap gap-2">
                      {messageResult.detected_keywords.map((word, i) => (
                        <span 
                          key={i} 
                          className="px-2.5 py-1 rounded-md bg-rose-500/10 text-rose-600 dark:text-rose-400 border border-rose-500/20 text-xs font-mono font-semibold"
                        >
                          ⚠️ "{word}"
                        </span>
                      ))}
                    </div>
                  ) : (
                    <p className="text-xs text-slate-500">No high-urgency or coercive psychological cues detected in text.</p>
                  )}
                </div>

                {/* Extracted URLs Analysis */}
                <div>
                  <h4 className="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-2 flex items-center space-x-1.5">
                    <Globe className="w-4 h-4 text-blue-500" />
                    <span>Extracted URLs & Scan Results ({messageResult.urls_scanned?.length || 0})</span>
                  </h4>
                  {messageResult.urls_scanned && messageResult.urls_scanned.length > 0 ? (
                    <div className="space-y-3">
                      {messageResult.urls_scanned.map((uRes, idx) => (
                        <div 
                          key={idx}
                          className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-800/40 border border-slate-200 dark:border-slate-700/60 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 text-xs"
                        >
                          <div className="space-y-1">
                            <span className="font-mono font-bold text-slate-800 dark:text-slate-200 block break-all">
                              {uRes.url}
                            </span>
                            <div className="flex items-center space-x-2 text-slate-500 text-[11px]">
                              <span>Indicators: {uRes.indicators?.length || 0}</span>
                              <span>•</span>
                              <span>Probability: {(uRes.probability * 100).toFixed(1)}%</span>
                            </div>
                          </div>

                          <div className="flex items-center space-x-3 shrink-0">
                            <span className={`px-2.5 py-1 rounded-md font-bold text-xs ${
                              uRes.label === 1 
                                ? 'bg-rose-500/10 text-rose-500 border border-rose-500/20' 
                                : 'bg-emerald-500/10 text-emerald-500 border border-emerald-500/20'
                            }`}>
                              {uRes.verdict} ({uRes.risk_score}/100)
                            </span>
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-xs text-slate-500">No web URLs found in the analyzed message text.</p>
                  )}
                </div>

                {/* Action Advice */}
                <div className="p-4 rounded-xl bg-blue-500/5 border border-blue-500/20">
                  <h4 className="text-xs font-bold text-blue-600 dark:text-blue-400 uppercase tracking-wider mb-1">
                    Analyst Guidance
                  </h4>
                  <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                    {messageResult.advice}
                  </p>
                </div>

              </div>
            );
          })()}
        </div>
      )}

      {/* QR CODE IMAGE SCANNER MODE */}
      {activeMode === 'qr' && (
        <div className="space-y-6">
          <div className="cyber-card p-6 shadow-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/90 rounded-2xl">
            <h2 className="text-base font-bold text-slate-900 dark:text-white mb-2 flex items-center space-x-2">
              <QrCode className="w-5 h-5 text-blue-500 shrink-0" />
              <span>QR Code Phishing (&quot;Quishing&quot;) Offline Image Scanner</span>
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
              Upload a QR code image (.png, .jpg, .webp, max 2MB). The image is decoded strictly locally in-memory
              and any embedded URL is evaluated by the ML and MITRE ATT&amp;CK pipeline without visiting remote hosts.
            </p>

            <label className="flex flex-col items-center justify-center border-2 border-dashed border-slate-300 dark:border-slate-700 hover:border-blue-500 rounded-xl p-8 cursor-pointer transition bg-slate-50/70 dark:bg-slate-800/40">
              {qrLoading ? (
                <RefreshCw className="w-8 h-8 text-blue-500 animate-spin mb-2" />
              ) : (
                <Upload className="w-8 h-8 text-blue-500 mb-2" />
              )}
              <span className="text-sm font-bold text-slate-800 dark:text-slate-100">
                {qrLoading ? 'Decoding QR Image...' : qrFilename ? `Selected: ${qrFilename} (Click to scan another)` : 'Select QR Code Image (.png, .jpg, .webp <= 2MB)'}
              </span>
              <span className="text-xs text-slate-400 mt-1">100% local decoding via OpenCV QRCodeDetector</span>
              <input
                type="file"
                accept=".png,.jpg,.jpeg,.webp,.bmp,.gif,image/*"
                onChange={handleQrUpload}
                className="hidden"
              />
            </label>

            {qrError && (
              <div className="mt-4 p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-600 dark:text-rose-400 text-xs flex items-center space-x-2">
                <AlertOctagon className="w-4 h-4 shrink-0" />
                <span>{qrError}</span>
              </div>
            )}
          </div>

          {qrResult && (
            <div className="cyber-card p-6 shadow-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-2xl space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 dark:border-slate-800 pb-3">
                <div>
                  <span className="text-xs uppercase font-bold text-slate-400">Decoded QR Payload</span>
                  <p className="font-mono text-sm font-bold text-slate-900 dark:text-white break-all mt-0.5">
                    {qrResult.decoded_text}
                  </p>
                </div>
                {qrResult.analysis && (
                  <span className={`px-3 py-1 rounded-lg font-bold text-xs ${
                    qrResult.analysis.label === 1
                      ? 'bg-rose-500/15 text-rose-500 border border-rose-500/25'
                      : 'bg-emerald-500/15 text-emerald-500 border border-emerald-500/25'
                  }`}>
                    {qrResult.analysis.verdict} ({qrResult.analysis.risk_score}/100)
                  </span>
                )}
              </div>
              {qrResult.analysis?.warning?.summary && (
                <p className="text-xs text-slate-600 dark:text-slate-300">{qrResult.analysis.warning.summary}</p>
              )}
            </div>
          )}
        </div>
      )}

    </div>
  );
}
