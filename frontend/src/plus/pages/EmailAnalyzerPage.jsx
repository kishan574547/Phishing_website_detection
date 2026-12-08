import React, { useState, useEffect } from 'react';
import {
  MailWarning, Upload, FileText, Loader2, Paperclip, Link2, Lock
} from 'lucide-react';
import RiskGauge from '../../components/RiskGauge';
import { plusFetchJson } from '../utils/api';
import PlusErrorBanner from '../components/PlusErrorBanner';

function decodeBasicEntities(str) {
  if (!str) return '';
  return String(str)
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#x27;/g, "'");
}

export default function EmailAnalyzerPage() {
  const [rawEmail, setRawEmail] = useState('');
  const [selectedFile, setSelectedFile] = useState(null);
  const [samples, setSamples] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [lastRaw, setLastRaw] = useState('');
  const [lastFile, setLastFile] = useState(null);
  const [result, setResult] = useState(null);

  useEffect(() => {
    plusFetchJson('/api/plus/email-samples')
      .then((data) => {
        if (data?.samples) setSamples(data.samples);
      })
      .catch(() => {});
  }, []);

  const analyzeRaw = async (content = rawEmail) => {
    const trimmed = (content || '').trim();
    if (!trimmed) {
      setError({ message: 'Please paste raw RFC822 email text or upload a .eml file.', status: null });
      return;
    }
    setRawEmail(trimmed);
    setLastRaw(trimmed);
    setLastFile(null);
    setSelectedFile(null);
    setLoading(true);
    setError(null);
    try {
      const data = await plusFetchJson('/api/plus/email-scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ raw_email: trimmed }),
      });
      setResult(data);
    } catch (err) {
      setError({ message: err.message || 'Backend error scanning email.', status: err.status ?? null });
      setResult(null);
    } finally {
      setLoading(false);
    }
  };

  const handleFileUpload = async (file) => {
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      setError({ message: 'File too large. Maximum allowed .eml size is 2MB.', status: 413 });
      return;
    }
    setSelectedFile(file.name);
    setLastFile(file);
    setLastRaw('');
    setLoading(true);
    setError(null);
    try {
      const formData = new FormData();
      formData.append('file', file);
      const data = await plusFetchJson('/api/plus/email-scan', {
        method: 'POST',
        body: formData,
      });
      setResult(data);
    } catch (err) {
      setError({ message: err.message || 'Upload error analyzing .eml file.', status: err.status ?? null });
      setResult(null);
    } finally {
      setLoading(false);
    }
  };

  const statusBadge = (status) => {
    if (status === 'PASS') {
      return 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30';
    }
    if (status === 'WARN') {
      return 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30';
    }
    return 'bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30';
  };

  return (
    <div className="space-y-6">
      {/* Input Card */}
      <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <span className="inline-flex items-center space-x-1.5 text-xs font-bold uppercase tracking-wider px-2.5 py-1 rounded-full bg-indigo-500/10 text-indigo-600 dark:text-indigo-400 border border-indigo-500/20">
              <MailWarning className="w-3.5 h-3.5" />
              <span>Email Forensics • Offline RFC822 Parser • Sanitized View</span>
            </span>
            <h1 className="text-2xl sm:text-3xl font-extrabold text-slate-900 dark:text-white mt-2">
              Offline Email (.eml) Forensics Analyzer
            </h1>
            <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
              Audits From/Reply-To/Return-Path spoofing, SPF/DKIM/DMARC authentication, double-extension attachments, deceptive href links, and embedded URLs without rendering HTML.
            </p>
          </div>
          <div className="inline-flex items-center space-x-2 text-xs font-semibold px-3 py-2 rounded-xl bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border border-emerald-500/25 shrink-0">
            <Lock className="w-4 h-4" />
            <span>HTML Execution Blocked</span>
          </div>
        </div>

        {/* Upload & Samples Bar */}
        <div className="mt-5 flex flex-wrap items-center justify-between gap-3">
          <label className="inline-flex items-center space-x-2 px-4 py-2 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-indigo-50 dark:hover:bg-indigo-950/50 border border-slate-300 dark:border-slate-700 text-xs font-bold text-slate-700 dark:text-slate-200 cursor-pointer transition">
            <Upload className="w-4 h-4 text-indigo-500" />
            <span>{selectedFile ? `Uploaded: ${selectedFile}` : 'Upload .eml File (max 2MB)'}</span>
            <input
              type="file"
              accept=".eml,.txt"
              className="hidden"
              onChange={(e) => {
                if (e.target.files?.[0]) handleFileUpload(e.target.files[0]);
              }}
            />
          </label>

          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-semibold text-slate-500 dark:text-slate-400">Sample .eml Files:</span>
            {samples.map((s) => (
              <button
                key={s.filename}
                type="button"
                onClick={() => analyzeRaw(s.raw_email)}
                className="text-xs font-medium px-2.5 py-1.5 rounded-lg bg-slate-100 dark:bg-slate-800 hover:bg-indigo-50 dark:hover:bg-indigo-950/60 text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 transition"
              >
                {s.label}
              </button>
            ))}
          </div>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            analyzeRaw(rawEmail);
          }}
          className="mt-4 space-y-3"
        >
          <textarea
            rows={6}
            value={rawEmail}
            onChange={(e) => setRawEmail(e.target.value)}
            placeholder="Or paste raw RFC822 email headers & body here (From:, Reply-To:, Authentication-Results:, body)..."
            className="w-full p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs font-mono text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
          />
          <div className="flex justify-end">
            <button
              type="submit"
              disabled={loading}
              className="inline-flex items-center space-x-2 px-6 py-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 text-white text-sm font-bold shadow-md shadow-indigo-500/25 transition"
            >
              {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <FileText className="w-4 h-4" />}
              <span>{loading ? 'Inspecting Email...' : 'Analyze Email Source'}</span>
            </button>
          </div>
        </form>
      </div>

      {/* Error State */}
      <PlusErrorBanner
        error={error}
        onRetry={lastFile ? () => handleFileUpload(lastFile) : lastRaw ? () => analyzeRaw(lastRaw) : null}
      />

      {/* Results Display */}
      {result && (
        <div className="space-y-6">
          {/* Gauge + Headers Summary */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm flex flex-col items-center justify-center">
              <RiskGauge score={result.risk_score} level={result.risk_level} />
              <div
                className={`mt-2 text-sm font-extrabold px-3 py-1 rounded-full border ${
                  result.risk_level === 'HIGH'
                    ? 'bg-rose-500/10 text-rose-600 dark:text-rose-400 border-rose-500/30'
                    : result.risk_level === 'MEDIUM'
                    ? 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/30'
                    : 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30'
                }`}
              >
                {result.verdict}
              </div>
            </div>

            <div className="lg:col-span-2 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm space-y-3 text-xs">
              <h2 className="text-base font-bold text-slate-900 dark:text-white">Header Forensics</h2>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                  <div className="text-slate-500 font-semibold">Subject</div>
                  <div className="font-mono font-bold text-slate-900 dark:text-white mt-0.5 break-all">
                    {decodeBasicEntities(result.headers?.subject)}
                  </div>
                </div>
                <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                  <div className="text-slate-500 font-semibold">From Header</div>
                  <div className="font-mono font-bold text-slate-900 dark:text-white mt-0.5 break-all">
                    {decodeBasicEntities(result.headers?.from) || '(none)'}
                  </div>
                </div>
                <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                  <div className="text-slate-500 font-semibold">Reply-To Header</div>
                  <div className="font-mono text-slate-800 dark:text-slate-200 mt-0.5 break-all">
                    {decodeBasicEntities(result.headers?.reply_to) || '(same as From)'}
                  </div>
                </div>
                <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                  <div className="text-slate-500 font-semibold">Return-Path Header</div>
                  <div className="font-mono text-slate-800 dark:text-slate-200 mt-0.5 break-all">
                    {decodeBasicEntities(result.headers?.return_path) || '(not set)'}
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Pass / Fail Forensics Table */}
          <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
            <h2 className="text-base font-bold text-slate-900 dark:text-white mb-4">
              Email Authentication &amp; Phishing Checks
            </h2>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 uppercase">
                    <th className="py-2.5 pr-4">Security Check</th>
                    <th className="py-2.5 px-4">Result</th>
                    <th className="py-2.5 pl-4">Forensic Detail</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
                  {(result.checks || []).map((c) => (
                    <tr key={c.id}>
                      <td className="py-3 pr-4 font-bold text-slate-900 dark:text-white whitespace-nowrap">
                        {c.name}
                      </td>
                      <td className="py-3 px-4">
                        <span className={`inline-block font-bold px-2.5 py-0.5 rounded-full border ${statusBadge(c.status)}`}>
                          {c.status}
                        </span>
                      </td>
                      <td className="py-3 pl-4 text-slate-600 dark:text-slate-300">
                        {decodeBasicEntities(c.detail)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Attachments, Extracted URLs & Sanitized Plain-Text */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm space-y-4">
              <div>
                <h2 className="text-base font-bold text-slate-900 dark:text-white mb-2 flex items-center gap-2">
                  <Paperclip className="w-4 h-4 text-indigo-500" />
                  <span>Attachments ({result.attachments?.length || 0})</span>
                </h2>
                {(result.attachments || []).length === 0 ? (
                  <p className="text-xs text-slate-500">No attachments present.</p>
                ) : (
                  <div className="space-y-2">
                    {result.attachments.map((att, i) => (
                      <div key={i} className="p-2.5 rounded-lg bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 text-xs flex items-center justify-between">
                        <span className="font-mono font-bold text-slate-900 dark:text-white">{decodeBasicEntities(att.filename)}</span>
                        <span className={`font-bold px-2 py-0.5 rounded-full ${att.risky ? 'bg-rose-500/15 text-rose-600 dark:text-rose-400' : 'bg-emerald-500/15 text-emerald-600'}`}>
                          {att.double_extension ? 'DOUBLE EXT RISK' : att.risky ? 'RISKY EXT' : 'SAFE'}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div>
                <h2 className="text-base font-bold text-slate-900 dark:text-white mb-2 flex items-center gap-2">
                  <Link2 className="w-4 h-4 text-indigo-500" />
                  <span>Extracted URLs Evaluated ({result.url_analyses?.length || 0})</span>
                </h2>
                {(result.url_analyses || []).length === 0 ? (
                  <p className="text-xs text-slate-500">No URLs found in email body.</p>
                ) : (
                  <div className="space-y-2">
                    {result.url_analyses.map((u, i) => (
                      <div key={i} className="p-2.5 rounded-lg bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 text-xs flex items-center justify-between gap-2">
                        <span className="font-mono break-all text-slate-800 dark:text-slate-200">{u.url}</span>
                        <span className={`font-bold px-2 py-0.5 rounded-full shrink-0 ${u.label === 1 ? 'bg-rose-500/15 text-rose-600 dark:text-rose-400' : 'bg-emerald-500/15 text-emerald-600'}`}>
                          {u.verdict} ({u.risk_score}/100)
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
              <div className="flex items-center justify-between mb-3">
                <h2 className="text-base font-bold text-slate-900 dark:text-white">Sanitized Plain-Text View</h2>
                <span className="text-[11px] font-bold px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20">
                  HTML Disabled
                </span>
              </div>
              <pre className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 text-xs font-mono text-slate-700 dark:text-slate-300 whitespace-pre-wrap break-words max-h-80 overflow-y-auto">
                {decodeBasicEntities(result.sanitized_plain_text)}
              </pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
