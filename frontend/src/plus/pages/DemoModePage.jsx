import React, { useState, useEffect, useRef } from 'react';
import {
  Play, Pause, SkipForward, RotateCcw, CheckCircle2, Loader2, ExternalLink
} from 'lucide-react';
import { plusFetchJson } from '../utils/api';
import PlusErrorBanner from '../components/PlusErrorBanner';

const DEMO_STEPS = [
  {
    id: 'url',
    title: 'Step 1 (0:00 – 0:30): Explainable URL Visualizer',
    targetTab: 'url-explainer',
    caption:
      'Notice how PhishShield Plus splits a deceptive subdomain trap into color-coded risk segments offline, flags the PayPal vs. verify-billing.xyz mismatch, and generates a 3-sentence plain-language explanation.',
    endpoint: '/api/plus/url-explain',
    method: 'POST',
    body: { url: 'http://paypal.com.verify-billing.xyz/login.php?cmd=verify' },
  },
  {
    id: 'smishing',
    title: 'Step 2 (0:30 – 1:00): Indian Multilingual Smishing Scanner',
    targetTab: 'smishing-india',
    caption:
      'Next, our Indian Smishing engine inspects Hinglish/Hindi banking lures offline—identifying SBI bank-block tactics, urgency/loss-aversion psychology, and embedded phishing URLs.',
    endpoint: '/api/plus/smishing-scan',
    method: 'POST',
    body: {
      message:
        '[SYNTHETIC] Alert: Aapka SBI khata band aur aapka bank account block hone wala hai, turant pan link kare: http://yono-pan-help.xyz/signin',
    },
  },
  {
    id: 'email',
    title: 'Step 3 (1:00 – 1:30): Offline Email (.eml) Forensics',
    targetTab: 'email-analyzer',
    caption:
      'Our stdlib RFC822 Email Analyzer flags From/Reply-To mismatches, SPF/DKIM/DMARC failures, deceptive href text, and .pdf.exe double extensions while keeping HTML execution completely blocked.',
    endpoint: '/api/plus/email-scan',
    method: 'POST',
    body: {
      raw_email:
        'From: "PayPal Support" <alert@paypa1-notice.xyz>\r\nReply-To: harvest@billing-desk.top\r\nSubject: URGENT Account Suspended\r\nAuthentication-Results: spf=fail; dkim=fail; dmarc=fail\r\nContent-Type: text/html\r\n\r\n<a href="http://paypal.com.verify-billing.xyz/login">https://www.paypal.com/signin</a> Verify within 24 hours!',
    },
  },
  {
    id: 'redteam',
    title: 'Step 4 (1:30 – 2:00): Live Red Team Simulator & Read-Only Insights',
    targetTab: 'attack-simulator',
    caption:
      'Finally, the string-level Defensive Attack Simulator applies all 10 adversarial mutation techniques live against our detector and verifies zero writes to the core scan_history database.',
    endpoint: '/api/plus/simulate-attack',
    method: 'POST',
    body: { url: 'https://www.paypal.com/signin' },
  },
];

export default function DemoModePage({ setActiveTab }) {
  const [stepIdx, setStepIdx] = useState(0);
  const [isPlaying, setIsPlaying] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [outputs, setOutputs] = useState({});
  const timerRef = useRef(null);

  const currentStep = DEMO_STEPS[stepIdx];

  const executeStep = async (index) => {
    const step = DEMO_STEPS[index];
    setLoading(true);
    setError(null);
    try {
      const data = await plusFetchJson(step.endpoint, {
        method: step.method,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(step.body),
      });
      setOutputs((prev) => ({ ...prev, [step.id]: data }));
    } catch (err) {
      setError({ message: err.message || 'Could not run guided demo step.', status: err.status ?? null });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    executeStep(stepIdx);
  }, [stepIdx]);

  useEffect(() => {
    if (!isPlaying) {
      if (timerRef.current) clearInterval(timerRef.current);
      return;
    }
    timerRef.current = setInterval(() => {
      setStepIdx((prev) => {
        if (prev + 1 >= DEMO_STEPS.length) {
          setIsPlaying(false);
          return prev;
        }
        return prev + 1;
      });
    }, 30000); // 30s per stage = 2-minute guided demo
    return () => clearInterval(timerRef.current);
  }, [isPlaying]);

  const activeData = outputs[currentStep.id];

  return (
    <div className="space-y-6">
      {/* Control Banner */}
      <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <span className="inline-flex items-center space-x-1.5 text-xs font-bold uppercase tracking-wider px-2.5 py-1 rounded-full bg-indigo-500/10 text-indigo-600 dark:text-indigo-400 border border-indigo-500/20">
              <Play className="w-3.5 h-3.5" />
              <span>Guided Live Demo • 2-Minute Evaluator Walkthrough</span>
            </span>
            <h1 className="text-2xl sm:text-3xl font-extrabold text-slate-900 dark:text-white mt-2">
              PhishShield Plus Live Demo Mode
            </h1>
            <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
              Runs all four live detection stages sequentially (30s auto-advance or manual stepping) using built-in offline synthetic inputs.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setIsPlaying((p) => !p)}
              className={`inline-flex items-center space-x-2 px-4 py-2.5 rounded-xl text-xs font-bold text-white shadow-sm transition ${
                isPlaying ? 'bg-amber-600 hover:bg-amber-500' : 'bg-indigo-600 hover:bg-indigo-500'
              }`}
            >
              {isPlaying ? <Pause className="w-4 h-4" /> : <Play className="w-4 h-4" />}
              <span>{isPlaying ? 'Pause Auto-Tour' : 'Start 2-Min Auto-Tour'}</span>
            </button>
            <button
              type="button"
              onClick={() => setStepIdx((i) => (i + 1) % DEMO_STEPS.length)}
              className="inline-flex items-center space-x-1.5 px-3.5 py-2.5 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-xs font-bold text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700"
            >
              <SkipForward className="w-4 h-4" />
              <span>Next Stage</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setIsPlaying(false);
                setStepIdx(0);
              }}
              className="inline-flex items-center space-x-1.5 px-3.5 py-2.5 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-xs font-bold text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700"
            >
              <RotateCcw className="w-4 h-4" />
              <span>Reset</span>
            </button>
          </div>
        </div>

        {/* Step Progress Bar */}
        <div className="mt-5 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
          {DEMO_STEPS.map((st, idx) => (
            <button
              key={st.id}
              type="button"
              onClick={() => setStepIdx(idx)}
              className={`text-left p-3 rounded-xl border text-xs transition ${
                idx === stepIdx
                  ? 'bg-indigo-600 text-white border-indigo-600 shadow-sm'
                  : outputs[st.id]
                  ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/30'
                  : 'bg-slate-50 dark:bg-slate-950/60 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-800'
              }`}
            >
              <div className="font-bold flex items-center justify-between">
                <span>Stage {idx + 1}/4</span>
                {outputs[st.id] && idx !== stepIdx && <CheckCircle2 className="w-3.5 h-3.5" />}
              </div>
              <div className="mt-0.5 truncate opacity-90">{st.title.split(': ')[1]}</div>
            </button>
          ))}
        </div>
      </div>

      {/* Presenter Caption */}
      <div className="bg-indigo-500/10 border border-indigo-500/25 rounded-2xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="text-xs font-bold uppercase text-indigo-600 dark:text-indigo-400">
            {currentStep.title}
          </div>
          <p className="text-sm text-slate-800 dark:text-slate-200 mt-1">{currentStep.caption}</p>
        </div>
        {typeof setActiveTab === 'function' && (
          <button
            type="button"
            onClick={() => setActiveTab(currentStep.targetTab)}
            className="inline-flex items-center space-x-1.5 px-3.5 py-2 rounded-xl bg-white dark:bg-slate-900 border border-indigo-500/30 text-xs font-bold text-indigo-600 dark:text-indigo-400 hover:bg-indigo-50 dark:hover:bg-indigo-950/60 shrink-0"
          >
            <span>Open Full Tool</span>
            <ExternalLink className="w-3.5 h-3.5" />
          </button>
        )}
      </div>

      {/* Live Output Stage Card */}
      <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
        {loading ? (
          <div className="py-10 text-center text-sm text-slate-500">
            <Loader2 className="w-6 h-6 animate-spin mx-auto mb-2 text-indigo-500" />
            Running live offline pipeline for {currentStep.title}...
          </div>
        ) : error ? (
          <PlusErrorBanner error={error} onRetry={() => executeStep(stepIdx)} />
        ) : activeData ? (
          <div className="space-y-4">
            {currentStep.id === 'url' && (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs text-slate-500 break-all">{activeData.url}</span>
                  <span className="text-xs font-bold px-3 py-1 rounded-full bg-rose-500/15 text-rose-600 dark:text-rose-400">
                    {activeData.verdict} ({activeData.risk_score}/100)
                  </span>
                </div>
                <p className="text-sm text-slate-700 dark:text-slate-300 bg-slate-50 dark:bg-slate-950/60 p-4 rounded-xl border border-slate-200 dark:border-slate-800">
                  {activeData.why_flagged_summary}
                </p>
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 text-xs">
                  {(activeData.url_segments || []).map((s) => (
                    <div key={s.key} className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60">
                      <div className="font-bold uppercase text-[10px] text-slate-500">{s.label} • {s.risk}</div>
                      <div className="font-mono font-semibold truncate">{s.value}</div>
                    </div>
                  ))}
                </div>
              </>
            )}

            {currentStep.id === 'smishing' && (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-bold text-slate-900 dark:text-white">
                    {activeData.scam_category?.name}
                  </span>
                  <span className="text-xs font-bold px-3 py-1 rounded-full bg-rose-500/15 text-rose-600 dark:text-rose-400">
                    {activeData.verdict} ({activeData.composite_risk_score}/100)
                  </span>
                </div>
                <p className="text-xs font-mono bg-slate-50 dark:bg-slate-950/60 p-3 rounded-xl border border-slate-200 dark:border-slate-800">
                  {activeData.message_text}
                </p>
                <div className="flex flex-wrap gap-2 text-xs">
                  {(activeData.detected_languages || []).map((l) => (
                    <span key={l} className="px-2 py-0.5 rounded bg-blue-500/10 text-blue-600 dark:text-blue-400 font-bold">{l}</span>
                  ))}
                  {(activeData.matched_phrases || []).map((p, idx) => (
                    <span key={idx} className="px-2 py-0.5 rounded bg-rose-500/15 text-rose-600 dark:text-rose-300 font-mono">
                      Matched: &ldquo;{p.phrase}&rdquo;
                    </span>
                  ))}
                </div>
              </>
            )}

            {currentStep.id === 'email' && (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-bold text-slate-900 dark:text-white">
                    {activeData.verdict} (Score {activeData.risk_score}/100)
                  </span>
                  <span className="text-xs font-bold px-2.5 py-1 rounded bg-emerald-500/10 text-emerald-600 dark:text-emerald-400">
                    HTML Rendered: {String(activeData.html_rendered)}
                  </span>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
                  {(activeData.checks || []).map((c) => (
                    <div key={c.id} className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 flex items-center justify-between gap-2">
                      <span className="font-semibold">{c.name}</span>
                      <span className={`font-bold ${c.status === 'PASS' ? 'text-emerald-600' : c.status === 'WARN' ? 'text-amber-600' : 'text-rose-600'}`}>
                        {c.status}
                      </span>
                    </div>
                  ))}
                </div>
              </>
            )}

            {currentStep.id === 'redteam' && (
              <>
                <div className="grid grid-cols-3 gap-3 text-center">
                  <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                    <div className="text-[11px] text-slate-500 uppercase font-bold">Mutants Tested</div>
                    <div className="text-2xl font-black">{activeData.total_variants}</div>
                  </div>
                  <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                    <div className="text-[11px] text-slate-500 uppercase font-bold">Caught</div>
                    <div className="text-2xl font-black text-emerald-600">{activeData.detected_count}</div>
                  </div>
                  <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                    <div className="text-[11px] text-slate-500 uppercase font-bold">Live Evasion</div>
                    <div className="text-2xl font-black text-amber-600">{activeData.evasion_rate_pct}%</div>
                  </div>
                </div>
                <p className="text-xs text-amber-700 dark:text-amber-300">{activeData.ethics_notice}</p>
              </>
            )}
          </div>
        ) : null}
      </div>
    </div>
  );
}
