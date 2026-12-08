import React, { useState, useEffect } from 'react';
import {
  GraduationCap, ShieldAlert, ShieldCheck, CheckCircle2, XCircle,
  Loader2, RefreshCw, Award
} from 'lucide-react';
import { plusFetchJson } from '../utils/api';
import PlusErrorBanner from '../components/PlusErrorBanner';

export default function AwarenessTrainerPage() {
  const [items, setItems] = useState([]);
  const [answers, setAnswers] = useState({});
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);
  const [failedAction, setFailedAction] = useState('quiz');
  const [result, setResult] = useState(null);
  const [history, setHistory] = useState([]);

  const fetchHistory = async () => {
    try {
      const data = await plusFetchJson('/api/plus/trainer/history?limit=10');
      setHistory(data.attempts || []);
    } catch {}
  };

  const loadNewQuiz = async () => {
    setLoading(true);
    setError(null);
    setFailedAction('quiz');
    setResult(null);
    setAnswers({});
    try {
      const data = await plusFetchJson('/api/plus/trainer/quiz');
      setItems(data.items || []);
    } catch (err) {
      setError({ message: err.message || 'Unable to load trainer quiz.', status: err.status ?? null });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadNewQuiz();
    fetchHistory();
  }, []);

  const handleSelect = (itemId, guessedPhishing) => {
    setAnswers((prev) => ({ ...prev, [itemId]: guessedPhishing }));
  };

  const handleSubmit = async () => {
    const payloadAnswers = items
      .filter((it) => typeof answers[it.id] === 'boolean')
      .map((it) => ({ item_id: it.id, guessed_phishing: answers[it.id] }));

    if (payloadAnswers.length < items.length) {
      setFailedAction('validation');
      setError({
        message: `Please classify all ${items.length} items before grading (${payloadAnswers.length}/${items.length} answered).`,
        status: null,
      });
      return;
    }

    setSubmitting(true);
    setFailedAction('submit');
    setError(null);
    try {
      const data = await plusFetchJson('/api/plus/trainer/submit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ answers: payloadAnswers }),
      });
      setResult(data);
      fetchHistory();
    } catch (err) {
      setError({ message: err.message || 'Error grading quiz.', status: err.status ?? null });
    } finally {
      setSubmitting(false);
    }
  };

  const answeredCount = Object.keys(answers).length;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <span className="inline-flex items-center space-x-1.5 text-xs font-bold uppercase tracking-wider px-2.5 py-1 rounded-full bg-indigo-500/10 text-indigo-600 dark:text-indigo-400 border border-indigo-500/20">
              <GraduationCap className="w-3.5 h-3.5" />
              <span>Security Awareness • Social Engineering Training</span>
            </span>
            <h1 className="text-2xl sm:text-3xl font-extrabold text-slate-900 dark:text-white mt-2">
              Social Engineering Awareness Trainer
            </h1>
            <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
              Classify 15 randomized synthetic URLs, SMS alerts, and email snippets. Discover highlighted red flags, attacker goals, and your weakest threat category.
            </p>
          </div>
          <button
            type="button"
            onClick={loadNewQuiz}
            disabled={loading}
            className="inline-flex items-center space-x-2 px-4 py-2.5 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-indigo-50 dark:hover:bg-indigo-950/50 border border-slate-200 dark:border-slate-700 text-xs font-bold text-slate-700 dark:text-slate-200 transition shrink-0"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
            <span>New Randomized 15-Item Deck</span>
          </button>
        </div>
      </div>

      <PlusErrorBanner
        error={error}
        onRetry={failedAction === 'quiz' ? loadNewQuiz : failedAction === 'submit' ? handleSubmit : null}
      />

      {loading && (
        <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-10 text-center text-sm text-slate-500">
          <Loader2 className="w-6 h-6 animate-spin mx-auto mb-2 text-indigo-500" />
          Generating 15 randomized synthetic scenarios...
        </div>
      )}

      {/* Active Quiz Cards */}
      {!loading && !result && items.length > 0 && (
        <div className="space-y-4">
          <div className="flex items-center justify-between text-xs font-semibold text-slate-600 dark:text-slate-400 px-1">
            <span>Progress: {answeredCount} / {items.length} scenarios classified</span>
            <span>Scores saved locally to isolated plus_data.db</span>
          </div>

          <div className="space-y-3">
            {items.map((item, idx) => {
              const choice = answers[item.id];
              return (
                <div
                  key={item.id}
                  className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-4 sm:p-5 shadow-sm"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                    <div className="flex items-center space-x-2 text-xs font-bold">
                      <span className="px-2 py-0.5 rounded bg-indigo-500/10 text-indigo-600 dark:text-indigo-400">
                        #{idx + 1} • {item.channel}
                      </span>
                      <span className="text-slate-500 dark:text-slate-400">{item.category}</span>
                    </div>
                  </div>
                  <p className="font-mono text-xs sm:text-sm text-slate-800 dark:text-slate-200 bg-slate-50 dark:bg-slate-950/60 p-3 rounded-xl border border-slate-200 dark:border-slate-800 break-words">
                    {item.prompt_text}
                  </p>
                  <div className="mt-3 flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() => handleSelect(item.id, true)}
                      className={`inline-flex items-center space-x-1.5 px-4 py-1.5 rounded-lg text-xs font-bold border transition ${
                        choice === true
                          ? 'bg-rose-600 text-white border-rose-600 shadow-sm'
                          : 'bg-white dark:bg-slate-900 text-rose-600 dark:text-rose-400 border-rose-500/30 hover:bg-rose-500/10'
                      }`}
                    >
                      <ShieldAlert className="w-3.5 h-3.5" />
                      <span>Phishing / Attack</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => handleSelect(item.id, false)}
                      className={`inline-flex items-center space-x-1.5 px-4 py-1.5 rounded-lg text-xs font-bold border transition ${
                        choice === false
                          ? 'bg-emerald-600 text-white border-emerald-600 shadow-sm'
                          : 'bg-white dark:bg-slate-900 text-emerald-600 dark:text-emerald-400 border-emerald-500/30 hover:bg-emerald-500/10'
                      }`}
                    >
                      <ShieldCheck className="w-3.5 h-3.5" />
                      <span>Legitimate / Safe</span>
                    </button>
                  </div>
                </div>
              );
            })}
          </div>

          <div className="flex justify-end">
            <button
              type="button"
              onClick={handleSubmit}
              disabled={submitting}
              className="inline-flex items-center space-x-2 px-6 py-3 rounded-xl bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 text-white text-sm font-bold shadow-md shadow-indigo-500/25 transition"
            >
              {submitting ? <Loader2 className="w-4 h-4 animate-spin" /> : <Award className="w-4 h-4" />}
              <span>{submitting ? 'Grading...' : `Submit & Grade (${answeredCount}/${items.length})`}</span>
            </button>
          </div>
        </div>
      )}

      {/* Graded Results */}
      {result && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 shadow-sm">
              <div className="text-xs font-bold uppercase text-slate-500">Final Accuracy Score</div>
              <div className="text-3xl font-black text-indigo-600 dark:text-indigo-400 mt-1">
                {result.score_pct}%
              </div>
              <div className="text-xs text-slate-500 mt-1">
                {result.correct_count} / {result.total_questions} scenarios correctly classified
              </div>
            </div>

            <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 shadow-sm">
              <div className="text-xs font-bold uppercase text-slate-500">Weakest Threat Category</div>
              <div className="text-base font-extrabold text-amber-600 dark:text-amber-400 mt-2">
                {result.weakest_category}
              </div>
              <div className="text-xs text-slate-500 mt-1">Focus review on flagged indicators below</div>
            </div>

            <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 shadow-sm">
              <div className="text-xs font-bold uppercase text-slate-500 mb-2">Category Mastery</div>
              <div className="space-y-1.5 text-xs">
                {(result.category_breakdown || []).map((c) => (
                  <div key={c.category} className="flex items-center justify-between gap-2">
                    <span className="truncate text-slate-700 dark:text-slate-300">{c.category}</span>
                    <span className="font-bold text-slate-900 dark:text-white shrink-0">
                      {c.correct}/{c.total} ({c.accuracy_pct}%)
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm space-y-3">
            <h2 className="text-base font-bold text-slate-900 dark:text-white">
              Item-by-Item Debrief: Red Flags &amp; Attacker Goals
            </h2>
            {(result.reviews || []).map((rev, i) => (
              <div
                key={rev.id}
                className={`p-4 rounded-xl border text-xs ${
                  rev.user_correct
                    ? 'bg-emerald-500/5 border-emerald-500/25'
                    : 'bg-rose-500/5 border-rose-500/30'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2 mb-1.5">
                  <div className="flex items-center space-x-2 font-bold">
                    {rev.user_correct ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-500" />
                    ) : (
                      <XCircle className="w-4 h-4 text-rose-500" />
                    )}
                    <span className="text-slate-900 dark:text-white">
                      #{i + 1} ({rev.channel}) — Real Verdict: {rev.real_verdict}
                    </span>
                  </div>
                  <span className="text-slate-500">{rev.category}</span>
                </div>
                <div className="font-mono text-slate-700 dark:text-slate-300 bg-white/70 dark:bg-slate-950/60 p-2 rounded-lg border border-slate-200 dark:border-slate-800 break-words">
                  {rev.prompt_text}
                </div>
                <div className="mt-2 text-slate-600 dark:text-slate-300">
                  <strong>Attacker Goal:</strong> {rev.attacker_goal}
                </div>
                {rev.red_flags?.length > 0 && (
                  <div className="mt-1.5 flex flex-wrap gap-1.5">
                    {rev.red_flags.map((rf, k) => (
                      <span
                        key={k}
                        className="px-2 py-0.5 rounded bg-rose-500/10 text-rose-700 dark:text-rose-300 border border-rose-500/20 font-semibold"
                      >
                        Red Flag: {rf}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Past Attempts Stored in plus_data.db */}
      {history.length > 0 && (
        <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 shadow-sm">
          <h2 className="text-base font-bold text-slate-900 dark:text-white mb-3">
            Saved Awareness Training Scores (plus_data.db)
          </h2>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 uppercase">
                  <th className="py-2 pr-4">Session</th>
                  <th className="py-2 px-4">Score</th>
                  <th className="py-2 px-4">Correct</th>
                  <th className="py-2 px-4">Weakest Category</th>
                  <th className="py-2 pl-4">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
                {history.map((h) => (
                  <tr key={h.id}>
                    <td className="py-2 pr-4 font-mono text-slate-700 dark:text-slate-300">{h.session_id}</td>
                    <td className="py-2 px-4 font-bold text-indigo-600 dark:text-indigo-400">{h.score_pct}%</td>
                    <td className="py-2 px-4">{h.correct_count}/{h.total_questions}</td>
                    <td className="py-2 px-4 text-amber-600 dark:text-amber-400 font-semibold">{h.weakest_category}</td>
                    <td className="py-2 pl-4 text-slate-500">{h.created_at}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
