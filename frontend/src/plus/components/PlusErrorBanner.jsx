import React from 'react';
import { AlertTriangle, RotateCw } from 'lucide-react';

/**
 * Standardized friendly error panel with Retry button and HTTP status code indicator.
 */
export default function PlusErrorBanner({ error, onRetry }) {
  if (!error) return null;
  const message = typeof error === 'string' ? error : error.message || 'Unable to load requested data.';
  const status = typeof error === 'object' && error !== null ? error.status : null;

  return (
    <div
      role="alert"
      className="bg-rose-500/10 border border-rose-500/35 rounded-2xl p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-rose-800 dark:text-rose-200"
    >
      <div className="flex items-start space-x-3">
        <AlertTriangle className="w-5 h-5 text-rose-600 dark:text-rose-400 shrink-0 mt-0.5" />
        <div>
          <p className="text-sm font-semibold">{message}</p>
          {status !== null && status !== undefined && (
            <p className="text-[11px] font-mono text-rose-700/80 dark:text-rose-300/80 mt-0.5">
              Status: {status === 0 ? 'Network Unreachable' : `HTTP ${status}`}
            </p>
          )}
        </div>
      </div>

      {typeof onRetry === 'function' && (
        <button
          type="button"
          onClick={onRetry}
          className="inline-flex items-center justify-center space-x-1.5 px-4 py-2 rounded-xl bg-rose-600 hover:bg-rose-500 text-white text-xs font-bold shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-rose-500 focus-visible:ring-offset-2 dark:focus-visible:ring-offset-slate-900 shrink-0 transition"
        >
          <RotateCw className="w-3.5 h-3.5" />
          <span>Retry</span>
        </button>
      )}
    </div>
  );
}
