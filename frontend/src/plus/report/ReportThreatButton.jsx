import React, { useState, useEffect, useRef } from 'react';
import { Flag, X } from 'lucide-react';
import { isReportableThreat, FALLBACK_CHANNELS_DATA } from './reportUtils';
import ReportChannelsFlow from './ReportChannelsFlow';

/**
 * Renders a "Report this threat" button ONLY when verdict is phishing or risk is High.
 * Opens an accessible, focus-trapped modal with official reporting channels & evidence copy.
 */
export default function ReportThreatButton({ result }) {
  const [open, setOpen] = useState(false);
  const [channelsData, setChannelsData] = useState(FALLBACK_CHANNELS_DATA);
  const triggerRef = useRef(null);
  const modalRef = useRef(null);
  const closeBtnRef = useRef(null);

  const visible = isReportableThreat(result);

  useEffect(() => {
    if (!open) return;
    fetch('/api/plus/report-channels')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (data?.countries) setChannelsData(data);
      })
      .catch(() => {});
  }, [open]);

  // Accessible Escape + Tab focus trap inside modal
  useEffect(() => {
    if (!open) return;
    const prevFocus = document.activeElement;
    setTimeout(() => closeBtnRef.current?.focus(), 0);

    const onKeyDown = (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        setOpen(false);
        return;
      }
      if (e.key === 'Tab' && modalRef.current) {
        const focusables = modalRef.current.querySelectorAll(
          'a[href], button:not([disabled]), select:not([disabled]), textarea:not([disabled]), input:not([disabled]), [tabindex]:not([tabindex="-1"])'
        );
        if (!focusables.length) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };

    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
      if (prevFocus && typeof prevFocus.focus === 'function') {
        prevFocus.focus();
      } else {
        triggerRef.current?.focus();
      }
    };
  }, [open]);

  if (!visible) return null;

  return (
    <>
      <button
        ref={triggerRef}
        type="button"
        onClick={() => setOpen(true)}
        className="inline-flex items-center space-x-1.5 min-h-[36px] px-3.5 py-2 rounded-lg bg-slate-900/80 hover:bg-slate-900 text-white text-xs font-bold border border-white/30 shadow-sm transition cursor-pointer whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white"
      >
        <Flag className="w-3.5 h-3.5 shrink-0" />
        <span>Report this threat</span>
      </button>

      {open && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/70 backdrop-blur-sm"
          onClick={() => setOpen(false)}
        >
          <div
            ref={modalRef}
            role="dialog"
            aria-modal="true"
            aria-labelledby="report-modal-title"
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-2xl max-h-[90vh] overflow-y-auto rounded-2xl bg-white dark:bg-[#0f172a] border border-slate-200 dark:border-slate-700 shadow-2xl text-slate-900 dark:text-slate-100"
          >
            <div className="sticky top-0 z-10 flex items-center justify-between gap-3 px-5 py-4 bg-white/95 dark:bg-[#0f172a]/95 backdrop-blur border-b border-slate-200 dark:border-slate-800">
              <div>
                <h2 id="report-modal-title" className="text-base sm:text-lg font-extrabold">
                  Official Fraud Reporting Channels
                </h2>
                <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
                  These buttons open official government websites. PhishShield does not file complaints for you and is not affiliated with the government.
                </p>
              </div>
              <button
                ref={closeBtnRef}
                type="button"
                onClick={() => setOpen(false)}
                aria-label="Close modal"
                className="p-2 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 shrink-0"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-5 space-y-4">
              <ReportChannelsFlow channelsData={channelsData} selectedScan={result} compact />
              <p className="text-[11px] text-center text-slate-600 dark:text-slate-400 pt-2 border-t border-slate-200 dark:border-slate-800">
                Always check the address bar shows the official .gov.in domain before entering any details.
              </p>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
