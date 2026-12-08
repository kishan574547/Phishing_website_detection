import React, { useState, useEffect, useRef } from 'react';
import {
  Shield, ShieldAlert, BarChart3, History, LineChart, Sun, Moon,
  ExternalLink, Zap, ChevronDown, Menu, X, FileCode2, Check, Sparkles, Flag
} from 'lucide-react';
import { PLUS_TABS, PLUS_FRONTEND_ENABLED } from '../plus';

const PRIMARY_TABS = [
  { id: 'analyze', label: 'Analyze URL', description: 'Scan single URLs, QR codes, or SMS text', icon: ShieldAlert },
  { id: 'robustness', label: 'Red Team Lab', description: 'Adversarial evasion test metrics & telemetry', icon: Zap },
  { id: 'models', label: 'Model Performance', description: '5-model benchmarks, calibration & zero-day eval', icon: BarChart3 },
  { id: 'history', label: 'Scan History', description: 'Audited scan log and analyst incident exports', icon: History },
  { id: 'monitoring', label: 'Monitoring', description: 'FP/FN error rates & covariate feature drift', icon: LineChart },
  { id: 'report', label: 'Report Fraud', description: 'Official cybercrime reporting channels & evidence copy', icon: Flag },
];

export default function Navbar({ activeTab, setActiveTab, darkMode, setDarkMode }) {
  const [menuOpen, setMenuOpen] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [isCompactDesktop, setIsCompactDesktop] = useState(() =>
    typeof window !== 'undefined' ? window.innerWidth < 1100 : false
  );

  const dropdownRef = useRef(null);
  const triggerBtnRef = useRef(null);
  const itemRefs = useRef([]);

  const plusTabs = PLUS_FRONTEND_ENABLED ? PLUS_TABS : [];
  const activePlusTab = plusTabs.find((t) => t.id === activeTab);
  const activePrimaryTab = PRIMARY_TABS.find((t) => t.id === activeTab);

  // Track 1100px breakpoint so dropdown exposes collapsed primary tabs between 768px and 1099px
  useEffect(() => {
    const onResize = () => {
      const compact = window.innerWidth < 1100;
      setIsCompactDesktop(compact);
      if (window.innerWidth >= 768) {
        setMobileOpen(false);
      }
    };
    window.addEventListener('resize', onResize);
    return () => window.removeEventListener('resize', onResize);
  }, []);

  // Close dropdown on outside click and Escape key
  useEffect(() => {
    const handlePointerDown = (e) => {
      if (dropdownRef.current && !dropdownRef.current.contains(e.target)) {
        setMenuOpen(false);
      }
    };
    const handleKeyDown = (e) => {
      if (e.key === 'Escape') {
        if (menuOpen) {
          setMenuOpen(false);
          triggerBtnRef.current?.focus();
        }
        if (mobileOpen) {
          setMobileOpen(false);
        }
      }
    };
    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [menuOpen, mobileOpen]);

  const selectTab = (id) => {
    setActiveTab(id);
    setMenuOpen(false);
    setMobileOpen(false);
  };

  // Combine items for keyboard arrow navigation when dropdown is open
  const dropdownItems = isCompactDesktop ? [...PRIMARY_TABS, ...plusTabs] : plusTabs;

  const handleMenuKeyDown = (e) => {
    const items = itemRefs.current.filter(Boolean);
    if (!items.length) return;
    const idx = items.indexOf(document.activeElement);

    if (e.key === 'ArrowDown') {
      e.preventDefault();
      const next = items[(idx + 1) % items.length];
      next?.focus();
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      const prev = items[(idx - 1 + items.length) % items.length];
      prev?.focus();
    } else if (e.key === 'Home') {
      e.preventDefault();
      items[0]?.focus();
    } else if (e.key === 'End') {
      e.preventDefault();
      items[items.length - 1]?.focus();
    }
  };

  const handleTriggerKeyDown = (e) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (!menuOpen) {
        setMenuOpen(true);
        setTimeout(() => itemRefs.current[0]?.focus(), 10);
      } else {
        itemRefs.current[0]?.focus();
      }
    }
  };

  const moreButtonLabel = activePlusTab
    ? `More tools: ${activePlusTab.label}`
    : isCompactDesktop && activePrimaryTab
      ? `More tools: ${activePrimaryTab.label}`
      : 'More tools';

  const isMoreHighlighted = Boolean(activePlusTab || (isCompactDesktop && activePrimaryTab));

  const focusRing =
    'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 dark:focus-visible:ring-blue-400 focus-visible:ring-offset-2 focus-visible:ring-offset-white dark:focus-visible:ring-offset-[#090d16]';

  let itemRefCounter = 0;
  itemRefs.current = [];

  return (
    <header className="sticky top-0 z-50 h-16 bg-white/95 dark:bg-[#090d16]/95 backdrop-blur-md border-b border-slate-200 dark:border-slate-800/80 transition-colors shadow-sm">
      <div className="max-w-7xl mx-auto h-full px-3 sm:px-6 lg:px-8 flex items-center justify-between gap-2">
        {/* Left: Logo + Active Defense Badge */}
        <button
          type="button"
          onClick={() => selectTab('analyze')}
          title="Return to URL Analyzer"
          className={`flex items-center space-x-2.5 shrink-0 select-none group rounded-xl py-1 pr-1 text-left ${focusRing}`}
        >
          <div className="w-9 h-9 rounded-xl bg-gradient-to-tr from-blue-600 via-indigo-600 to-cyan-500 flex items-center justify-center text-white shadow-md shadow-blue-500/25 shrink-0 group-hover:scale-105 transition-transform duration-150">
            <Shield className="w-5 h-5" />
          </div>
          <div className="flex items-center space-x-2">
            <span className="font-extrabold text-sm sm:text-base tracking-tight text-slate-900 dark:text-white whitespace-nowrap leading-none">
              PhishShield <span className="bg-gradient-to-r from-blue-600 to-cyan-500 dark:from-blue-400 dark:to-cyan-300 bg-clip-text text-transparent">ML</span>
            </span>
            <span className="hidden min-[420px]:max-[1099px]:inline-flex min-[1220px]:inline-flex text-[10px] uppercase font-bold tracking-wider px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/30 whitespace-nowrap">
              Active Defense
            </span>
          </div>
        </button>

        {/* Center/Right Single Primary Navigation */}
        <nav aria-label="Primary Navigation" className="hidden md:flex items-center gap-0.5 xl:gap-1 shrink-0">
          {/* Primary tabs visible cleanly at >= 1100px */}
          <div className="hidden min-[1100px]:flex items-center gap-0.5 xl:gap-1">
            {PRIMARY_TABS.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => selectTab(item.id)}
                  aria-current={isActive ? 'page' : undefined}
                  className={`flex items-center space-x-1 xl:space-x-1.5 px-2 xl:px-2.5 py-2 rounded-lg text-[11px] xl:text-xs font-semibold whitespace-nowrap transition-colors ${focusRing} ${
                    isActive
                      ? 'bg-blue-600 text-white shadow-sm'
                      : 'text-slate-700 dark:text-slate-200 hover:text-slate-950 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800/80'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5 shrink-0" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </div>

          {/* "More tools" Dropdown (Holds Plus tabs; also holds collapsed primary tabs below 1100px) */}
          {(plusTabs.length > 0 || isCompactDesktop) && (
            <div ref={dropdownRef} className="relative">
              <button
                ref={triggerBtnRef}
                type="button"
                aria-haspopup="menu"
                aria-expanded={menuOpen}
                aria-controls="more-tools-menu"
                onClick={() => setMenuOpen((o) => !o)}
                onKeyDown={handleTriggerKeyDown}
                className={`flex items-center space-x-1.5 px-3 py-2 rounded-lg text-xs font-semibold whitespace-nowrap transition-colors ${focusRing} ${isMoreHighlighted
                  ? 'bg-indigo-600 text-white shadow-sm'
                  : 'text-slate-700 dark:text-slate-200 bg-slate-100/90 dark:bg-slate-800/70 hover:bg-slate-200/80 dark:hover:bg-slate-800 border border-slate-200 dark:border-slate-700'
                  }`}
              >
                <Sparkles className="w-3.5 h-3.5 shrink-0" />
                <span className="max-w-[165px] truncate">{moreButtonLabel}</span>
                <ChevronDown className={`w-3.5 h-3.5 shrink-0 transition-transform ${menuOpen ? 'rotate-180' : ''}`} />
              </button>

              {menuOpen && (
                <div
                  id="more-tools-menu"
                  role="menu"
                  aria-label="More security tools"
                  onKeyDown={handleMenuKeyDown}
                  className="absolute right-0 mt-2 w-80 max-w-[90vw] rounded-2xl bg-white dark:bg-[#0f172a] border border-slate-200 dark:border-slate-700 shadow-xl py-2 z-50 max-h-[80vh] overflow-y-auto"
                >
                  {isCompactDesktop && (
                    <div className="px-2 pb-1 mb-1 border-b border-slate-200 dark:border-slate-800">
                      <div className="px-2 py-1 text-[10px] font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                        Main
                      </div>
                      {PRIMARY_TABS.map((item) => {
                        const Icon = item.icon;
                        const isActive = activeTab === item.id;
                        const refIdx = itemRefCounter++;
                        return (
                          <button
                            key={item.id}
                            ref={(el) => { itemRefs.current[refIdx] = el; }}
                            type="button"
                            role="menuitem"
                            onClick={() => selectTab(item.id)}
                            className={`w-full flex items-start space-x-3 px-2.5 py-2 rounded-xl text-left transition ${focusRing} ${isActive
                              ? 'bg-blue-600 text-white'
                              : 'text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800'
                              }`}
                          >
                            <Icon className="w-4 h-4 shrink-0 mt-0.5" />
                            <div className="min-w-0 flex-1">
                              <div className="text-xs font-bold flex items-center justify-between">
                                <span>{item.label}</span>
                                {isActive && <Check className="w-3.5 h-3.5 shrink-0" />}
                              </div>
                              <div className={`text-[11px] truncate ${isActive ? 'text-blue-100' : 'text-slate-500 dark:text-slate-400'}`}>
                                {item.description}
                              </div>
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  )}

                  {plusTabs.length > 0 && (
                    <div className="px-2">
                      {isCompactDesktop && (
                        <div className="px-2 py-1 text-[10px] font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                          More tools
                        </div>
                      )}
                      {plusTabs.map((item) => {
                        const Icon = item.icon || Sparkles;
                        const isActive = activeTab === item.id;
                        const refIdx = itemRefCounter++;
                        return (
                          <button
                            key={item.id}
                            ref={(el) => { itemRefs.current[refIdx] = el; }}
                            type="button"
                            role="menuitem"
                            onClick={() => selectTab(item.id)}
                            className={`w-full flex items-start space-x-3 px-2.5 py-2 rounded-xl text-left transition ${focusRing} ${isActive
                              ? 'bg-indigo-600 text-white'
                              : 'text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800'
                              }`}
                          >
                            <Icon className="w-4 h-4 shrink-0 mt-0.5" />
                            <div className="min-w-0 flex-1">
                              <div className="text-xs font-bold flex items-center justify-between">
                                <span>{item.label}</span>
                                {isActive && <Check className="w-3.5 h-3.5 shrink-0" />}
                              </div>
                              <div className={`text-[11px] line-clamp-1 ${isActive ? 'text-indigo-100' : 'text-slate-500 dark:text-slate-400'}`}>
                                {item.description || 'Additional detection module'}
                              </div>
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </nav>

        {/* Right Utility Actions: FastAPI Docs Icon Button + Theme Toggle + Mobile Hamburger */}
        <div className="flex items-center space-x-1.5 sm:space-x-2 shrink-0">
          <a
            href={import.meta.env.VITE_API_DOCS_URL || '/docs'}
            target="_blank"
            rel="noreferrer"
            title="Open FastAPI Swagger Documentation"
            aria-label="Open FastAPI Swagger Documentation"
            className={`p-2 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:text-blue-600 dark:hover:text-blue-400 hover:bg-slate-100 dark:hover:bg-slate-800 bg-white dark:bg-slate-900 transition shadow-sm ${focusRing}`}
          >
            <FileCode2 className="w-4 h-4 shrink-0" />
          </a>

          <button
            type="button"
            onClick={() => setDarkMode(!darkMode)}
            aria-label={darkMode ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
            title={darkMode ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
            className={`p-2 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 bg-white dark:bg-slate-900 transition shadow-sm ${focusRing}`}
          >
            {darkMode ? <Sun className="w-4 h-4 text-amber-400" /> : <Moon className="w-4 h-4 text-slate-700" />}
          </button>

          {/* Hamburger Button (< 768px) */}
          <button
            type="button"
            onClick={() => setMobileOpen((m) => !m)}
            aria-label={mobileOpen ? 'Close navigation drawer' : 'Open navigation drawer'}
            aria-expanded={mobileOpen}
            aria-controls="mobile-nav-drawer"
            className={`md:hidden p-2 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 bg-white dark:bg-slate-900 transition shadow-sm ${focusRing}`}
          >
            {mobileOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
          </button>
        </div>
      </div>

      {/* Mobile Drawer (< 768px) with Two Groups: "Main" and "More tools" */}
      {mobileOpen && (
        <div
          id="mobile-nav-drawer"
          role="dialog"
          aria-label="Mobile navigation menu"
          className="md:hidden fixed top-16 left-0 right-0 bottom-0 bg-slate-950/50 backdrop-blur-sm z-40"
          onClick={() => setMobileOpen(false)}
        >
          <div
            className="bg-white dark:bg-[#090d16] border-b border-slate-200 dark:border-slate-800 px-4 py-4 max-h-[80vh] overflow-y-auto shadow-2xl space-y-4"
            onClick={(e) => e.stopPropagation()}
          >
            <div>
              <div className="px-2 pb-1.5 text-[11px] font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                Main
              </div>
              <div className="space-y-1">
                {PRIMARY_TABS.map((item) => {
                  const Icon = item.icon;
                  const isActive = activeTab === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => selectTab(item.id)}
                      className={`w-full flex items-center space-x-3 px-3 py-2.5 rounded-xl text-xs font-bold transition ${focusRing} ${isActive
                        ? 'bg-blue-600 text-white'
                        : 'text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800'
                        }`}
                    >
                      <Icon className="w-4 h-4 shrink-0" />
                      <span>{item.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            {plusTabs.length > 0 && (
              <div className="pt-3 border-t border-slate-200 dark:border-slate-800">
                <div className="px-2 pb-1.5 text-[11px] font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  More tools
                </div>
                <div className="space-y-1">
                  {plusTabs.map((item) => {
                    const Icon = item.icon || Sparkles;
                    const isActive = activeTab === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => selectTab(item.id)}
                        className={`w-full flex items-start space-x-3 px-3 py-2.5 rounded-xl text-left transition ${focusRing} ${isActive
                          ? 'bg-indigo-600 text-white'
                          : 'text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800'
                          }`}
                      >
                        <Icon className="w-4 h-4 shrink-0 mt-0.5" />
                        <div className="min-w-0">
                          <div className="text-xs font-bold">{item.label}</div>
                          <div className={`text-[11px] ${isActive ? 'text-indigo-100' : 'text-slate-500 dark:text-slate-400'}`}>
                            {item.description}
                          </div>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </header>
  );
}
