import React, { useState, useEffect } from 'react';
import Navbar from './components/Navbar';
import AnalyzePage from './pages/AnalyzePage';
import RobustnessPage from './pages/RobustnessPage';
import ModelPerformancePage from './pages/ModelPerformancePage';
import HistoryPage from './pages/HistoryPage';
import MonitoringPage from './pages/MonitoringPage';
import ReportFraudPage from './plus/report/ReportFraudPage';
import { PLUS_TABS, PLUS_FRONTEND_ENABLED } from './plus';
import { Shield, ShieldAlert, Cpu, Heart, CheckCircle2 } from 'lucide-react';

export default function App() {
  const [activeTab, setActiveTab] = useState('analyze');
  const [modelMeta, setModelMeta] = useState(null);
  const [darkMode, setDarkMode] = useState(() => {
    const saved = localStorage.getItem('phishshield_theme');
    return saved ? saved === 'dark' : true; // Default to dark cyber aesthetic
  });

  useEffect(() => {
    fetch('/api/metrics')
      .then(res => (res.ok ? res.json() : null))
      .then(data => {
        if (data) setModelMeta(data);
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (darkMode) {
      document.documentElement.classList.add('dark');
      localStorage.setItem('phishshield_theme', 'dark');
    } else {
      document.documentElement.classList.remove('dark');
      localStorage.setItem('phishshield_theme', 'light');
    }
  }, [darkMode]);

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-[#080c14] text-slate-800 dark:text-slate-100 flex flex-col selection:bg-blue-500 selection:text-white transition-colors duration-200">
      
      {/* Top Navigation */}
      <Navbar 
        activeTab={activeTab} 
        setActiveTab={setActiveTab} 
        darkMode={darkMode} 
        setDarkMode={setDarkMode} 
      />

      {/* Main Content Area */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 pt-8 pb-16">
        {activeTab === 'analyze' && <AnalyzePage />}
        {activeTab === 'robustness' && <RobustnessPage />}
        {activeTab === 'models' && <ModelPerformancePage />}
        {activeTab === 'history' && <HistoryPage />}
        {activeTab === 'monitoring' && <MonitoringPage />}
        {activeTab === 'report' && <ReportFraudPage />}
        {PLUS_FRONTEND_ENABLED && PLUS_TABS.map((tab) => (
          activeTab === tab.id ? React.createElement(tab.component, { key: tab.id, setActiveTab }) : null
        ))}
      </main>

      {/* Security Dashboard Footer */}
      <footer className="border-t border-slate-200 dark:border-slate-800/80 bg-white/50 dark:bg-slate-900/40 py-6 text-xs text-slate-500 dark:text-slate-400">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 flex flex-col sm:flex-row items-center justify-between gap-3">
          <div className="flex items-center space-x-2">
            <Shield className="w-4 h-4 text-blue-500" />
            <span className="font-semibold text-slate-700 dark:text-slate-300">
              PhishShield ML Defensive Countermeasure
            </span>
            <span>•</span>
            <span>Capstone Research Implementation</span>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <span className="flex items-center space-x-1.5">
              <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" />
              <span>{modelMeta?.champion_model || 'Random Forest'} Active</span>
            </span>
            {modelMeta?.model_version && (
              <span
                className="px-2 py-0.5 rounded-full bg-blue-500/10 text-blue-600 dark:text-blue-400 border border-blue-500/20 font-mono text-[11px] font-semibold"
                title={modelMeta?.trained_at ? `Trained on ${modelMeta.trained_at}` : 'Model Artifact Version'}
              >
                {modelMeta.model_version}
                {modelMeta?.trained_at ? ` · Trained ${String(modelMeta.trained_at).slice(0, 10)}` : ''}
              </span>
            )}
            <span>•</span>
            <span>Zero Domain Leakage Validated</span>
          </div>
        </div>
      </footer>

    </div>
  );
}
