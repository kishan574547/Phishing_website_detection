/**
 * PhishShield Plus Frontend Tab Registry.
 * Drives the "More tools" dropdown and mobile drawer inside Navbar.jsx.
 */
import { Eye, MessageSquareWarning, MailWarning, GraduationCap, Zap, BarChart3, Play } from 'lucide-react';
import UrlExplainerPage from './pages/UrlExplainerPage';
import SmishingIndiaPage from './pages/SmishingIndiaPage';
import EmailAnalyzerPage from './pages/EmailAnalyzerPage';
import AwarenessTrainerPage from './pages/AwarenessTrainerPage';
import AttackSimulatorPage from './pages/AttackSimulatorPage';
import AnalystInsightsPage from './pages/AnalystInsightsPage';
import DemoModePage from './pages/DemoModePage';

export const PLUS_FRONTEND_ENABLED = import.meta.env.VITE_PLUS_ENABLED !== 'false';

export const PLUS_TABS = [
  {
    id: 'url-explainer',
    label: 'URL Explainer',
    description: 'Color-coded URL anatomy, brand comparison & static preview',
    icon: Eye,
    component: UrlExplainerPage,
  },
  {
    id: 'smishing-india',
    label: 'Smishing India',
    description: 'Multilingual SMS scam detector (UPI, KYC, Hindi & Tamil)',
    icon: MessageSquareWarning,
    component: SmishingIndiaPage,
  },
  {
    id: 'email-analyzer',
    label: 'Email Analyzer',
    description: 'Offline .eml forensics for SPF/DKIM/DMARC & spoofed links',
    icon: MailWarning,
    component: EmailAnalyzerPage,
  },
  {
    id: 'awareness-trainer',
    label: 'Awareness Trainer',
    description: '15-scenario phishing quiz with red flags & weakness tracking',
    icon: GraduationCap,
    component: AwarenessTrainerPage,
  },
  {
    id: 'attack-simulator',
    label: 'Attack Simulator',
    description: 'Defensive string-level evasion test across 10 attack techniques',
    icon: Zap,
    component: AttackSimulatorPage,
  },
  {
    id: 'analyst-insights',
    label: 'Analyst Insights',
    description: 'Read-only SOC posture score, brand trends & CSV/HTML export',
    icon: BarChart3,
    component: AnalystInsightsPage,
  },
  {
    id: 'demo-mode',
    label: 'Demo Mode',
    description: 'Guided 2-minute live sequence through core detection flows',
    icon: Play,
    component: DemoModePage,
  },
];
