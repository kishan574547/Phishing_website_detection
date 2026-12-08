import React from 'react';

export default function RiskGauge({ score = 0, level = "LOW" }) {
  // Clamped score between 0 and 100
  const clamped = Math.max(0, Math.min(100, Math.round(score)));

  // Color selection based on risk band
  let strokeColor = "#10b981"; // Low (Green)
  let glowColor = "rgba(16, 185, 129, 0.25)";
  let textBadge = "text-emerald-500 bg-emerald-500/10 border-emerald-500/20";

  if (clamped >= 67) {
    strokeColor = "#ef4444"; // High (Red)
    glowColor = "rgba(239, 68, 68, 0.25)";
    textBadge = "text-rose-500 bg-rose-500/10 border-rose-500/20";
  } else if (clamped >= 34) {
    strokeColor = "#f59e0b"; // Medium (Amber)
    glowColor = "rgba(245, 158, 11, 0.25)";
    textBadge = "text-amber-500 bg-amber-500/10 border-amber-500/20";
  }

  // Circular gauge constants
  const size = 180;
  const strokeWidth = 14;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  // Use a 240-degree arc for dashboard speedometer feel
  const arcPercentage = 0.75;
  const totalArcLength = circumference * arcPercentage;
  const strokeDashoffset = totalArcLength - (clamped / 100) * totalArcLength;

  return (
    <div className="flex flex-col items-center justify-center p-4">
      <div className="relative" style={{ width: size, height: size }}>
        {/* Glow backdrop */}
        <div 
          className="absolute inset-0 rounded-full blur-xl pointer-events-none transition-all duration-500"
          style={{ background: glowColor }}
        />

        <svg className="w-full h-full -rotate-90 transform" viewBox={`0 0 ${size} ${size}`}>
          {/* Track background */}
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            stroke="currentColor"
            strokeWidth={strokeWidth}
            className="text-slate-200 dark:text-slate-800"
            fill="transparent"
            strokeDasharray={`${totalArcLength} ${circumference}`}
            strokeLinecap="round"
          />

          {/* Dynamic Fill Arc */}
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            stroke={strokeColor}
            strokeWidth={strokeWidth}
            fill="transparent"
            strokeDasharray={`${totalArcLength} ${circumference}`}
            strokeDashoffset={strokeDashoffset}
            strokeLinecap="round"
            className="transition-all duration-700 ease-out"
          />
        </svg>

        {/* Inner Centered Metrics */}
        <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
          <span className="text-4xl font-extrabold tracking-tight font-mono text-slate-900 dark:text-white">
            {clamped}
          </span>
          <span className="text-[11px] font-semibold text-slate-400 dark:text-slate-500 uppercase tracking-wider">
            Risk Score
          </span>
          <span className={`mt-1 text-xs font-bold px-2 py-0.5 rounded-full border ${textBadge}`}>
            {level} RISK
          </span>
        </div>
      </div>

      {/* Scale Range labels */}
      <div className="w-full max-w-[200px] flex justify-between text-[11px] font-mono text-slate-400 dark:text-slate-500 mt-2">
        <span>0 (Safe)</span>
        <span>50 (Med)</span>
        <span>100 (Crit)</span>
      </div>
    </div>
  );
}
