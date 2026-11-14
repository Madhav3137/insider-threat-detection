import React from 'react';

export default function AnomalyScoreGauge({ score, size = 'md' }) {
  const numScore = parseFloat(score) || 0.0;

  // Determine color palette based on anomaly score
  let color = 'text-cyan-400';
  let barColor = 'bg-cyan-500';
  let bgGlow = 'border-cyan-500/30 bg-cyan-950/20';

  if (numScore >= 90.0) {
    color = 'text-red-400';
    barColor = 'bg-red-500';
    bgGlow = 'border-red-500/40 bg-red-950/30';
  } else if (numScore >= 75.0) {
    color = 'text-orange-400';
    barColor = 'bg-orange-500';
    bgGlow = 'border-orange-500/40 bg-orange-950/30';
  } else if (numScore >= 50.0) {
    color = 'text-yellow-400';
    barColor = 'bg-yellow-500';
    bgGlow = 'border-yellow-500/40 bg-yellow-950/30';
  }

  if (size === 'sm') {
    return (
      <div className="flex items-center gap-2">
        <span className={`font-mono font-bold text-sm ${color}`}>
          {numScore.toFixed(1)}
        </span>
        <div className="w-12 h-1.5 bg-slate-800 rounded-full overflow-hidden">
          <div
            className={`h-full ${barColor}`}
            style={{ width: `${Math.min(100, Math.max(0, numScore))}%` }}
          />
        </div>
      </div>
    );
  }

  if (size === 'lg') {
    return (
      <div className={`flex flex-col items-center justify-center p-4 rounded-xl border ${bgGlow}`}>
        <div className="text-xs uppercase tracking-widest text-slate-400 mb-1">Anomaly Severity Index</div>
        <div className="flex items-baseline gap-1">
          <span className={`text-4xl font-extrabold font-mono tracking-tight ${color}`}>
            {numScore.toFixed(1)}
          </span>
          <span className="text-sm font-semibold text-slate-500">/ 100</span>
        </div>
        <div className="w-full max-w-[180px] h-2 bg-slate-800 rounded-full overflow-hidden mt-3">
          <div
            className={`h-full transition-all duration-500 ${barColor}`}
            style={{ width: `${Math.min(100, Math.max(0, numScore))}%` }}
          />
        </div>
        <div className="text-[11px] text-slate-400 mt-2 font-mono">
          Isolation Forest normalized path length
        </div>
      </div>
    );
  }

  return (
    <div className={`inline-flex items-center gap-2 px-2.5 py-1 rounded-md border ${bgGlow}`}>
      <span className={`font-mono font-bold text-base ${color}`}>
        {numScore.toFixed(1)}
      </span>
      <div className="w-16 h-1.5 bg-slate-800 rounded-full overflow-hidden">
        <div
          className={`h-full ${barColor}`}
          style={{ width: `${Math.min(100, Math.max(0, numScore))}%` }}
        />
      </div>
    </div>
  );
}
