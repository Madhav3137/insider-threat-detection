import React from 'react';

export default function AnomalyScoreGauge({ score, size = 'md' }) {
  const numScore = parseFloat(score) || 0.0;

  let textColor = 'text-[var(--status-low)]';
  let barColor = 'bg-[var(--status-low)]';
  let containerColors = 'border-[var(--status-low-border)] bg-[var(--status-low-bg)]';

  if (numScore >= 90.0) {
    textColor = 'text-[var(--status-critical)]';
    barColor = 'bg-[var(--status-critical)]';
    containerColors = 'border-[var(--status-critical-border)] bg-[var(--status-critical-bg)]';
  } else if (numScore >= 75.0) {
    textColor = 'text-[var(--status-high)]';
    barColor = 'bg-[var(--status-high)]';
    containerColors = 'border-[var(--status-high-border)] bg-[var(--status-high-bg)]';
  } else if (numScore >= 50.0) {
    textColor = 'text-[var(--status-medium)]';
    barColor = 'bg-[var(--status-medium)]';
    containerColors = 'border-[var(--status-medium-border)] bg-[var(--status-medium-bg)]';
  }

  const pct = `${Math.min(100, Math.max(0, numScore))}%`;

  if (size === 'sm') {
    return (
      <div className="flex items-center gap-2">
        <span className={`font-mono tabular-nums font-semibold text-sm ${textColor}`}>
          {numScore.toFixed(1)}
        </span>
        <div className="w-12 h-1.5 bg-surface-secondary rounded-full overflow-hidden border border-border-subtle">
          <div className={`h-full ${barColor}`} style={{ width: pct }} />
        </div>
      </div>
    );
  }

  if (size === 'lg') {
    return (
      <div
        className={`flex flex-col items-center justify-center p-4 rounded-[var(--radius-lg)] border ${containerColors}`}
      >
        <div className="text-[11px] font-medium uppercase tracking-wider text-fg-secondary mb-1">
          Anomaly Severity Index
        </div>
        <div className="flex items-baseline gap-1">
          <span className={`text-3xl sm:text-4xl font-semibold font-mono tabular-nums tracking-tight ${textColor}`}>
            {numScore.toFixed(1)}
          </span>
          <span className="text-xs font-mono text-fg-muted">/ 100</span>
        </div>
        <div className="w-full max-w-[180px] h-2 bg-surface rounded-full overflow-hidden mt-3 border border-border-subtle">
          <div className={`h-full transition-all duration-300 ${barColor}`} style={{ width: pct }} />
        </div>
        <div className="text-[11px] text-fg-secondary mt-2 font-mono">
          Isolation Forest normalized score
        </div>
      </div>
    );
  }

  return (
    <div
      className={`inline-flex items-center gap-2 px-2.5 py-1 rounded-[var(--radius-sm)] border ${containerColors}`}
    >
      <span className={`font-mono tabular-nums font-semibold text-sm ${textColor}`}>
        {numScore.toFixed(1)}
      </span>
      <div className="w-14 h-1.5 bg-surface rounded-full overflow-hidden border border-border-subtle">
        <div className={`h-full ${barColor}`} style={{ width: pct }} />
      </div>
    </div>
  );
}
