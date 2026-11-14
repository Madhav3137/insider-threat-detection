import React from 'react';

const STATUS_CONFIG = {
  OPEN: {
    label: 'Open',
    classes: 'bg-rose-500/10 text-rose-400 border-rose-500/30',
  },
  INVESTIGATING: {
    label: 'Investigating',
    classes: 'bg-blue-500/10 text-blue-400 border-blue-500/30',
  },
  RESOLVED: {
    label: 'Resolved',
    classes: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
  },
  FALSE_POSITIVE: {
    label: 'False Positive',
    classes: 'bg-slate-700/30 text-slate-400 border-slate-600/40',
  },
  CLOSED: {
    label: 'Closed',
    classes: 'bg-slate-800/80 text-slate-400 border-slate-700/60',
  },
};

export default function StatusBadge({ status, className = '' }) {
  const norm = (status || 'OPEN').toUpperCase();
  const config = STATUS_CONFIG[norm] || STATUS_CONFIG.OPEN;

  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded text-xs font-medium border ${config.classes} ${className}`}
    >
      {config.label}
    </span>
  );
}
