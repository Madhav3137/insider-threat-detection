import React from 'react';

const SEVERITY_CONFIG = {
  CRITICAL: {
    label: 'CRITICAL',
    bg: 'bg-red-950/80 border-red-800/80 text-red-300',
    dot: 'bg-red-500 shadow-[0_0_8px_#ef4444]',
  },
  HIGH: {
    label: 'HIGH',
    bg: 'bg-orange-950/80 border-orange-800/80 text-orange-300',
    dot: 'bg-orange-500 shadow-[0_0_8px_#f97316]',
  },
  MEDIUM: {
    label: 'MEDIUM',
    bg: 'bg-yellow-950/80 border-yellow-800/80 text-yellow-300',
    dot: 'bg-yellow-500 shadow-[0_0_8px_#eab308]',
  },
  LOW: {
    label: 'LOW',
    bg: 'bg-cyan-950/80 border-cyan-800/80 text-cyan-300',
    dot: 'bg-cyan-500 shadow-[0_0_8px_#06b6d4]',
  },
};

export default function SeverityBadge({ severity, className = '' }) {
  const norm = (severity || 'LOW').toUpperCase();
  const config = SEVERITY_CONFIG[norm] || SEVERITY_CONFIG.LOW;

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded text-xs font-semibold uppercase tracking-wider border ${config.bg} ${className}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full ${config.dot}`} />
      {config.label}
    </span>
  );
}
