import React from 'react';
import { Database, Activity, Shuffle, FileText } from 'lucide-react';

const SOURCE_CONFIG = {
  CERT: {
    label: 'REAL CERT DATA',
    bg: 'bg-cyan-950/80 border-cyan-700/60 text-cyan-300',
    dot: 'bg-cyan-400',
    icon: Database,
    title: 'Derived from verified CERT r4.2 organizational telemetry alerts',
  },
  MANUAL: {
    label: 'MANUAL / UNVERIFIED',
    bg: 'bg-slate-800/90 border-slate-600/80 text-slate-300',
    dot: 'bg-slate-400',
    icon: FileText,
    title: 'Manually created case without verified linked telemetry alert provenance',
  },
  SIMULATOR: {
    label: 'SIMULATED',
    bg: 'bg-purple-950/80 border-purple-700/60 text-purple-300',
    dot: 'bg-purple-400',
    icon: Activity,
    title: 'Synthetic threat scenario demonstration data — NOT a real incident',
  },
  SIMULATED: {
    label: 'SIMULATED',
    bg: 'bg-purple-950/80 border-purple-700/60 text-purple-300',
    dot: 'bg-purple-400',
    icon: Activity,
    title: 'Synthetic threat scenario demonstration data — NOT a real incident',
  },
  MIXED: {
    label: 'MIXED SOURCE',
    bg: 'bg-amber-950/80 border-amber-700/60 text-amber-300',
    dot: 'bg-amber-400',
    icon: Shuffle,
    title: 'Case references both real CERT and simulated anomaly telemetry',
  },
};

export default function SourceBadge({
  source = 'MANUAL',
  isSimulated = false,
  relatedAlertCount = null,
  className = '',
}) {
  let key = (source || 'MANUAL').toUpperCase();
  if (isSimulated && key !== 'MIXED') {
    key = 'SIMULATOR';
  } else if (key === 'CERT_INGESTION') {
    key = 'CERT';
  } else if (key === 'CERT' && relatedAlertCount === 0) {
    key = 'MANUAL';
  }

  const config = SOURCE_CONFIG[key] || SOURCE_CONFIG.MANUAL;
  const Icon = config.icon;

  return (
    <span
      title={config.title}
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded text-[11px] font-mono font-semibold uppercase tracking-wider border shadow-sm ${config.bg} ${className}`}
    >
      <Icon className="w-3 h-3 opacity-90" />
      <span>{config.label}</span>
    </span>
  );
}
