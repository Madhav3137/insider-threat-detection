import React from 'react';
import {
  FolderKanban,
  AlertCircle,
  Clock,
  AlertTriangle,
  CheckCircle2,
} from 'lucide-react';
import { Card } from '../ui/Card';

const STAT_VARIANTS = [
  {
    key: 'total',
    title: 'Total Cases',
    icon: FolderKanban,
    colorVar: 'var(--accent)',
    subtext: 'All tracked incidents',
    getValue: (s) => s?.total_cases ?? 0,
  },
  {
    key: 'open',
    title: 'Open Cases',
    icon: AlertCircle,
    colorVar: 'var(--status-high)',
    subtext: 'Awaiting analyst triage',
    getValue: (s) => s?.open_cases ?? s?.by_status?.OPEN ?? 0,
  },
  {
    key: 'investigating',
    title: 'Investigating',
    icon: Clock,
    colorVar: 'var(--status-info)',
    subtext: 'Active analyst analysis',
    getValue: (s) => s?.investigating_cases ?? s?.by_status?.INVESTIGATING ?? 0,
  },
  {
    key: 'critical',
    title: 'Critical Cases',
    icon: AlertTriangle,
    colorVar: 'var(--status-critical)',
    subtext: 'Highest risk priority',
    getValue: (s) => s?.critical_cases ?? s?.by_severity?.CRITICAL ?? 0,
  },
  {
    key: 'resolved',
    title: 'Resolved',
    icon: CheckCircle2,
    colorVar: 'var(--status-low)',
    subtext: 'Findings classified',
    getValue: (s) => s?.resolved_cases ?? s?.by_status?.RESOLVED ?? 0,
  },
];

export default function CaseStats({ stats, loading = false }) {
  if (loading && !stats) {
    return (
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-3 sm:gap-4">
        {[...Array(5)].map((_, i) => (
          <div
            key={i}
            className="h-24 rounded-[var(--radius-lg)] bg-surface border border-border-subtle animate-pulse"
          />
        ))}
      </div>
    );
  }

  return (
    <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-3 sm:gap-4">
      {STAT_VARIANTS.map((item) => {
        const Icon = item.icon;
        return (
          <Card key={item.key} padding="md" className="flex flex-col justify-between">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-fg-secondary truncate">
                {item.title}
              </span>
              <span
                className="flex h-7 w-7 items-center justify-center rounded-[var(--radius-sm)] border border-border-subtle bg-surface-secondary"
                style={{ color: item.colorVar }}
              >
                <Icon className="h-3.5 w-3.5" />
              </span>
            </div>
            <div className="mt-3 flex items-baseline justify-between gap-2">
              <span className="font-sans text-2xl sm:text-[1.75rem] font-semibold text-fg-primary tabular-nums tracking-[-0.03em] leading-none">
                {item.getValue(stats)}
              </span>
              <span className="text-[11px] text-fg-muted hidden sm:inline truncate">
                {item.subtext}
              </span>
            </div>
          </Card>
        );
      })}
    </div>
  );
}
