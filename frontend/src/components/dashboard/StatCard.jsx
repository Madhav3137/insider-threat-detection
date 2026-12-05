import React from 'react';
import { Card } from '../ui/Card';

const VARIANT_STYLES = {
  default: {
    iconWrap: 'bg-[var(--accent-tint)] border-[var(--accent-border)] text-accent',
    accentBar: 'border-t-accent',
  },
  critical: {
    iconWrap:
      'bg-[var(--status-critical-bg)] border-[var(--status-critical-border)] text-[var(--status-critical)]',
    accentBar: 'border-t-[var(--status-critical)]',
  },
  high: {
    iconWrap:
      'bg-[var(--status-high-bg)] border-[var(--status-high-border)] text-[var(--status-high)]',
    accentBar: 'border-t-[var(--status-high)]',
  },
  investigating: {
    iconWrap:
      'bg-[var(--status-info-bg)] border-[var(--status-info-border)] text-[var(--status-info)]',
    accentBar: 'border-t-[var(--status-info)]',
  },
  resolved: {
    iconWrap:
      'bg-[var(--status-low-bg)] border-[var(--status-low-border)] text-[var(--status-low)]',
    accentBar: 'border-t-[var(--status-low)]',
  },
};

export default function StatCard({
  title,
  value,
  subtitle,
  icon: Icon,
  variant = 'default',
}) {
  const style = VARIANT_STYLES[variant] || VARIANT_STYLES.default;

  return (
    <Card
      padding="sm"
      className={`min-w-0 border-t-2 ${style.accentBar} hover:border-border-strong transition-colors`}
    >
      <div className="flex items-start justify-between gap-2 mb-2.5">
        <span className="text-[11px] font-semibold text-fg-secondary uppercase tracking-wider">
          {title}
        </span>
        {Icon && (
          <div
            className={`w-7 h-7 rounded-[var(--radius-sm)] border flex items-center justify-center shrink-0 ${style.iconWrap}`}
          >
            <Icon className="w-3.5 h-3.5" aria-hidden="true" />
          </div>
        )}
      </div>
      <div className="text-2xl sm:text-[1.875rem] font-semibold font-sans tabular-nums text-fg-primary tracking-[-0.03em] leading-none">
        {value ?? 0}
      </div>
      {subtitle && (
        <div className="mt-1 text-xs text-fg-muted truncate">
          {subtitle}
        </div>
      )}
    </Card>
  );
}
