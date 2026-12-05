import React from 'react';

const BADGE_VARIANTS = {
  neutral:
    'bg-[var(--status-neutral-bg)] text-[var(--status-neutral)] border-[var(--status-neutral-border)]',
  teal: 'bg-[var(--accent-tint)] text-accent border-[var(--accent-border)]',
  critical:
    'bg-[var(--status-critical-bg)] text-[var(--status-critical)] border-[var(--status-critical-border)]',
  high: 'bg-[var(--status-high-bg)] text-[var(--status-high)] border-[var(--status-high-border)]',
  medium:
    'bg-[var(--status-medium-bg)] text-[var(--status-medium)] border-[var(--status-medium-border)]',
  low: 'bg-[var(--status-low-bg)] text-[var(--status-low)] border-[var(--status-low-border)]',
  info: 'bg-[var(--status-info-bg)] text-[var(--status-info)] border-[var(--status-info-border)]',
  success:
    'bg-[var(--status-low-bg)] text-[var(--status-success)] border-[var(--status-low-border)]',
  warning:
    'bg-[var(--status-medium-bg)] text-[var(--status-warning)] border-[var(--status-medium-border)]',
  error:
    'bg-[var(--status-critical-bg)] text-[var(--status-error)] border-[var(--status-critical-border)]',
};

const DOT_COLORS = {
  neutral: 'bg-[var(--status-neutral)]',
  teal: 'bg-accent',
  critical: 'bg-[var(--status-critical)]',
  high: 'bg-[var(--status-high)]',
  medium: 'bg-[var(--status-medium)]',
  low: 'bg-[var(--status-low)]',
  info: 'bg-[var(--status-info)]',
  success: 'bg-[var(--status-success)]',
  warning: 'bg-[var(--status-warning)]',
  error: 'bg-[var(--status-error)]',
};

const SIZE_CLASSES = {
  sm: 'px-2 py-0.5 text-[11px]',
  md: 'px-2.5 py-0.5 text-xs',
};

export function Badge({
  children,
  variant = 'neutral',
  size = 'sm',
  dot = false,
  mono = false,
  className = '',
  ...props
}) {
  const variantCls = BADGE_VARIANTS[variant] || BADGE_VARIANTS.neutral;
  const dotCls = DOT_COLORS[variant] || DOT_COLORS.neutral;
  const sizeCls = SIZE_CLASSES[size] || SIZE_CLASSES.sm;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-[var(--radius-sm)] border font-medium leading-tight whitespace-nowrap ${
        mono ? 'font-mono' : 'font-sans'
      } ${variantCls} ${sizeCls} ${className}`}
      {...props}
    >
      {dot && <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dotCls}`} aria-hidden="true" />}
      {children}
    </span>
  );
}
