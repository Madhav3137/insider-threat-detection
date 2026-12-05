import React from 'react';
import { CheckCircle2, AlertTriangle, Info, AlertCircle, X } from 'lucide-react';
import { IconButton } from './Button';

const TOAST_STYLES = {
  info: {
    container:
      'bg-[var(--status-info-bg)] border-[var(--status-info-border)] text-fg-primary',
    icon: Info,
    iconCls: 'text-[var(--status-info)]',
  },
  success: {
    container:
      'bg-[var(--status-low-bg)] border-[var(--status-low-border)] text-fg-primary',
    icon: CheckCircle2,
    iconCls: 'text-[var(--status-success)]',
  },
  warning: {
    container:
      'bg-[var(--status-medium-bg)] border-[var(--status-medium-border)] text-fg-primary',
    icon: AlertTriangle,
    iconCls: 'text-[var(--status-warning)]',
  },
  error: {
    container:
      'bg-[var(--status-critical-bg)] border-[var(--status-critical-border)] text-fg-primary',
    icon: AlertCircle,
    iconCls: 'text-[var(--status-error)]',
  },
};

export function Toast({
  variant = 'info',
  title,
  message,
  onDismiss,
  floating = false,
  className = '',
}) {
  const cfg = TOAST_STYLES[variant] || TOAST_STYLES.info;
  const Icon = cfg.icon;
  const posCls = floating ? 'fixed bottom-5 right-5 z-50 max-w-md w-[calc(100vw-2.5rem)] shadow-[var(--shadow-popover)]' : '';

  return (
    <div
      role={variant === 'error' ? 'alert' : 'status'}
      className={`flex items-start gap-3 px-4 py-3 rounded-[var(--radius-lg)] border ${cfg.container} ${posCls} ${className}`}
    >
      <Icon className={`w-4 h-4 shrink-0 mt-0.5 ${cfg.iconCls}`} aria-hidden="true" />
      <div className="flex-1 min-w-0 text-xs">
        {title && <div className="font-semibold text-fg-primary">{title}</div>}
        {message && <div className="text-fg-secondary mt-0.5 leading-relaxed">{message}</div>}
      </div>
      {onDismiss && (
        <IconButton onClick={onDismiss} aria-label="Dismiss notification" className="-mr-1 -mt-1">
          <X className="w-3.5 h-3.5" />
        </IconButton>
      )}
    </div>
  );
}
