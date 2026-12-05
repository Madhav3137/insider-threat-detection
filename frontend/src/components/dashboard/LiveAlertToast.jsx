import React, { useEffect } from 'react';
import { Link } from 'react-router-dom';
import { ShieldAlert, X, ArrowRight } from 'lucide-react';
import { Badge } from '../ui/Badge';
import { Button, IconButton } from '../ui/Button';

const SEVERITY_ACCENT = {
  CRITICAL: {
    border: 'border-l-4 border-l-[var(--status-critical)]',
    badge: 'critical',
    icon: 'text-[var(--status-critical)]',
  },
  HIGH: {
    border: 'border-l-4 border-l-[var(--status-high)]',
    badge: 'high',
    icon: 'text-[var(--status-high)]',
  },
  MEDIUM: {
    border: 'border-l-4 border-l-[var(--status-medium)]',
    badge: 'medium',
    icon: 'text-[var(--status-medium)]',
  },
  LOW: {
    border: 'border-l-4 border-l-[var(--status-low)]',
    badge: 'low',
    icon: 'text-[var(--status-low)]',
  },
};

export default function LiveAlertToast({ alert, onDismiss, autoDismissMs = 8000 }) {
  useEffect(() => {
    if (!alert || !autoDismissMs) return;
    const timer = setTimeout(() => {
      onDismiss();
    }, autoDismissMs);
    return () => clearTimeout(timer);
  }, [alert, onDismiss, autoDismissMs]);

  if (!alert) return null;

  const severity = alert.severity?.toUpperCase() || 'MEDIUM';
  const styleCfg = SEVERITY_ACCENT[severity] || SEVERITY_ACCENT.MEDIUM;
  const isSimulated = alert.is_simulated || alert.source === 'SIMULATOR';
  const isModelAnomaly =
    alert.is_anomaly !== false && alert.alert_type !== 'INFORMATIONAL_OBSERVATION';

  return (
    <div className="fixed bottom-5 right-5 z-50 max-w-md w-[calc(100vw-2.5rem)] pointer-events-auto">
      <div
        className={`p-4 rounded-[var(--radius-lg)] border border-border-strong bg-surface shadow-[var(--shadow-popover)] ${styleCfg.border}`}
        role="alert"
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-3 mb-3">
          <div className="flex items-center gap-2">
            <ShieldAlert
              className={`w-4 h-4 shrink-0 ${isModelAnomaly ? styleCfg.icon : 'text-[var(--status-info)]'}`}
              aria-hidden="true"
            />
            <span className="text-xs font-semibold tracking-wider uppercase font-sans text-fg-primary">
              {isModelAnomaly ? 'NEW SECURITY ALERT' : 'ELEVATED OBSERVATION'}
            </span>
          </div>
          <IconButton
            onClick={onDismiss}
            aria-label="Dismiss alert"
            className="-mr-1 -mt-1"
          >
            <X className="w-4 h-4" />
          </IconButton>
        </div>

        {/* Alert Body */}
        <div className="bg-surface-secondary p-3 rounded-[var(--radius-md)] border border-border-subtle space-y-2 mb-3 text-xs font-sans">
          <div className="flex items-center justify-between gap-2">
            <span className="text-fg-secondary">Target User</span>
            <span className="font-mono font-semibold text-fg-primary">{alert.user_id}</span>
          </div>

          <div className="flex items-center justify-between gap-2">
            <span className="text-fg-secondary">Severity &amp; Score</span>
            <div className="flex items-center gap-2">
              <Badge variant={styleCfg.badge} size="sm" mono>
                {severity}
              </Badge>
              <span className="font-mono font-semibold text-fg-primary tabular-nums">
                {alert.anomaly_score != null ? Number(alert.anomaly_score).toFixed(1) : 'N/A'}
              </span>
            </div>
          </div>

          <div className="flex items-center justify-between gap-2">
            <span className="text-fg-secondary">Source</span>
            <Badge variant={isSimulated ? 'info' : 'teal'} size="sm" mono>
              {isSimulated ? 'SIMULATED' : alert.source || 'CERT_INGESTION'}
            </Badge>
          </div>

          <div className="flex items-center justify-between gap-2">
            <span className="text-fg-secondary">Detected</span>
            <span className="font-mono text-fg-secondary tabular-nums text-[11px]">
              {alert.timestamp
                ? new Date(alert.timestamp).toLocaleTimeString()
                : new Date().toLocaleTimeString()}
            </span>
          </div>
        </div>

        {/* Actions */}
        <div className="flex items-center justify-end gap-2">
          <Button variant="ghost" size="xs" onClick={onDismiss}>
            Dismiss
          </Button>
          {alert.alert_id && (
            <Link
              to={`/alerts/${alert.alert_id}`}
              onClick={onDismiss}
              className="inline-flex items-center gap-1.5 h-7 px-3 rounded-[var(--radius-sm)] text-xs font-medium bg-accent hover:bg-accent-hover text-accent-contrast transition-colors"
            >
              <span>View Alert</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </Link>
          )}
        </div>
      </div>
    </div>
  );
}
