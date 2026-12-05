import React from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';
import { Button } from '../ui/Button';

export default function ErrorAlert({
  title = 'System Communication Error',
  message,
  onRetry,
  className = '',
}) {
  return (
    <div
      role="alert"
      className={`flex items-start gap-3 p-4 rounded-[var(--radius-lg)] bg-[var(--status-critical-bg)] border border-[var(--status-critical-border)] text-fg-primary ${className}`}
    >
      <AlertTriangle className="w-5 h-5 text-[var(--status-critical)] shrink-0 mt-0.5" aria-hidden="true" />
      <div className="flex-1 text-sm min-w-0">
        <div className="font-semibold text-[var(--status-critical)]">{title}</div>
        <div className="mt-1 text-fg-secondary text-xs leading-relaxed">
          {message || 'Failed to retrieve telemetry from backend services.'}
        </div>
        {onRetry && (
          <Button variant="danger" size="xs" icon={RefreshCw} onClick={onRetry} className="mt-3">
            Retry Request
          </Button>
        )}
      </div>
    </div>
  );
}
