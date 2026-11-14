import React from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';

export default function ErrorAlert({
  title = 'System Communication Error',
  message,
  onRetry,
  className = '',
}) {
  return (
    <div
      className={`flex items-start gap-3 p-4 rounded-lg bg-red-950/40 border border-red-800/60 text-red-200 ${className}`}
    >
      <AlertTriangle className="w-5 h-5 text-red-400 shrink-0 mt-0.5" />
      <div className="flex-1 text-sm">
        <div className="font-semibold text-red-300">{title}</div>
        <div className="mt-1 text-red-200/80 font-mono text-xs leading-relaxed">
          {message || 'Failed to retrieve telemetry from backend services.'}
        </div>
        {onRetry && (
          <button
            onClick={onRetry}
            className="mt-3 inline-flex items-center gap-1.5 px-3 py-1 bg-red-900/60 hover:bg-red-800/80 text-red-200 text-xs font-medium rounded transition-colors border border-red-700/50 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Retry Request
          </button>
        )}
      </div>
    </div>
  );
}
