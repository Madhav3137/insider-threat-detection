import React, { useEffect } from 'react';
import { Link } from 'react-router-dom';
import { ShieldAlert, X, ArrowRight } from 'lucide-react';

const SEVERITY_STYLES = {
  CRITICAL: 'bg-red-950/90 border-red-500/80 text-red-300 shadow-red-950/50',
  HIGH: 'bg-amber-950/90 border-amber-500/80 text-amber-300 shadow-amber-950/50',
  MEDIUM: 'bg-yellow-950/90 border-yellow-500/80 text-yellow-300 shadow-yellow-950/50',
  LOW: 'bg-blue-950/90 border-blue-500/80 text-blue-300 shadow-blue-950/50',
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
  const severityStyle = SEVERITY_STYLES[severity] || SEVERITY_STYLES.MEDIUM;
  const isSimulated = alert.is_simulated || alert.source === 'SIMULATOR';
  const isModelAnomaly =
    alert.is_anomaly !== false && alert.alert_type !== 'INFORMATIONAL_OBSERVATION';

  return (
    <div className="fixed bottom-6 right-6 z-50 max-w-md w-full animate-in fade-in slide-in-from-bottom-5 duration-300 pointer-events-auto">
      <div
        className={`p-4 rounded-xl border shadow-2xl backdrop-blur-md transition-all ${severityStyle}`}
        role="alert"
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-3 mb-2">
          <div className="flex items-center gap-2">
            <span className="relative flex h-3 w-3">
              <span className={`animate-ping absolute inline-flex h-full w-full rounded-full ${isModelAnomaly ? 'bg-red-400' : 'bg-blue-400'} opacity-75`} />
              <span className={`relative inline-flex rounded-full h-3 w-3 ${isModelAnomaly ? 'bg-red-500' : 'bg-blue-500'}`} />
            </span>
            <span className="text-xs font-black tracking-wider uppercase font-mono flex items-center gap-1.5 text-slate-100">
              <ShieldAlert className={`w-4 h-4 ${isModelAnomaly ? 'text-red-400' : 'text-blue-400'}`} />
              <span>{isModelAnomaly ? 'NEW SECURITY ALERT' : 'ELEVATED OBSERVATION'}</span>
            </span>
          </div>
          <button
            onClick={onDismiss}
            className="text-slate-400 hover:text-slate-100 p-1 rounded transition-colors cursor-pointer"
            aria-label="Dismiss alert"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Alert Body */}
        <div className="bg-slate-950/70 p-3 rounded-lg border border-slate-800/80 space-y-2 mb-3">
          <div className="flex items-center justify-between text-xs font-mono">
            <span className="text-slate-400">Target User:</span>
            <span className="font-bold text-slate-100 font-mono">{alert.user_id}</span>
          </div>

          <div className="flex items-center justify-between text-xs font-mono">
            <span className="text-slate-400">Severity & Score:</span>
            <div className="flex items-center gap-1.5">
              <span className="px-1.5 py-0.5 rounded text-[10px] font-bold uppercase bg-slate-900 border border-current">
                {severity}
              </span>
              <span className="font-bold text-slate-100">
                {alert.anomaly_score != null ? Number(alert.anomaly_score).toFixed(1) : 'N/A'}
              </span>
            </div>
          </div>

          <div className="flex items-center justify-between text-xs font-mono">
            <span className="text-slate-400">Source:</span>
            <span
              className={`text-[10px] font-semibold px-2 py-0.5 rounded border ${
                isSimulated
                  ? 'bg-purple-950/70 border-purple-800 text-purple-300'
                  : 'bg-blue-950/70 border-blue-800 text-blue-300'
              }`}
            >
              {isSimulated ? 'SIMULATED' : alert.source || 'CERT_INGESTION'}
            </span>
          </div>

          <div className="flex items-center justify-between text-xs font-mono">
            <span className="text-slate-400">Detected:</span>
            <span className="text-slate-300 text-[11px]">
              {alert.timestamp
                ? new Date(alert.timestamp).toLocaleTimeString()
                : new Date().toLocaleTimeString()}
            </span>
          </div>
        </div>

        {/* Action Buttons */}
        <div className="flex items-center justify-end gap-2">
          <button
            onClick={onDismiss}
            className="px-3 py-1.5 rounded-lg text-xs font-mono font-medium text-slate-300 hover:text-slate-100 hover:bg-slate-800/60 border border-slate-700/60 transition-colors cursor-pointer"
          >
            Dismiss
          </button>
          {alert.alert_id && (
            <Link
              to={`/alerts/${alert.alert_id}`}
              onClick={onDismiss}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-mono font-bold text-slate-950 bg-cyan-400 hover:bg-cyan-300 transition-colors shadow-md"
            >
              <span>View Alert</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          )}
        </div>
      </div>
    </div>
  );
}
