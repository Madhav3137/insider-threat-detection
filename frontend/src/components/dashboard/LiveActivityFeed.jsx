import React from 'react';
import { Link } from 'react-router-dom';
import { Radio, ShieldAlert, Cpu, ExternalLink } from 'lucide-react';

const SEVERITY_BADGES = {
  CRITICAL: 'bg-red-500/20 text-red-400 border-red-500/40',
  HIGH: 'bg-amber-500/20 text-amber-400 border-amber-500/40',
  MEDIUM: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/40',
  LOW: 'bg-blue-500/20 text-blue-400 border-blue-500/40',
};

export default function LiveActivityFeed({ events = [] }) {
  return (
    <div className="p-5 rounded-xl border border-slate-800 bg-[#0d121f] shadow-lg space-y-4">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Radio className="w-4 h-4 text-cyan-400 animate-pulse" />
          <h2 className="text-sm font-bold text-slate-100 font-mono uppercase tracking-wide">
            Live Threat Stream
          </h2>
        </div>
        <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800/80 text-cyan-300 border border-slate-700">
          {events.length} Real-Time Event{events.length === 1 ? '' : 's'}
        </span>
      </div>

      <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
        {events.length === 0 ? (
          <div className="p-6 text-center text-xs font-mono text-slate-500 border border-dashed border-slate-800/80 rounded-lg">
            Awaiting real-time telemetry events from simulator or ingestion...
          </div>
        ) : (
          events.map((evt, idx) => {
            const isSimulated = evt.is_simulated || evt.source === 'SIMULATOR';
            const severity = (evt.severity || 'LOW').toUpperCase();
            const badgeStyle = SEVERITY_BADGES[severity] || SEVERITY_BADGES.LOW;
            const timeStr = evt.timestamp
              ? new Date(evt.timestamp).toLocaleTimeString()
              : new Date().toLocaleTimeString();

            return (
              <div
                key={evt.alert_id || idx}
                className="p-3 rounded-lg bg-slate-950/60 border border-slate-800 hover:border-slate-700 transition-all flex flex-col sm:flex-row sm:items-center justify-between gap-2"
              >
                <div className="flex items-center gap-3">
                  <span className="font-mono text-xs text-slate-400 font-medium shrink-0">
                    {timeStr}
                  </span>

                  <span
                    className={`px-1.5 py-0.5 rounded text-[10px] font-bold font-mono border ${badgeStyle} shrink-0`}
                  >
                    {severity}
                  </span>

                  <span className="font-mono text-xs font-bold text-slate-200">
                    {evt.user_id}
                  </span>

                  <span
                    className={`text-[9px] font-mono px-1.5 py-0.5 rounded border shrink-0 ${
                      isSimulated
                        ? 'bg-purple-950/60 border-purple-800/80 text-purple-300'
                        : 'bg-blue-950/60 border-blue-800/80 text-blue-300'
                    }`}
                  >
                    {isSimulated ? 'SIMULATED' : 'CERT_INGESTION'}
                  </span>
                </div>

                <div className="flex items-center justify-between sm:justify-end gap-3 text-xs font-mono">
                  <span className="text-slate-400 truncate max-w-xs text-[11px]">
                    {evt.summary_reason || 'Anomalous behavior detected'}
                  </span>

                  {evt.alert_id && (
                    <Link
                      to={`/alerts/${evt.alert_id}`}
                      className="text-cyan-400 hover:text-cyan-300 transition-colors p-1"
                      title="Inspect Alert"
                    >
                      <ExternalLink className="w-3.5 h-3.5" />
                    </Link>
                  )}
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
