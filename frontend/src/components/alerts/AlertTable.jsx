import React from 'react';
import { Link } from 'react-router-dom';
import { ChevronRight } from 'lucide-react';
import SeverityBadge from '../common/SeverityBadge';
import StatusBadge from '../common/StatusBadge';
import AnomalyScoreGauge from '../common/AnomalyScoreGauge';

export default function AlertTable({ alerts = [], compact = false }) {
  if (!alerts || alerts.length === 0) {
    return (
      <div className="p-8 text-center text-xs text-slate-500 font-mono">
        No anomaly alerts found.
      </div>
    );
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-xs">
        <thead className="bg-slate-900/80 text-slate-400 uppercase font-mono tracking-wider border-b border-slate-800">
          <tr>
            <th className="py-3 px-4 font-semibold">User ID</th>
            <th className="py-3 px-4 font-semibold">Date</th>
            <th className="py-3 px-4 font-semibold">Anomaly Score</th>
            <th className="py-3 px-4 font-semibold">Severity</th>
            <th className="py-3 px-4 font-semibold">Status</th>
            {!compact && <th className="py-3 px-4 font-semibold">Top Behavioral Deviation</th>}
            <th className="py-3 px-4 font-semibold text-right">Action</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-850">
          {alerts.map((alert) => {
            const isModelAnomaly =
              alert.is_anomaly !== false && alert.alert_type !== 'INFORMATIONAL_OBSERVATION';
            const topDev = alert.behavioral_deviations?.[0];
            const devText = topDev
              ? `${topDev.feature.replace(/_/g, ' ')} (+${Number(topDev.z_score).toFixed(1)}σ)`
              : isModelAnomaly
              ? 'Multi-vector anomaly'
              : 'Sub-threshold observation';

            return (
              <tr
                key={alert.alert_id || `${alert.user_id}-${alert.date}`}
                className="hover:bg-slate-850/60 transition-colors group"
              >
                {/* User ID */}
                <td className="py-3 px-4 font-mono font-bold text-slate-200">
                  <span className="text-cyan-400 font-medium">#</span>
                  {alert.user_id}
                </td>

                {/* Date */}
                <td className="py-3 px-4 font-mono text-slate-400">
                  {alert.date}
                </td>

                {/* Anomaly Score */}
                <td className="py-3 px-4">
                  <AnomalyScoreGauge score={alert.anomaly_score} size="sm" />
                </td>

                {/* Severity */}
                <td className="py-3 px-4">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <SeverityBadge severity={alert.severity} />
                    {!isModelAnomaly && (
                      <span
                        className="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-600 text-slate-300 font-mono text-[9px] uppercase"
                        title="Elevated score below Isolation Forest binary anomaly threshold"
                      >
                        Observation
                      </span>
                    )}
                  </div>
                </td>

                {/* Status */}
                <td className="py-3 px-4">
                  <StatusBadge status={alert.status} />
                </td>

                {/* Top Deviation (Full table only) */}
                {!compact && (
                  <td className="py-3 px-4 text-slate-300 font-mono text-[11px] truncate max-w-xs">
                    <span className="text-slate-500">Trigger:</span> {devText}
                  </td>
                )}

                {/* Action Link */}
                <td className="py-3 px-4 text-right">
                  <div className="inline-flex items-center gap-1.5 justify-end">
                    {alert.case_id && (
                      <Link
                        to={`/cases/${alert.case_id}`}
                        className="inline-flex items-center px-2 py-1 rounded bg-cyan-950/80 hover:bg-cyan-900 text-cyan-300 border border-cyan-800 transition-colors font-mono text-[10px] font-bold cursor-pointer"
                        title={`Linked to case ${alert.case_id}`}
                      >
                        {alert.case_id}
                      </Link>
                    )}
                    <Link
                      to={`/alerts/${alert.alert_id}`}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-cyan-950/80 text-slate-300 hover:text-cyan-300 border border-slate-700 hover:border-cyan-800 transition-colors font-medium text-xs font-mono cursor-pointer"
                    >
                      <span>Investigate</span>
                      <ChevronRight className="w-3 h-3 group-hover:translate-x-0.5 transition-transform" />
                    </Link>
                  </div>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
