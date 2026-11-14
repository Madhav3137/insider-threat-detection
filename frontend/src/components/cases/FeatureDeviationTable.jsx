import React from 'react';
import { BarChart3, TrendingUp, TrendingDown, Minus } from 'lucide-react';

const FEATURE_LABEL_MAP = {
  login_count: 'Login Count',
  unique_login_computers: 'Unique Login Computers',
  after_hours_login_count: 'After-Hours Login Count',
  weekend_login_count: 'Weekend Login Count',
  usb_connect_count: 'USB Connect Count',
  usb_disconnect_count: 'USB Disconnect Count',
  unique_devices: 'Unique USB Devices',
  files_copied: 'Files Copied to Removable Media',
  unique_files: 'Unique Files Copied',
  unique_file_types: 'Unique File Extensions',
  emails_sent: 'Total Emails Sent',
  external_email_count: 'External Recipient Emails',
  total_attachment_count: 'Total Email Attachments',
  emails_with_attachments: 'Emails with Attachments',
  after_hours_email_count: 'After-Hours Emails Sent',
  large_email_count: 'Large Email Transfers',
  web_request_count: 'HTTP Web Requests',
  unique_domains: 'Unique Visited Domains',
  after_hours_web_count: 'After-Hours Web Browsing',
  total_events: 'Aggregate Observed Events',
};

export default function FeatureDeviationTable({ deviations = [] }) {
  if (!deviations || deviations.length === 0) {
    return (
      <div className="p-4 bg-slate-900/40 border border-slate-800 rounded-lg text-xs font-mono text-slate-500 text-center">
        No statistically significant feature deviations recorded for this case.
      </div>
    );
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-xs font-mono">
        <thead>
          <tr className="border-b border-slate-800 text-[11px] text-slate-400 uppercase tracking-wider bg-slate-950/60">
            <th className="py-2.5 px-3">Behavioral Metric</th>
            <th className="py-2.5 px-3 text-right">Observed</th>
            <th className="py-2.5 px-3 text-right">Baseline Mean</th>
            <th className="py-2.5 px-3 text-right">Z-Score Deviation</th>
            <th className="py-2.5 px-3">Direction</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-850">
          {deviations.map((item, idx) => {
            const rawKey = item.feature || item.metric || 'unknown_metric';
            const label = FEATURE_LABEL_MAP[rawKey] || rawKey.replace(/_/g, ' ');
            const observed = item.observed_value ?? item.value ?? item.current_value ?? 0;
            const baseline = item.baseline_mean ?? item.training_mean ?? item.baseline ?? 0.0;
            const zScore = item.z_score ?? item.std_deviation ?? item.deviation_sigma ?? 0.0;
            const isHigh = zScore >= 2.0;
            const isMedium = zScore >= 1.0 && zScore < 2.0;

            let zClass = 'text-slate-400 bg-slate-900 border-slate-800';
            if (isHigh) {
              zClass = 'text-rose-300 bg-rose-950/80 border-rose-800/80';
            } else if (isMedium) {
              zClass = 'text-amber-300 bg-amber-950/80 border-amber-800/80';
            }

            return (
              <tr key={idx} className="hover:bg-slate-900/40 transition-colors">
                <td className="py-2.5 px-3">
                  <span className="font-semibold text-slate-200 block">{label}</span>
                  <span className="text-[10px] text-slate-500 font-mono">{rawKey}</span>
                </td>
                <td className="py-2.5 px-3 text-right text-slate-100 font-bold">
                  {typeof observed === 'number' ? observed.toLocaleString() : observed}
                </td>
                <td className="py-2.5 px-3 text-right text-slate-400">
                  {typeof baseline === 'number' ? baseline.toFixed(2) : baseline}
                </td>
                <td className="py-2.5 px-3 text-right">
                  <span className={`px-2 py-0.5 rounded text-[11px] font-bold border ${zClass}`}>
                    {zScore > 0 ? `+${zScore.toFixed(2)}σ` : `${zScore.toFixed(2)}σ`}
                  </span>
                </td>
                <td className="py-2.5 px-3">
                  {zScore > 0.5 ? (
                    <span className="inline-flex items-center gap-1 text-[10px] text-rose-400">
                      <TrendingUp className="w-3 h-3" />
                      <span>Elevated</span>
                    </span>
                  ) : zScore < -0.5 ? (
                    <span className="inline-flex items-center gap-1 text-[10px] text-cyan-400">
                      <TrendingDown className="w-3 h-3" />
                      <span>Suppressed</span>
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-[10px] text-slate-500">
                      <Minus className="w-3 h-3" />
                      <span>Nominal</span>
                    </span>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
