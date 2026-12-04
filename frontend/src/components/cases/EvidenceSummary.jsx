import React from 'react';
import { Activity, Info, Database, User, Calendar } from 'lucide-react';
import AnomalyScoreGauge from '../common/AnomalyScoreGauge';
import SeverityBadge from '../common/SeverityBadge';
import SourceBadge from './SourceBadge';
import FeatureDeviationTable from './FeatureDeviationTable';

export default function EvidenceSummary({
  caseData,
  alerts = [],
  evidencePackage,
}) {
  // Aggregate anomaly score strictly from linked alerts (no synthetic hardcoded fallbacks)
  const scores = alerts.map((a) => a.anomaly_score).filter((s) => typeof s === 'number');
  const maxScore = scores.length > 0 ? Math.max(...scores) : null;

  // Extract deviations strictly from linked alerts or verified evidence package
  let topDeviations = [];
  if (alerts.length > 0) {
    if (evidencePackage?.top_deviations && evidencePackage.top_deviations.length > 0) {
      topDeviations = evidencePackage.top_deviations;
    } else {
      const devMap = new Map();
      alerts.forEach((alert) => {
        (alert.behavioral_deviations || []).forEach((dev) => {
          const key = dev.feature || dev.metric;
          if (key && !devMap.has(key)) {
            devMap.set(key, dev);
          }
        });
      });
      topDeviations = Array.from(devMap.values());
    }
  } else if (evidencePackage?.top_deviations && evidencePackage.top_deviations.length > 0) {
    topDeviations = evidencePackage.top_deviations;
  }

  const userIds = caseData?.affected_user_ids || [];
  const rawPrimaryUser = userIds[0] || caseData?.user_id || '';
  const primaryUser =
    rawPrimaryUser && !['UNKNOWN', 'UNKNOWN_USER'].includes(rawPrimaryUser.toUpperCase())
      ? rawPrimaryUser
      : 'Not attributed';
  const relatedAlertCount = Math.max(
    alerts.length,
    (caseData?.related_alert_ids || []).length
  );

  return (
    <div className="bg-[#0d1322] border border-slate-800 rounded-xl p-5 sm:p-6 shadow-xl space-y-5">
      {/* Category Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-3">
        <div className="flex items-center gap-2">
          <Activity className="w-5 h-5 text-cyan-400" />
          <h3 className="text-sm font-mono font-bold text-slate-100 uppercase tracking-wider">
            Telemetry Evidence & ML Observations
          </h3>
        </div>
        <div className="flex items-center gap-2">
          <SourceBadge
            source={caseData?.source}
            isSimulated={caseData?.is_simulated}
            relatedAlertCount={relatedAlertCount}
          />
          <SeverityBadge severity={caseData?.severity || 'MEDIUM'} />
        </div>
      </div>

      {/* Mandatory Telemetry Disclaimer Banner */}
      <div className="p-3 bg-cyan-950/30 border border-cyan-800/40 rounded-lg flex items-start gap-2.5 text-xs text-cyan-200/90 font-sans leading-relaxed">
        <Info className="w-4 h-4 text-cyan-400 flex-shrink-0 mt-0.5" />
        <div>
          <span className="font-semibold font-mono text-cyan-300">Empirical Observation Principle:</span>{' '}
          Telemetry evidence represents observed activity from SentinelAI's monitored data. An anomaly does not by itself establish malicious intent.
        </div>
      </div>

      {/* Metrics Row */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-2">
        {/* Anomaly Gauge */}
        <div className="bg-slate-950/60 border border-slate-850 rounded-lg p-4 flex items-center justify-center">
          <div className="text-center space-y-1">
            <span className="text-[10px] font-mono text-slate-400 uppercase tracking-wider block">
              Isolation Forest Peak Anomaly
            </span>
            {maxScore !== null ? (
              <div className="flex justify-center py-1">
                <AnomalyScoreGauge score={maxScore} size="md" />
              </div>
            ) : (
              <div className="py-3 px-2 text-xs font-mono text-amber-300/90 bg-amber-950/30 border border-amber-800/40 rounded">
                No linked anomaly evidence
              </div>
            )}
            <span className="text-[11px] font-mono text-slate-400">
              Case Severity: <span className="text-slate-200 font-bold">{caseData?.severity || 'MEDIUM'}</span>
            </span>
          </div>
        </div>

        {/* Target Profile & Temporal Scope */}
        <div className="bg-slate-950/60 border border-slate-850 rounded-lg p-4 space-y-2 text-xs font-mono">
          <span className="text-[10px] font-mono text-slate-400 uppercase tracking-wider block border-b border-slate-850 pb-1">
            Target Behavioral Profile
          </span>
          <div className="space-y-1.5 pt-1">
            <div className="flex items-center justify-between">
              <span className="text-slate-400 flex items-center gap-1">
                <User className="w-3.5 h-3.5 text-cyan-400" />
                <span>Target User:</span>
              </span>
              <span className={primaryUser === 'Not attributed' ? 'text-amber-300 font-semibold' : 'text-cyan-300 font-bold'}>
                {primaryUser}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400 flex items-center gap-1">
                <Database className="w-3.5 h-3.5 text-cyan-400" />
                <span>Telemetry Alerts:</span>
              </span>
              <span className="text-slate-200 font-bold">{alerts.length} Correlated</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400 flex items-center gap-1">
                <Calendar className="w-3.5 h-3.5 text-cyan-400" />
                <span>Observed Interval:</span>
              </span>
              <span className="text-slate-300">
                {alerts[0]?.date ? `${alerts[0].date} — ${alerts[alerts.length - 1]?.date || alerts[0].date}` : 'No linked telemetry'}
              </span>
            </div>
          </div>
        </div>

        {/* Model Spec */}
        <div className="bg-slate-950/60 border border-slate-850 rounded-lg p-4 space-y-2 text-xs font-mono">
          <span className="text-[10px] font-mono text-slate-400 uppercase tracking-wider block border-b border-slate-850 pb-1">
            Detection Pipeline Details
          </span>
          <div className="space-y-1.5 pt-1">
            <div className="flex items-center justify-between">
              <span className="text-slate-400">ML Algorithm:</span>
              <span className="text-slate-200 font-bold">Isolation Forest</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Production Features:</span>
              <span className="text-emerald-400 font-bold">20 Vector Features</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Target Leakage:</span>
              <span className="text-emerald-400 font-semibold">Protected / Excluded</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Telemetry Origin:</span>
              <span className="text-cyan-300 font-semibold">
                {relatedAlertCount === 0 && (caseData?.source === 'CERT' || caseData?.source === 'MANUAL' || !caseData?.source)
                  ? 'MANUAL (Unlinked)'
                  : caseData?.source || 'MANUAL'}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Feature Deviations Table */}
      <div className="space-y-2 pt-2">
        <div className="flex items-center justify-between">
          <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-300">
            Observed Feature Deviations vs Organizational Baseline
          </h4>
          <span className="text-[10px] font-mono text-slate-500">
            {topDeviations.length} Metric(s) Evaluated
          </span>
        </div>
        <FeatureDeviationTable deviations={topDeviations} />
      </div>
    </div>
  );
}
