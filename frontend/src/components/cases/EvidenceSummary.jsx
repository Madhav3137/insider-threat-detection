import React from 'react';
import { Activity, Info, Database, User, Calendar } from 'lucide-react';
import AnomalyScoreGauge from '../common/AnomalyScoreGauge';
import SeverityBadge from '../common/SeverityBadge';
import SourceBadge from './SourceBadge';
import FeatureDeviationTable from './FeatureDeviationTable';
import { Card, CardHeader, CardBody } from '../ui/Card';

export default function EvidenceSummary({
  caseData,
  alerts = [],
  evidencePackage,
}) {
  const scores = alerts.map((a) => a.anomaly_score).filter((s) => typeof s === 'number');
  const maxScore = scores.length > 0 ? Math.max(...scores) : null;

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
    <Card>
      <CardHeader
        title="Telemetry Evidence & ML Observations"
        icon={Activity}
        actions={
          <div className="flex items-center gap-2">
            <SourceBadge
              source={caseData?.source}
              isSimulated={caseData?.is_simulated}
              relatedAlertCount={relatedAlertCount}
            />
            <SeverityBadge severity={caseData?.severity || 'MEDIUM'} />
          </div>
        }
      />

      <CardBody className="space-y-5">
        <div className="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-[var(--accent-border)] bg-[var(--accent-tint)] p-3 text-xs text-fg-primary leading-relaxed">
          <Info className="h-4 w-4 text-accent shrink-0 mt-0.5" />
          <div>
            <strong className="font-sans font-semibold text-accent">
              Empirical Observation Principle:
            </strong>{' '}
            Telemetry evidence represents observed activity from SentinelAI&apos;s monitored data. An anomaly does not by itself establish malicious intent.
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="flex items-center justify-center rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-4">
            <div className="text-center space-y-1.5">
              <span className="font-sans text-[11px] font-medium uppercase tracking-[0.05em] text-fg-muted block">
                Isolation Forest Peak Anomaly
              </span>
              {maxScore !== null ? (
                <div className="flex justify-center py-1">
                  <AnomalyScoreGauge score={maxScore} size="md" />
                </div>
              ) : (
                <div className="rounded-[var(--radius-sm)] border border-[var(--status-medium-border)] bg-[var(--status-medium-bg)] px-2.5 py-2 font-sans text-xs text-[var(--status-medium)]">
                  No linked anomaly evidence
                </div>
              )}
              <span className="font-sans text-xs text-fg-secondary block">
                Case Severity:{' '}
                <strong className="text-fg-primary">{caseData?.severity || 'MEDIUM'}</strong>
              </span>
            </div>
          </div>

          <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-4 space-y-2.5 text-xs">
            <span className="font-sans text-[11px] font-semibold uppercase tracking-[0.05em] text-fg-muted block border-b border-border-subtle pb-1.5">
              Target Behavioral Profile
            </span>
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 text-fg-secondary">
                  <User className="h-3.5 w-3.5 text-accent" />
                  <span>Target User</span>
                </span>
                <span
                  className={`font-mono font-semibold ${
                    primaryUser === 'Not attributed'
                      ? 'text-[var(--status-medium)]'
                      : 'text-accent'
                  }`}
                >
                  {primaryUser}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 text-fg-secondary">
                  <Database className="h-3.5 w-3.5 text-accent" />
                  <span>Telemetry Alerts</span>
                </span>
                <span className="font-mono font-semibold text-fg-primary tabular-nums">
                  {alerts.length} Correlated
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 text-fg-secondary">
                  <Calendar className="h-3.5 w-3.5 text-accent" />
                  <span>Observed Interval</span>
                </span>
                <span className="font-mono text-fg-secondary tabular-nums">
                  {alerts[0]?.date
                    ? `${alerts[0].date} — ${alerts[alerts.length - 1]?.date || alerts[0].date}`
                    : 'No linked telemetry'}
                </span>
              </div>
            </div>
          </div>

          <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-4 space-y-2.5 text-xs">
            <span className="font-sans text-[11px] font-semibold uppercase tracking-[0.05em] text-fg-muted block border-b border-border-subtle pb-1.5">
              Detection Pipeline Details
            </span>
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-fg-secondary">ML Algorithm</span>
                <span className="font-mono font-semibold text-fg-primary">Isolation Forest</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-fg-secondary">Production Features</span>
                <span className="font-mono font-semibold text-[var(--status-low)]">
                  20 Vector Features
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-fg-secondary">Target Leakage</span>
                <span className="font-mono font-semibold text-[var(--status-low)]">
                  Protected / Excluded
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-fg-secondary">Telemetry Origin</span>
                <span className="font-mono font-semibold text-accent">
                  {relatedAlertCount === 0 &&
                  (caseData?.source === 'CERT' || caseData?.source === 'MANUAL' || !caseData?.source)
                    ? 'MANUAL (Unlinked)'
                    : caseData?.source || 'MANUAL'}
                </span>
              </div>
            </div>
          </div>
        </div>

        <div className="space-y-2.5 pt-1">
          <div className="flex items-center justify-between">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-fg-primary">
              Observed Feature Deviations vs Organizational Baseline
            </h4>
            <span className="font-mono text-[11px] text-fg-muted tabular-nums">
              {topDeviations.length} Metric(s) Evaluated
            </span>
          </div>
          <FeatureDeviationTable deviations={topDeviations} />
        </div>
      </CardBody>
    </Card>
  );
}
