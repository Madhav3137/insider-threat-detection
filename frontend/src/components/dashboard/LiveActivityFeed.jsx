import React from 'react';
import { Link } from 'react-router-dom';
import { Radio, ExternalLink } from 'lucide-react';
import { Card, CardHeader, CardBody } from '../ui/Card';
import { Badge } from '../ui/Badge';

const SEVERITY_VARIANT = {
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
};

export default function LiveActivityFeed({ events = [] }) {
  return (
    <Card>
      <CardHeader
        title="Live Threat Stream"
        subtitle="Real-time WebSocket detections from ingestion and threat simulator"
        icon={Radio}
        actions={
          <Badge variant="teal" size="sm" mono>
            {events.length} Event{events.length === 1 ? '' : 's'}
          </Badge>
        }
      />

      <CardBody>
        <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
          {events.length === 0 ? (
            <div className="p-6 text-center text-xs font-sans text-fg-muted border border-dashed border-border-strong rounded-[var(--radius-md)] bg-surface-secondary/30">
              Awaiting real-time telemetry events from simulator or ingestion...
            </div>
          ) : (
            events.map((evt, idx) => {
              const isSimulated = evt.is_simulated || evt.source === 'SIMULATOR';
              const severity = (evt.severity || 'LOW').toUpperCase();
              const sevVariant = SEVERITY_VARIANT[severity] || 'low';
              const timeStr = evt.timestamp
                ? new Date(evt.timestamp).toLocaleTimeString()
                : new Date().toLocaleTimeString();

              return (
                <div
                  key={evt.alert_id || idx}
                  className="p-3 rounded-[var(--radius-md)] bg-surface-secondary/60 border border-border-subtle hover:border-border-strong transition-colors flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                >
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="font-mono tabular-nums text-xs text-fg-muted shrink-0">
                      {timeStr}
                    </span>

                    <Badge variant={sevVariant} size="sm" mono className="uppercase">
                      {severity}
                    </Badge>

                    <span className="font-mono text-xs font-semibold text-fg-primary">
                      {evt.user_id}
                    </span>

                    <Badge variant={isSimulated ? 'info' : 'teal'} size="sm" mono>
                      {isSimulated ? 'SIMULATED' : 'CERT_INGESTION'}
                    </Badge>
                  </div>

                  <div className="flex items-center justify-between sm:justify-end gap-3 text-xs">
                    <span className="text-fg-secondary truncate max-w-xs font-sans text-xs">
                      {evt.summary_reason || 'Anomalous behavior detected'}
                    </span>

                    {evt.alert_id && (
                      <Link
                        to={`/alerts/${evt.alert_id}`}
                        className="text-accent hover:text-accent-hover transition-colors p-1 rounded hover:bg-surface"
                        title="Inspect Alert"
                        aria-label={`Inspect alert ${evt.alert_id}`}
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
      </CardBody>
    </Card>
  );
}
