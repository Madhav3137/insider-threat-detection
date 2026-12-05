import React from 'react';
import { Link } from 'react-router-dom';
import { Eye, Briefcase, Cpu } from 'lucide-react';
import SeverityBadge from '../common/SeverityBadge';
import StatusBadge from '../common/StatusBadge';
import { Badge } from '../ui/Badge';
import {
  TableContainer,
  Table,
  TableHead,
  TableHeaderCell,
  TableBody,
  TableRow,
  TableCell,
} from '../ui/Table';
import EmptyState from '../common/EmptyState';

export function AlertTable({ alerts = [], compact = false }) {
  if (!alerts.length) {
    return (
      <EmptyState
        title="No alerts match the current criteria"
        message="Adjust active filters or run behavioral telemetry detection to surface incidents."
      />
    );
  }

  return (
    <TableContainer>
      <Table>
        <TableHead>
          <tr>
            <TableHeaderCell>Alert ID</TableHeaderCell>
            <TableHeaderCell>Subject</TableHeaderCell>
            <TableHeaderCell>Date</TableHeaderCell>
            <TableHeaderCell align="right">Score</TableHeaderCell>
            <TableHeaderCell>Severity</TableHeaderCell>
            {!compact && <TableHeaderCell>Type</TableHeaderCell>}
            <TableHeaderCell>Status</TableHeaderCell>
            <TableHeaderCell>Case</TableHeaderCell>
            <TableHeaderCell align="right">Action</TableHeaderCell>
          </tr>
        </TableHead>
        <TableBody>
          {alerts.map((alert) => {
            const isModelAnomaly =
              alert.is_anomaly !== false && alert.alert_type !== 'INFORMATIONAL_OBSERVATION';
            const score = typeof alert.anomaly_score === 'number' ? alert.anomaly_score : 0;

            return (
              <TableRow key={alert.alert_id} interactive>
                <TableCell mono className="whitespace-nowrap text-xs">
                  <Link
                    to={`/alerts/${alert.alert_id}`}
                    className="font-medium text-accent hover:underline"
                    title={alert.alert_id}
                  >
                    {alert.alert_id}
                  </Link>
                </TableCell>

                <TableCell className="whitespace-nowrap">
                  <div className="flex items-center gap-1.5">
                    <Link
                      to={`/users/${alert.user_id}`}
                      className="font-mono text-xs font-medium text-fg-primary hover:text-accent transition-colors"
                    >
                      {alert.user_id}
                    </Link>
                    {alert.user_type === 'SIMULATED' || alert.is_simulated ? (
                      <Badge variant="info" size="sm">
                        SIM
                      </Badge>
                    ) : null}
                  </div>
                </TableCell>

                <TableCell mono className="whitespace-nowrap text-xs text-fg-secondary tabular-nums">
                  {alert.date}
                </TableCell>

                <TableCell align="right" className="whitespace-nowrap">
                  <div className="inline-flex items-center gap-2 justify-end">
                    <div className="hidden 2xl:block w-12 h-1.5 rounded-full bg-surface-secondary overflow-hidden border border-border-subtle">
                      <div
                        className="h-full rounded-full transition-all"
                        style={{
                          width: `${Math.min(100, Math.max(0, score))}%`,
                          backgroundColor:
                            score >= 85
                              ? 'var(--status-critical)'
                              : score >= 65
                              ? 'var(--status-high)'
                              : score >= 40
                              ? 'var(--status-medium)'
                              : 'var(--status-low)',
                        }}
                      />
                    </div>
                    <span className="font-mono text-xs font-semibold text-fg-primary tabular-nums w-10 text-right">
                      {score.toFixed(1)}
                    </span>
                  </div>
                </TableCell>

                <TableCell className="whitespace-nowrap">
                  <SeverityBadge severity={alert.severity} />
                </TableCell>

                {!compact && (
                  <TableCell className="whitespace-nowrap">
                    {isModelAnomaly ? (
                      <Badge variant="teal" size="sm">
                        <Cpu className="h-3 w-3" />
                        ML Anomaly
                      </Badge>
                    ) : (
                      <Badge variant="neutral" size="sm">
                        Observation
                      </Badge>
                    )}
                  </TableCell>
                )}

                <TableCell className="whitespace-nowrap">
                  <StatusBadge status={alert.status} />
                </TableCell>

                <TableCell className="whitespace-nowrap">
                  {alert.case_id ? (
                    <Link
                      to={`/cases/${alert.case_id}`}
                      className="inline-flex items-center gap-1 rounded-[var(--radius-sm)] border border-[var(--accent-border)] bg-[var(--accent-tint)] px-2 py-0.5 font-mono text-[11px] font-medium text-accent hover:opacity-85 transition-opacity"
                    >
                      <Briefcase className="h-3 w-3 shrink-0" />
                      <span>{alert.case_id}</span>
                    </Link>
                  ) : (
                    <span className="text-xs text-fg-muted">—</span>
                  )}
                </TableCell>

                <TableCell align="right" className="whitespace-nowrap">
                  <Link
                    to={`/alerts/${alert.alert_id}`}
                    className="inline-flex items-center gap-1 rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary px-2 py-1 text-xs font-medium text-fg-primary hover:border-border-strong hover:bg-surface-elevated transition-colors"
                  >
                    <Eye className="h-3.5 w-3.5 text-fg-muted shrink-0" />
                    <span>Investigate</span>
                  </Link>
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </TableContainer>
  );
}

export default AlertTable;
