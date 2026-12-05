import React from 'react';
import { TrendingUp, TrendingDown, Minus } from 'lucide-react';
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
      <div className="rounded-[var(--radius-md)] border border-dashed border-border-subtle bg-surface-secondary/50 p-4 text-center text-xs text-fg-muted">
        No statistically significant feature deviations recorded for this case.
      </div>
    );
  }

  return (
    <TableContainer>
      <Table>
        <TableHead>
          <tr>
            <TableHeaderCell>Behavioral Metric</TableHeaderCell>
            <TableHeaderCell align="right">Observed</TableHeaderCell>
            <TableHeaderCell align="right">Baseline Mean</TableHeaderCell>
            <TableHeaderCell align="right">Z-Score</TableHeaderCell>
            <TableHeaderCell>Direction</TableHeaderCell>
          </tr>
        </TableHead>
        <TableBody>
          {deviations.map((item, idx) => {
            const rawKey = item.feature || item.metric || 'unknown_metric';
            const label = FEATURE_LABEL_MAP[rawKey] || rawKey.replace(/_/g, ' ');
            const observed = item.observed_value ?? item.value ?? item.current_value ?? 0;
            const baseline = item.baseline_mean ?? item.training_mean ?? item.baseline ?? 0.0;
            const zScore = item.z_score ?? item.std_deviation ?? item.deviation_sigma ?? 0.0;

            const zVariant =
              Math.abs(zScore) >= 2.0 ? 'critical' : Math.abs(zScore) >= 1.0 ? 'medium' : 'neutral';

            return (
              <TableRow key={`${rawKey}-${idx}`}>
                <TableCell>
                  <span className="font-medium text-fg-primary block">{label}</span>
                  <span className="font-mono text-[10px] text-fg-muted">{rawKey}</span>
                </TableCell>
                <TableCell align="right" mono className="font-semibold text-fg-primary tabular-nums">
                  {typeof observed === 'number' ? observed.toLocaleString() : observed}
                </TableCell>
                <TableCell align="right" mono className="text-fg-secondary tabular-nums">
                  {typeof baseline === 'number' ? baseline.toFixed(2) : baseline}
                </TableCell>
                <TableCell align="right">
                  <Badge variant={zVariant} mono size="sm">
                    {zScore > 0 ? `+${zScore.toFixed(2)}σ` : `${zScore.toFixed(2)}σ`}
                  </Badge>
                </TableCell>
                <TableCell>
                  {zScore > 0.5 ? (
                    <span className="inline-flex items-center gap-1 text-xs text-[var(--status-critical)]">
                      <TrendingUp className="h-3.5 w-3.5" />
                      <span>Elevated</span>
                    </span>
                  ) : zScore < -0.5 ? (
                    <span className="inline-flex items-center gap-1 text-xs text-accent">
                      <TrendingDown className="h-3.5 w-3.5" />
                      <span>Suppressed</span>
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-xs text-fg-muted">
                      <Minus className="h-3.5 w-3.5" />
                      <span>Nominal</span>
                    </span>
                  )}
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </TableContainer>
  );
}
