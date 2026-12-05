import React from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ChevronRight, FolderKanban, User, Users } from 'lucide-react';
import SeverityBadge from '../common/SeverityBadge';
import StatusBadge from '../common/StatusBadge';
import SourceBadge from './SourceBadge';
import { Badge } from '../ui/Badge';
import { Button } from '../ui/Button';
import { Card, CardBody } from '../ui/Card';
import {
  TableContainer,
  Table,
  TableHead,
  TableHeaderCell,
  TableBody,
  TableRow,
  TableCell,
} from '../ui/Table';

const PRIORITY_VARIANT = {
  P1: 'critical',
  CRITICAL: 'critical',
  P2: 'high',
  HIGH: 'high',
  P3: 'medium',
  MEDIUM: 'medium',
  P4: 'neutral',
  LOW: 'neutral',
};

function PriorityBadge({ priority }) {
  const p = (priority || 'P3').toUpperCase();
  return (
    <Badge variant={PRIORITY_VARIANT[p] || 'medium'} mono size="sm">
      {p}
    </Badge>
  );
}

function formatDate(isoStr) {
  if (!isoStr) return '—';
  try {
    const d = new Date(isoStr);
    return d.toLocaleDateString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return isoStr;
  }
}

export default function CaseTable({
  cases = [],
  loading = false,
  hasFilters = false,
  onResetFilters,
}) {
  const navigate = useNavigate();

  if (loading) {
    return (
      <Card>
        <CardBody className="space-y-3">
          {[...Array(6)].map((_, i) => (
            <div
              key={i}
              className="h-12 rounded-[var(--radius-md)] bg-surface-secondary animate-pulse"
            />
          ))}
        </CardBody>
      </Card>
    );
  }

  if (!cases || cases.length === 0) {
    return (
      <Card>
        <CardBody className="py-12 text-center flex flex-col items-center justify-center space-y-3">
          <div className="flex h-11 w-11 items-center justify-center rounded-full bg-surface-secondary border border-border-subtle text-fg-muted">
            <FolderKanban className="h-5 w-5" />
          </div>
          <h3 className="text-sm font-semibold text-fg-primary">
            {hasFilters ? 'No cases match your current filters' : 'No investigation cases yet'}
          </h3>
          <p className="text-xs text-fg-secondary max-w-md">
            {hasFilters
              ? 'Try broadening your filter criteria or reset search parameters.'
              : 'Escalate an anomaly alert from the Alerts Queue or click "Create Case" to initiate an incident investigation.'}
          </p>
          {hasFilters && onResetFilters && (
            <Button variant="secondary" size="sm" onClick={onResetFilters} className="mt-2">
              Clear All Filters
            </Button>
          )}
        </CardBody>
      </Card>
    );
  }

  return (
    <TableContainer>
      <Table>
        <TableHead>
          <tr>
            <TableHeaderCell>Case ID</TableHeaderCell>
            <TableHeaderCell>Title</TableHeaderCell>
            <TableHeaderCell>Severity</TableHeaderCell>
            <TableHeaderCell>Priority</TableHeaderCell>
            <TableHeaderCell>Status</TableHeaderCell>
            <TableHeaderCell>Users</TableHeaderCell>
            <TableHeaderCell>Source</TableHeaderCell>
            <TableHeaderCell>Assigned To</TableHeaderCell>
            <TableHeaderCell>Updated</TableHeaderCell>
            <TableHeaderCell align="right">Actions</TableHeaderCell>
          </tr>
        </TableHead>
        <TableBody>
          {cases.map((c) => {
            const affectedUsers = c.affected_user_ids || [];
            const assignedName = c.assigned_to?.name || c.assigned_to?.email || 'Unassigned';

            return (
              <TableRow
                key={c.case_id}
                interactive
                onClick={() => navigate(`/cases/${c.case_id}`)}
                className="group"
              >
                <TableCell mono className="whitespace-nowrap text-xs font-semibold text-accent">
                  <span className="inline-flex items-center gap-1.5 group-hover:underline">
                    <FolderKanban className="h-3.5 w-3.5 opacity-80 shrink-0" />
                    {c.case_id}
                  </span>
                </TableCell>

                <TableCell className="max-w-[140px] lg:max-w-[175px] xl:max-w-[220px] truncate text-xs font-medium text-fg-primary">
                  <span title={c.title}>{c.title}</span>
                </TableCell>

                <TableCell className="whitespace-nowrap">
                  <SeverityBadge severity={c.severity} />
                </TableCell>

                <TableCell className="whitespace-nowrap">
                  <PriorityBadge priority={c.priority} />
                </TableCell>

                <TableCell className="whitespace-nowrap">
                  <StatusBadge status={c.status} />
                </TableCell>

                <TableCell mono className="whitespace-nowrap text-xs text-fg-secondary">
                  {affectedUsers.length > 0 ? (
                    <div className="flex items-center gap-1">
                      <Users className="h-3.5 w-3.5 text-fg-muted shrink-0" />
                      <span className="truncate max-w-[96px]" title={affectedUsers.join(', ')}>
                        {affectedUsers[0]}
                        {affectedUsers.length > 1 && ` +${affectedUsers.length - 1}`}
                      </span>
                    </div>
                  ) : (
                    <span className="text-fg-muted">—</span>
                  )}
                </TableCell>

                <TableCell className="whitespace-nowrap">
                  <SourceBadge
                    source={c.source}
                    isSimulated={c.is_simulated}
                    relatedAlertCount={(c.related_alert_ids || []).length}
                  />
                </TableCell>

                <TableCell className="whitespace-nowrap text-xs text-fg-secondary">
                  <div className="flex items-center gap-1.5 max-w-[115px] xl:max-w-[140px]">
                    <User className="h-3.5 w-3.5 text-fg-muted shrink-0" />
                    <span
                      title={assignedName}
                      className={`truncate ${
                        c.assigned_to ? 'text-fg-primary font-medium' : 'text-fg-muted italic'
                      }`}
                    >
                      {assignedName}
                    </span>
                  </div>
                </TableCell>

                <TableCell mono className="whitespace-nowrap text-xs text-fg-secondary tabular-nums">
                  {formatDate(c.updated_at || c.created_at)}
                </TableCell>

                <TableCell
                  align="right"
                  className="whitespace-nowrap"
                  onClick={(e) => e.stopPropagation()}
                >
                  <Link
                    to={`/cases/${c.case_id}`}
                    className="inline-flex items-center gap-1 rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary px-2 py-1 text-xs font-medium text-fg-primary hover:border-border-strong hover:bg-surface-elevated transition-colors"
                  >
                    <span>Investigate</span>
                    <ChevronRight className="h-3 w-3 text-fg-muted group-hover:translate-x-0.5 transition-transform shrink-0" />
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
