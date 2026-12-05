import React from 'react';
import { Link } from 'react-router-dom';
import { ArrowLeft, User, Calendar, Clock } from 'lucide-react';
import { Card } from '../ui/Card';
import { Badge } from '../ui/Badge';
import { Button } from '../ui/Button';
import SeverityBadge from '../common/SeverityBadge';
import StatusBadge from '../common/StatusBadge';
import SourceBadge from './SourceBadge';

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
    return d.toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return isoStr;
  }
}

export default function CaseHeader({ caseData, onOpenAssignModal, isAnalyst }) {
  if (!caseData) return null;

  return (
    <Card padding="lg" className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Link
          to="/cases"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-accent hover:underline"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          <span>Back to Cases Queue</span>
        </Link>
        <div className="font-mono text-[11px] text-fg-muted">
          Created by: {caseData.created_by?.name || caseData.created_by?.email || 'SOC System'}
        </div>
      </div>

      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-2 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <Badge variant="teal" mono size="sm">
              {caseData.case_id}
            </Badge>
            <SeverityBadge severity={caseData.severity} />
            <PriorityBadge priority={caseData.priority} />
            <StatusBadge status={caseData.status} />
            <SourceBadge
              source={caseData.source}
              isSimulated={caseData.is_simulated}
              relatedAlertCount={(caseData.related_alert_ids || []).length}
            />
          </div>
          <h1 className="text-xl sm:text-2xl font-bold text-fg-primary tracking-tight">
            {caseData.title}
          </h1>
        </div>

        <div className="flex items-center gap-3 rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary px-3.5 py-2.5 shrink-0">
          <div className="flex h-9 w-9 items-center justify-center rounded-full border border-border-subtle bg-surface text-xs font-mono font-bold text-fg-primary">
            {caseData.assigned_to ? (
              caseData.assigned_to.name?.charAt(0) ||
              caseData.assigned_to.email?.charAt(0) ||
              'A'
            ) : (
              <User className="h-4 w-4 text-fg-muted" />
            )}
          </div>
          <div className="flex flex-col text-xs">
            <span className="text-[10px] font-medium uppercase tracking-wider text-fg-muted">
              Assigned Analyst
            </span>
            <span className="font-semibold text-fg-primary">
              {caseData.assigned_to?.name || caseData.assigned_to?.email || 'Unassigned'}
            </span>
            {caseData.assigned_to?.role && (
              <span className="font-mono text-[10px] font-semibold text-accent">
                {caseData.assigned_to.role}
              </span>
            )}
          </div>
          {isAnalyst && onOpenAssignModal && (
            <Button
              type="button"
              variant="outline"
              size="xs"
              onClick={onOpenAssignModal}
              className="ml-2"
            >
              {caseData.assigned_to ? 'Reassign' : 'Assign'}
            </Button>
          )}
        </div>
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-3 border-t border-border-subtle text-xs">
        <div className="flex items-center gap-2 text-fg-secondary">
          <Calendar className="h-3.5 w-3.5 text-fg-muted shrink-0" />
          <span className="text-fg-muted">Created:</span>
          <span className="font-mono text-fg-primary truncate tabular-nums">
            {formatDate(caseData.created_at)}
          </span>
        </div>
        <div className="flex items-center gap-2 text-fg-secondary">
          <Clock className="h-3.5 w-3.5 text-fg-muted shrink-0" />
          <span className="text-fg-muted">Updated:</span>
          <span className="font-mono text-fg-primary truncate tabular-nums">
            {formatDate(caseData.updated_at)}
          </span>
        </div>
        {caseData.resolved_at && (
          <div className="flex items-center gap-2 text-fg-secondary">
            <span className="font-medium text-[var(--status-low)]">Resolved:</span>
            <span className="font-mono text-fg-primary truncate tabular-nums">
              {formatDate(caseData.resolved_at)}
            </span>
          </div>
        )}
        {caseData.closed_at && (
          <div className="flex items-center gap-2 text-fg-secondary">
            <span className="text-fg-muted">Closed:</span>
            <span className="font-mono text-fg-primary truncate tabular-nums">
              {formatDate(caseData.closed_at)}
            </span>
          </div>
        )}
      </div>
    </Card>
  );
}
