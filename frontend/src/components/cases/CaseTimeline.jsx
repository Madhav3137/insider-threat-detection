import React from 'react';
import {
  History,
  FolderPlus,
  Play,
  UserCheck,
  MessageSquare,
  Link as LinkIcon,
  Unlink,
  CheckCircle2,
  Archive,
  RotateCcw,
  Clock,
  User,
} from 'lucide-react';
import { Card, CardHeader, CardBody } from '../ui/Card';
import { Badge } from '../ui/Badge';

const EVENT_CONFIG = {
  CASE_CREATED: {
    icon: FolderPlus,
    colorVar: 'var(--accent)',
    label: 'Case Created',
  },
  STATUS_CHANGE: {
    icon: Play,
    colorVar: 'var(--status-info)',
    label: 'Status Transition',
  },
  ASSIGNMENT: {
    icon: UserCheck,
    colorVar: 'var(--accent)',
    label: 'Case Assigned',
  },
  NOTE_ADDED: {
    icon: MessageSquare,
    colorVar: 'var(--status-low)',
    label: 'Analyst Note',
  },
  ALERT_LINKED: {
    icon: LinkIcon,
    colorVar: 'var(--status-medium)',
    label: 'Alert Associated',
  },
  ALERT_UNLINKED: {
    icon: Unlink,
    colorVar: 'var(--status-high)',
    label: 'Alert Unlinked',
  },
  RESOLUTION: {
    icon: CheckCircle2,
    colorVar: 'var(--status-low)',
    label: 'Incident Resolved',
  },
  CASE_CLOSED: {
    icon: Archive,
    colorVar: 'var(--text-muted)',
    label: 'Case Closed',
  },
  CASE_REOPENED: {
    icon: RotateCcw,
    colorVar: 'var(--status-high)',
    label: 'Case Reopened',
  },
};

function formatTimelineTime(isoStr) {
  if (!isoStr) return '';
  try {
    const d = new Date(isoStr);
    return d.toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return isoStr;
  }
}

function getEventDescription(event) {
  const meta = event.metadata || {};
  const evType = event.event_type || event.action;

  switch (evType) {
    case 'CASE_CREATED':
      return `Incident case initiated with ${meta.source || 'telemetry'} baseline (Priority: ${meta.priority || 'P3'}, Severity: ${meta.severity || 'HIGH'}).`;
    case 'STATUS_CHANGE':
      return `Status changed from ${meta.from_status || 'PREVIOUS'} to ${meta.to_status || 'NEW'}${meta.reason ? `: "${meta.reason}"` : ''}.`;
    case 'ASSIGNMENT':
      return `Case assigned to analyst ${meta.assigned_to_name || meta.assigned_to_user_id || 'analyst'}${meta.notes ? ` ("${meta.notes}")` : ''}.`;
    case 'NOTE_ADDED':
      return 'Analyst recorded an investigation finding.';
    case 'ALERT_LINKED':
      return `Associated anomaly alert ${meta.alert_id || ''} with case.`;
    case 'ALERT_UNLINKED':
      return `Dissociated anomaly alert ${meta.alert_id || ''} from case.`;
    case 'RESOLUTION':
      return `Incident formally resolved as ${meta.resolution_type || 'FINDING'}: "${meta.summary || ''}".`;
    case 'CASE_CLOSED':
      return 'Investigation completed and formally closed. Historical record archived.';
    case 'CASE_REOPENED':
      return `Case reopened back to active investigation: "${meta.reason || 'New telemetry received'}".`;
    default:
      return meta.description || 'Lifecycle event recorded.';
  }
}

export default function CaseTimeline({ timeline = [] }) {
  if (!timeline || timeline.length === 0) {
    return (
      <Card>
        <CardHeader title="Audit Timeline" icon={History} />
        <CardBody className="py-8 text-center text-xs text-fg-muted">
          No investigation activity recorded.
        </CardBody>
      </Card>
    );
  }

  const events = [...timeline].reverse();

  return (
    <Card>
      <CardHeader
        title="Audit Timeline"
        subtitle="Live SOC Log"
        icon={History}
        actions={
          <Badge variant="neutral" mono size="sm">
            {timeline.length} events
          </Badge>
        }
      />
      <CardBody>
        <div className="relative pl-6 space-y-5 before:absolute before:left-2.5 before:top-2 before:bottom-2 before:w-px before:bg-border-subtle">
          {events.map((ev, index) => {
            const evType = ev.event_type || ev.action || 'CASE_CREATED';
            const config = EVENT_CONFIG[evType] || EVENT_CONFIG.CASE_CREATED;
            const Icon = config.icon;
            const actorName = ev.performed_by?.name || ev.performed_by?.email || 'SOC System';

            return (
              <div key={ev.event_id || `${evType}-${index}`} className="relative">
                <div
                  className="absolute -left-6 top-0.5 flex h-5 w-5 items-center justify-center rounded-full border border-border-strong bg-surface"
                  style={{ color: config.colorVar }}
                >
                  <Icon className="h-2.5 w-2.5" />
                </div>

                <div className="space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span
                      className="text-xs font-semibold"
                      style={{ color: config.colorVar }}
                    >
                      {config.label}
                    </span>
                    <div className="flex items-center gap-1 font-mono text-[11px] text-fg-muted tabular-nums">
                      <Clock className="h-3 w-3" />
                      <span>{formatTimelineTime(ev.timestamp)}</span>
                    </div>
                  </div>

                  <p className="text-xs text-fg-secondary leading-relaxed">
                    {getEventDescription(ev)}
                  </p>

                  <div className="flex items-center gap-1 text-[11px] text-fg-muted pt-0.5">
                    <User className="h-3 w-3" />
                    <span>By: {actorName}</span>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </CardBody>
    </Card>
  );
}
