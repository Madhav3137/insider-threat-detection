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

const EVENT_CONFIG = {
  CASE_CREATED: {
    icon: FolderPlus,
    color: 'text-cyan-400',
    bg: 'bg-cyan-500/20 border-cyan-500/40',
    label: 'Case Created',
  },
  STATUS_CHANGE: {
    icon: Play,
    color: 'text-blue-400',
    bg: 'bg-blue-500/20 border-blue-500/40',
    label: 'Status Transition',
  },
  ASSIGNMENT: {
    icon: UserCheck,
    color: 'text-indigo-400',
    bg: 'bg-indigo-500/20 border-indigo-500/40',
    label: 'Case Assigned',
  },
  NOTE_ADDED: {
    icon: MessageSquare,
    color: 'text-emerald-400',
    bg: 'bg-emerald-500/20 border-emerald-500/40',
    label: 'Analyst Note',
  },
  ALERT_LINKED: {
    icon: LinkIcon,
    color: 'text-amber-400',
    bg: 'bg-amber-500/20 border-amber-500/40',
    label: 'Alert Associated',
  },
  ALERT_UNLINKED: {
    icon: Unlink,
    color: 'text-orange-400',
    bg: 'bg-orange-500/20 border-orange-500/40',
    label: 'Alert Unlinked',
  },
  RESOLUTION: {
    icon: CheckCircle2,
    color: 'text-violet-400',
    bg: 'bg-violet-500/20 border-violet-500/40',
    label: 'Incident Resolved',
  },
  CASE_CLOSED: {
    icon: Archive,
    color: 'text-slate-400',
    bg: 'bg-slate-700/30 border-slate-600/50',
    label: 'Case Closed',
  },
  CASE_REOPENED: {
    icon: RotateCcw,
    color: 'text-rose-400',
    bg: 'bg-rose-500/20 border-rose-500/40',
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
      return `Analyst recorded an investigation finding.`;
    case 'ALERT_LINKED':
      return `Associated anomaly alert ${meta.alert_id || ''} with case.`;
    case 'ALERT_UNLINKED':
      return `Dissociated anomaly alert ${meta.alert_id || ''} from case.`;
    case 'RESOLUTION':
      return `Incident formally resolved as ${meta.resolution_type || 'FINDING'}: "${meta.summary || ''}".`;
    case 'CASE_CLOSED':
      return `Investigation completed and formally closed. Historical record archived.`;
    case 'CASE_REOPENED':
      return `Case reopened back to active investigation: "${meta.reason || 'New telemetry received'}".`;
    default:
      return meta.description || 'Lifecycle event recorded.';
  }
}

export default function CaseTimeline({ timeline = [] }) {
  if (!timeline || timeline.length === 0) {
    return (
      <div className="bg-[#0d1322] border border-slate-800 rounded-xl p-6 shadow-xl text-center text-slate-500 text-xs font-mono">
        No investigation activity recorded.
      </div>
    );
  }

  // Render chronological (newest first or chronological based on timestamp)
  const events = [...timeline].reverse();

  return (
    <div className="bg-[#0d1322] border border-slate-800 rounded-xl p-5 sm:p-6 shadow-xl space-y-4">
      {/* Header */}
      <div className="flex items-center justify-between border-b border-slate-800 pb-3">
        <div className="flex items-center gap-2">
          <History className="w-4 h-4 text-cyan-400" />
          <h3 className="text-sm font-mono font-bold text-slate-100 uppercase tracking-wider">
            Audit Timeline
          </h3>
          <span className="px-2 py-0.5 rounded-full bg-slate-800 text-[10px] font-mono text-slate-400">
            {timeline.length} events
          </span>
        </div>
        <span className="text-[10px] font-mono text-slate-500">Live SOC Log</span>
      </div>

      {/* Vertical Timeline */}
      <div className="relative pl-6 space-y-6 before:absolute before:left-2.5 before:top-2 before:bottom-2 before:w-0.5 before:bg-slate-800">
        {events.map((ev, index) => {
          const evType = ev.event_type || ev.action || 'CASE_CREATED';
          const config = EVENT_CONFIG[evType] || EVENT_CONFIG.CASE_CREATED;
          const Icon = config.icon;
          const actorName = ev.performed_by?.name || ev.performed_by?.email || 'SOC System';

          return (
            <div key={ev.event_id || `${evType}-${index}`} className="relative group">
              {/* Event node */}
              <div
                className={`absolute -left-6 top-0.5 w-5 h-5 rounded-full border flex items-center justify-center ${config.bg} shadow-sm`}
              >
                <Icon className={`w-2.5 h-2.5 ${config.color}`} />
              </div>

              {/* Event content */}
              <div className="space-y-1">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <span className={`text-xs font-mono font-bold ${config.color}`}>
                    {config.label}
                  </span>
                  <div className="flex items-center gap-1.5 text-[11px] font-mono text-slate-500">
                    <Clock className="w-3 h-3" />
                    <span>{formatTimelineTime(ev.timestamp)}</span>
                  </div>
                </div>

                <p className="text-xs text-slate-300 font-sans leading-relaxed">
                  {getEventDescription(ev)}
                </p>

                <div className="flex items-center gap-1 text-[10px] font-mono text-slate-500 pt-0.5">
                  <User className="w-2.5 h-2.5" />
                  <span>By: {actorName}</span>
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
