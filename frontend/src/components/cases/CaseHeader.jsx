import React from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowLeft,
  User,
  Calendar,
  Clock,
} from 'lucide-react';
import SeverityBadge from '../common/SeverityBadge';
import StatusBadge from '../common/StatusBadge';
import SourceBadge from './SourceBadge';

function PriorityBadge({ priority }) {
  const p = (priority || 'P3').toUpperCase();
  const styles = {
    P1: 'bg-red-950/80 text-red-300 border-red-800/80 font-bold',
    CRITICAL: 'bg-red-950/80 text-red-300 border-red-800/80 font-bold',
    P2: 'bg-orange-950/80 text-orange-300 border-orange-800/80',
    HIGH: 'bg-orange-950/80 text-orange-300 border-orange-800/80',
    P3: 'bg-yellow-950/80 text-yellow-300 border-yellow-800/80',
    MEDIUM: 'bg-yellow-950/80 text-yellow-300 border-yellow-800/80',
    P4: 'bg-slate-800 text-slate-300 border-slate-700',
    LOW: 'bg-slate-800 text-slate-300 border-slate-700',
  };
  const activeStyle = styles[p] || styles.P3;

  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono border ${activeStyle}`}>
      {p}
    </span>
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
    <div className="bg-[#0d1322] border border-slate-800 rounded-xl p-5 sm:p-6 shadow-xl space-y-4">
      {/* Navigation Breadcrumb */}
      <div className="flex items-center justify-between">
        <Link
          to="/cases"
          className="inline-flex items-center gap-1.5 text-xs font-mono font-medium text-cyan-400 hover:text-cyan-300 transition-colors"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>Back to Cases Queue</span>
        </Link>
        <div className="text-[11px] font-mono text-slate-500">
          Created by: {caseData.created_by?.name || caseData.created_by?.email || 'SOC System'}
        </div>
      </div>

      {/* Main Title & ID */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2.5 flex-wrap">
            <span className="font-mono text-xs font-bold px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/30 text-cyan-300">
              {caseData.case_id}
            </span>
            <SeverityBadge severity={caseData.severity} />
            <PriorityBadge priority={caseData.priority} />
            <StatusBadge status={caseData.status} />
            <SourceBadge
              source={caseData.source}
              isSimulated={caseData.is_simulated}
              relatedAlertCount={(caseData.related_alert_ids || []).length}
            />
          </div>
          <h1 className="text-xl sm:text-2xl font-black text-slate-100 font-mono tracking-tight">
            {caseData.title}
          </h1>
        </div>

        {/* Assigned Analyst Card */}
        <div className="flex items-center gap-3 p-3 rounded-lg bg-slate-900/80 border border-slate-800 shrink-0">
          <div className="w-9 h-9 rounded-full bg-slate-800 border border-slate-700 flex items-center justify-center text-slate-300 font-bold font-mono text-xs">
            {caseData.assigned_to ? (
              caseData.assigned_to.name?.charAt(0) || caseData.assigned_to.email?.charAt(0) || 'A'
            ) : (
              <User className="w-4 h-4 text-slate-500" />
            )}
          </div>
          <div className="flex flex-col text-xs font-mono">
            <span className="text-[10px] uppercase tracking-wider text-slate-500">Assigned Analyst</span>
            <span className="font-bold text-slate-200">
              {caseData.assigned_to?.name || caseData.assigned_to?.email || 'Unassigned'}
            </span>
            {caseData.assigned_to?.role && (
              <span className="text-[10px] text-cyan-400 font-semibold">{caseData.assigned_to.role}</span>
            )}
          </div>
          {isAnalyst && onOpenAssignModal && (
            <button
              type="button"
              onClick={onOpenAssignModal}
              className="ml-2 px-2.5 py-1 text-[11px] font-mono rounded bg-slate-800 hover:bg-slate-700 text-cyan-400 border border-slate-700 transition-colors cursor-pointer"
            >
              {caseData.assigned_to ? 'Reassign' : 'Assign'}
            </button>
          )}
        </div>
      </div>

      {/* Metadata Bar */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-3 border-t border-slate-800/80 text-xs font-mono">
        <div className="flex items-center gap-2 text-slate-400">
          <Calendar className="w-3.5 h-3.5 text-slate-500 shrink-0" />
          <span className="text-slate-500">Created:</span>
          <span className="text-slate-300 truncate">{formatDate(caseData.created_at)}</span>
        </div>
        <div className="flex items-center gap-2 text-slate-400">
          <Clock className="w-3.5 h-3.5 text-slate-500 shrink-0" />
          <span className="text-slate-500">Updated:</span>
          <span className="text-slate-300 truncate">{formatDate(caseData.updated_at)}</span>
        </div>
        {caseData.resolved_at && (
          <div className="flex items-center gap-2 text-slate-400">
            <span className="text-emerald-500">Resolved:</span>
            <span className="text-slate-300 truncate">{formatDate(caseData.resolved_at)}</span>
          </div>
        )}
        {caseData.closed_at && (
          <div className="flex items-center gap-2 text-slate-400">
            <span className="text-slate-500">Closed:</span>
            <span className="text-slate-300 truncate">{formatDate(caseData.closed_at)}</span>
          </div>
        )}
      </div>
    </div>
  );
}
