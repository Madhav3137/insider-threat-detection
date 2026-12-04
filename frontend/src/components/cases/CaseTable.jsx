import React from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  ChevronRight,
  FolderKanban,
  User,
  Users,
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
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-mono border ${activeStyle}`}
    >
      {p}
    </span>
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

export default function CaseTable({ cases = [], loading = false, hasFilters = false, onResetFilters }) {
  const navigate = useNavigate();

  if (loading) {
    return (
      <div className="bg-slate-900/60 rounded-lg border border-slate-800 p-6 space-y-3">
        {[...Array(6)].map((_, i) => (
          <div key={i} className="h-12 rounded bg-slate-800/50 animate-pulse" />
        ))}
      </div>
    );
  }

  if (!cases || cases.length === 0) {
    return (
      <div className="bg-slate-900/60 rounded-lg border border-slate-800 p-12 text-center flex flex-col items-center justify-center space-y-3">
        <div className="w-12 h-12 rounded-full bg-slate-800/80 border border-slate-700 flex items-center justify-center text-slate-400">
          <FolderKanban className="w-6 h-6" />
        </div>
        <h3 className="text-sm font-mono font-bold text-slate-200">
          {hasFilters ? 'No cases match your current filters.' : 'No investigation cases yet.'}
        </h3>
        <p className="text-xs text-slate-400 max-w-md">
          {hasFilters
            ? 'Try broadening your filter criteria or reset search parameters.'
            : 'Escalate an anomaly alert from the Alerts Queue or click "+ Create Case" to initiate an incident investigation.'}
        </p>
        {hasFilters && onResetFilters && (
          <button
            type="button"
            onClick={onResetFilters}
            className="mt-2 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-cyan-400 border border-slate-700 text-xs font-mono font-medium transition-colors"
          >
            Clear All Filters
          </button>
        )}
      </div>
    );
  }

  return (
    <div className="bg-slate-900/80 rounded-lg border border-slate-800 overflow-hidden shadow-xl">
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-950/80 text-slate-400 uppercase font-mono tracking-wider border-b border-slate-800">
            <tr>
              <th className="py-3 px-4 font-semibold">Case ID</th>
              <th className="py-3 px-4 font-semibold">Title</th>
              <th className="py-3 px-4 font-semibold">Severity</th>
              <th className="py-3 px-4 font-semibold">Priority</th>
              <th className="py-3 px-4 font-semibold">Status</th>
              <th className="py-3 px-4 font-semibold">Affected Users</th>
              <th className="py-3 px-4 font-semibold">Source</th>
              <th className="py-3 px-4 font-semibold">Assigned To</th>
              <th className="py-3 px-4 font-semibold">Updated</th>
              <th className="py-3 px-4 font-semibold text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-850">
            {cases.map((c) => {
              const affectedUsers = c.affected_user_ids || [];
              const assignedName = c.assigned_to?.name || c.assigned_to?.email || 'Unassigned';

              return (
                <tr
                  key={c.case_id}
                  onClick={() => navigate(`/cases/${c.case_id}`)}
                  className="hover:bg-slate-850/60 transition-colors cursor-pointer group"
                >
                  {/* Case ID */}
                  <td className="py-3.5 px-4 font-mono font-bold text-cyan-400 whitespace-nowrap">
                    <span className="group-hover:underline flex items-center gap-1.5">
                      <FolderKanban className="w-3.5 h-3.5 opacity-70" />
                      {c.case_id}
                    </span>
                  </td>

                  {/* Title */}
                  <td className="py-3.5 px-4 text-slate-200 font-medium max-w-xs truncate">
                    <span title={c.title}>{c.title}</span>
                  </td>

                  {/* Severity */}
                  <td className="py-3.5 px-4 whitespace-nowrap">
                    <SeverityBadge severity={c.severity} />
                  </td>

                  {/* Priority */}
                  <td className="py-3.5 px-4 whitespace-nowrap">
                    <PriorityBadge priority={c.priority} />
                  </td>

                  {/* Status */}
                  <td className="py-3.5 px-4 whitespace-nowrap">
                    <StatusBadge status={c.status} />
                  </td>

                  {/* Affected Users */}
                  <td className="py-3.5 px-4 font-mono text-slate-300">
                    {affectedUsers.length > 0 ? (
                      <div className="flex items-center gap-1">
                        <Users className="w-3 h-3 text-slate-500" />
                        <span className="truncate max-w-[120px]" title={affectedUsers.join(', ')}>
                          {affectedUsers[0]}
                          {affectedUsers.length > 1 && ` +${affectedUsers.length - 1}`}
                        </span>
                      </div>
                    ) : (
                      <span className="text-slate-500">—</span>
                    )}
                  </td>

                  {/* Source Badge */}
                  <td className="py-3.5 px-4 whitespace-nowrap">
                    <SourceBadge
                      source={c.source}
                      isSimulated={c.is_simulated}
                      relatedAlertCount={(c.related_alert_ids || []).length}
                    />
                  </td>

                  {/* Assigned To */}
                  <td className="py-3.5 px-4 font-mono text-slate-300 whitespace-nowrap">
                    <div className="flex items-center gap-1.5">
                      <User className="w-3 h-3 text-slate-500" />
                      <span className={c.assigned_to ? 'text-slate-300' : 'text-slate-500 italic'}>
                        {assignedName}
                      </span>
                    </div>
                  </td>

                  {/* Updated */}
                  <td className="py-3.5 px-4 font-mono text-slate-400 whitespace-nowrap">
                    {formatDate(c.updated_at || c.created_at)}
                  </td>

                  {/* Actions */}
                  <td className="py-3.5 px-4 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                    <Link
                      to={`/cases/${c.case_id}`}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-cyan-950/80 text-slate-300 hover:text-cyan-300 border border-slate-700 hover:border-cyan-800 transition-colors font-medium text-xs font-mono"
                    >
                      <span>Investigate</span>
                      <ChevronRight className="w-3 h-3 group-hover:translate-x-0.5 transition-transform" />
                    </Link>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
