import React, { useState } from 'react';
import {
  Play,
  CheckCircle2,
  Archive,
  RotateCcw,
  AlertTriangle,
  Lock,
} from 'lucide-react';
import { updateCaseStatus } from '../../services/api';

export default function CaseStatusActions({
  caseData,
  isAnalyst,
  onStatusUpdated,
  onOpenResolveModal,
  onOpenCloseModal,
  onOpenReopenModal,
}) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  if (!caseData) return null;

  const currentStatus = (caseData.status || 'OPEN').toUpperCase();

  const handleStartInvestigation = async () => {
    try {
      setLoading(true);
      setError(null);
      const updated = await updateCaseStatus(caseData.case_id, 'INVESTIGATING', 'Analyst initiated investigation');
      onStatusUpdated(updated);
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Failed to start investigation.');
    } finally {
      setLoading(false);
    }
  };

  if (!isAnalyst) {
    return (
      <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800 text-xs font-mono text-slate-400 flex items-center gap-2">
        <Lock className="w-4 h-4 text-slate-500" />
        <span>View-only mode (Read-only operator privileges). Status transitions disabled.</span>
      </div>
    );
  }

  return (
    <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800 space-y-3 shadow-lg">
      <div className="flex items-center justify-between">
        <span className="text-xs font-mono font-bold uppercase tracking-wider text-slate-300">
          Incident Lifecycle Actions
        </span>
        <span className="text-[11px] font-mono text-cyan-400">
          State: <span className="font-bold">{currentStatus}</span>
        </span>
      </div>

      {error && (
        <div className="p-2.5 rounded bg-red-950/60 border border-red-800/80 text-[11px] font-mono text-red-300 flex items-center gap-2">
          <AlertTriangle className="w-3.5 h-3.5 text-red-400 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <div className="flex items-center gap-2 flex-wrap">
        {/* OPEN STATE ACTION */}
        {currentStatus === 'OPEN' && (
          <button
            type="button"
            disabled={loading}
            onClick={handleStartInvestigation}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-mono font-bold shadow-lg shadow-blue-600/20 disabled:opacity-50 transition-all cursor-pointer"
          >
            <Play className="w-3.5 h-3.5 fill-current" />
            <span>{loading ? 'Transitioning...' : 'Start Investigation'}</span>
          </button>
        )}

        {/* INVESTIGATING STATE ACTION */}
        {currentStatus === 'INVESTIGATING' && (
          <button
            type="button"
            onClick={onOpenResolveModal}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-mono font-bold shadow-lg shadow-emerald-600/20 transition-all cursor-pointer"
          >
            <CheckCircle2 className="w-3.5 h-3.5" />
            <span>Resolve Case</span>
          </button>
        )}

        {/* RESOLVED STATE ACTIONS */}
        {currentStatus === 'RESOLVED' && (
          <>
            <button
              type="button"
              onClick={onOpenCloseModal}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs font-mono font-bold shadow-sm transition-all cursor-pointer"
            >
              <Archive className="w-3.5 h-3.5" />
              <span>Close Case</span>
            </button>
            <button
              type="button"
              onClick={onOpenReopenModal}
              className="inline-flex items-center gap-2 px-3 py-2 rounded-lg bg-amber-950/60 hover:bg-amber-900/80 text-amber-300 border border-amber-800/80 text-xs font-mono font-medium transition-all cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>Reopen</span>
            </button>
          </>
        )}

        {/* CLOSED STATE ACTIONS */}
        {currentStatus === 'CLOSED' && (
          <button
            type="button"
            onClick={onOpenReopenModal}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-amber-950/60 hover:bg-amber-900/80 text-amber-300 border border-amber-800/80 text-xs font-mono font-bold transition-all cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reopen Case for Investigation</span>
          </button>
        )}
      </div>
    </div>
  );
}
