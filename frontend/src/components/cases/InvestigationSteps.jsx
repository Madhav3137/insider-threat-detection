import React from 'react';
import { ListChecks, CheckCircle2, Circle, Info, RefreshCw, AlertCircle } from 'lucide-react';

export default function InvestigationSteps({
  steps = [],
  checklistItems = {},
  loading = false,
  togglingStepIndex = null,
  error = null,
  onToggleStep,
  isAnalyst = false,
}) {
  if (!steps || steps.length === 0) {
    return (
      <div className="p-4 bg-slate-900/50 border border-slate-800 rounded-lg text-xs font-mono text-slate-400">
        No specific investigative steps recommended for this behavioral profile.
      </div>
    );
  }

  const isStepCompleted = (idx, stepText) => {
    const saved = checklistItems?.[String(idx)] ?? checklistItems?.[idx];
    if (!saved || !saved.completed) return false;
    if (saved.step_text && stepText && saved.step_text.trim() !== String(stepText).trim()) return false;
    return true;
  };

  const completedCount = steps.reduce(
    (count, step, idx) => (isStepCompleted(idx, step) ? count + 1 : count),
    0
  );

  const handleToggle = (idx, stepText) => {
    if (!isAnalyst || !onToggleStep || togglingStepIndex !== null || loading) return;
    const currentDone = isStepCompleted(idx, stepText);
    onToggleStep(idx, !currentDone, stepText);
  };

  return (
    <div className="space-y-3">
      {/* Header with Advisory Warning */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800/80 pb-2">
        <div className="flex items-center gap-2">
          <ListChecks className="w-4 h-4 text-cyan-400" />
          <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-200">
            Recommended Investigation Steps ({completedCount}/{steps.length} Reviewed)
          </h4>
          {loading && (
            <RefreshCw className="w-3.5 h-3.5 text-cyan-400 animate-spin" aria-label="Loading checklist" />
          )}
        </div>

        <span className="text-[10px] font-mono text-amber-400/90 bg-amber-950/40 border border-amber-900/60 px-2 py-0.5 rounded flex items-center gap-1 self-start">
          <Info className="w-3 h-3" />
          <span>AI-generated guidance — advisory only, no automated remediation</span>
        </span>
      </div>

      {/* Persistence error feedback */}
      {error && (
        <div
          role="alert"
          className="p-2.5 bg-red-950/40 border border-red-800/70 rounded-lg text-xs font-mono text-red-300 flex items-center gap-2"
        >
          <AlertCircle className="w-4 h-4 text-red-400 flex-shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Checklist items */}
      <div className="space-y-2">
        {steps.map((step, idx) => {
          const isDone = isStepCompleted(idx, step);
          const isSaving = togglingStepIndex === idx;
          const isInteractive = isAnalyst && togglingStepIndex === null && !loading;

          return (
            <button
              key={idx}
              type="button"
              disabled={!isInteractive}
              onClick={() => handleToggle(idx, step)}
              title={
                !isAnalyst
                  ? 'ANALYST or ADMIN role required to update investigation checklist'
                  : isSaving
                  ? 'Saving checklist status...'
                  : isDone
                  ? 'Mark step as pending'
                  : 'Mark step as completed'
              }
              aria-label={isDone ? `Mark step ${idx + 1} as pending` : `Mark step ${idx + 1} as completed`}
              aria-pressed={isDone}
              className={`w-full text-left flex items-start gap-3 p-3 rounded-lg border transition-all select-none ${
                isDone
                  ? 'bg-emerald-950/20 border-emerald-800/50 text-slate-300'
                  : 'bg-slate-900/70 border-slate-800 hover:border-cyan-800/60 text-slate-200'
              } ${isInteractive ? 'cursor-pointer' : 'cursor-not-allowed opacity-80'}`}
            >
              <span className="mt-0.5 flex-shrink-0 text-cyan-400">
                {isSaving ? (
                  <RefreshCw className="w-4 h-4 text-cyan-400 animate-spin" />
                ) : isDone ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                ) : (
                  <Circle className="w-4 h-4 text-slate-500 hover:text-cyan-400" />
                )}
              </span>

              <div className="space-y-0.5 text-xs font-sans leading-relaxed">
                <span className={isDone ? 'line-through text-slate-400' : 'text-slate-200'}>
                  {step}
                </span>
                <div className="text-[10px] font-mono text-slate-500">
                  Step #{idx + 1} •{' '}
                  {isSaving
                    ? 'Saving...'
                    : isDone
                    ? 'Reviewed / Completed'
                    : 'Pending analyst action'}
                </div>
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
}
