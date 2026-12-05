import React from 'react';
import { ListChecks, CheckCircle2, Circle, Info, RefreshCw, AlertCircle } from 'lucide-react';
import { Badge } from '../ui/Badge';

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
      <div className="rounded-[var(--radius-md)] border border-dashed border-border-subtle bg-surface-secondary/50 p-4 text-xs text-fg-muted">
        No specific investigative steps recommended for this behavioral profile.
      </div>
    );
  }

  const isStepCompleted = (idx, stepText) => {
    const saved = checklistItems?.[String(idx)] ?? checklistItems?.[idx];
    if (!saved || !saved.completed) return false;
    if (saved.step_text && stepText && saved.step_text.trim() !== String(stepText).trim()) {
      return false;
    }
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
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-border-subtle pb-2">
        <div className="flex items-center gap-2">
          <ListChecks className="h-4 w-4 text-accent" />
          <h4 className="text-xs font-semibold uppercase tracking-wider text-fg-primary">
            Recommended Investigation Steps ({completedCount}/{steps.length} Reviewed)
          </h4>
          {loading && (
            <RefreshCw className="h-3.5 w-3.5 text-accent animate-spin" aria-label="Loading checklist" />
          )}
        </div>

        <Badge variant="warning" mono size="sm" className="self-start">
          <Info className="h-3 w-3" />
          <span>AI-generated guidance — advisory only, no automated remediation</span>
        </Badge>
      </div>

      {error && (
        <div
          role="alert"
          className="flex items-center gap-2 rounded-[var(--radius-md)] border border-[var(--status-critical-border)] bg-[var(--status-critical-bg)] p-2.5 text-xs text-[var(--status-critical)]"
        >
          <AlertCircle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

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
              className={`w-full text-left flex items-start gap-3 rounded-[var(--radius-md)] border p-3 transition-colors select-none ${
                isDone
                  ? 'border-[var(--status-low-border)] bg-[var(--status-low-bg)] text-fg-secondary'
                  : 'border-border-subtle bg-surface-secondary hover:border-[var(--accent-border)] text-fg-primary'
              } ${isInteractive ? 'cursor-pointer' : 'cursor-not-allowed opacity-80'}`}
            >
              <span className="mt-0.5 shrink-0 text-accent">
                {isSaving ? (
                  <RefreshCw className="h-4 w-4 text-accent animate-spin" />
                ) : isDone ? (
                  <CheckCircle2 className="h-4 w-4 text-[var(--status-low)]" />
                ) : (
                  <Circle className="h-4 w-4 text-fg-muted hover:text-accent" />
                )}
              </span>

              <div className="space-y-0.5 text-xs leading-relaxed">
                <span className={isDone ? 'line-through text-fg-muted' : 'text-fg-primary'}>
                  {step}
                </span>
                <div className="font-mono text-[10px] text-fg-muted">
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
