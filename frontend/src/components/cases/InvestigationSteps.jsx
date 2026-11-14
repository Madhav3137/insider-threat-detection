import React, { useState } from 'react';
import { ListChecks, CheckCircle2, Circle, AlertCircle, Info } from 'lucide-react';

export default function InvestigationSteps({ steps = [] }) {
  const [completedSteps, setCompletedSteps] = useState({});

  if (!steps || steps.length === 0) {
    return (
      <div className="p-4 bg-slate-900/50 border border-slate-800 rounded-lg text-xs font-mono text-slate-400">
        No specific investigative steps recommended for this behavioral profile.
      </div>
    );
  }

  const toggleStep = (index) => {
    setCompletedSteps((prev) => ({
      ...prev,
      [index]: !prev[index],
    }));
  };

  const completedCount = Object.values(completedSteps).filter(Boolean).length;

  return (
    <div className="space-y-3">
      {/* Header with Advisory Warning */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800/80 pb-2">
        <div className="flex items-center gap-2">
          <ListChecks className="w-4 h-4 text-cyan-400" />
          <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-200">
            Recommended Investigation Steps ({completedCount}/{steps.length} Reviewed)
          </h4>
        </div>

        <span className="text-[10px] font-mono text-amber-400/90 bg-amber-950/40 border border-amber-900/60 px-2 py-0.5 rounded flex items-center gap-1 self-start">
          <Info className="w-3 h-3" />
          <span>AI-generated guidance — advisory only, no automated remediation</span>
        </span>
      </div>

      {/* Checklist items */}
      <div className="space-y-2">
        {steps.map((step, idx) => {
          const isDone = !!completedSteps[idx];
          return (
            <div
              key={idx}
              onClick={() => toggleStep(idx)}
              className={`flex items-start gap-3 p-3 rounded-lg border transition-all cursor-pointer select-none ${
                isDone
                  ? 'bg-emerald-950/20 border-emerald-800/50 text-slate-300'
                  : 'bg-slate-900/70 border-slate-800 hover:border-cyan-800/60 text-slate-200'
              }`}
            >
              <button
                type="button"
                className="mt-0.5 flex-shrink-0 text-cyan-400 focus:outline-none"
                aria-label={isDone ? 'Mark step as pending' : 'Mark step as completed'}
              >
                {isDone ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                ) : (
                  <Circle className="w-4 h-4 text-slate-500 hover:text-cyan-400" />
                )}
              </button>

              <div className="space-y-0.5 text-xs font-sans leading-relaxed">
                <span className={isDone ? 'line-through text-slate-400' : 'text-slate-200'}>
                  {step}
                </span>
                <div className="text-[10px] font-mono text-slate-500">
                  Step #{idx + 1} • {isDone ? 'Reviewed / Completed' : 'Pending analyst action'}
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
