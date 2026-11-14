import React from 'react';
import { AlertTriangle, ShieldCheck } from 'lucide-react';

export default function EvidenceGaps({ gaps = [] }) {
  if (!gaps || gaps.length === 0) {
    return (
      <div className="p-3 bg-slate-900/40 border border-slate-800 rounded-lg flex items-center gap-2 text-xs font-mono text-emerald-400">
        <ShieldCheck className="w-4 h-4 text-emerald-400 flex-shrink-0" />
        <span>No critical telemetry coverage gaps identified in available feature schema.</span>
      </div>
    );
  }

  return (
    <div className="p-4 bg-amber-950/20 border border-amber-800/40 rounded-xl space-y-3 shadow-inner">
      <div className="flex items-center justify-between border-b border-amber-800/30 pb-2">
        <div className="flex items-center gap-2 text-amber-300 font-mono text-xs font-bold uppercase tracking-wider">
          <AlertTriangle className="w-4 h-4 text-amber-400 flex-shrink-0" />
          <span>Evidence Gaps & Telemetry Limitations</span>
        </div>
        <span className="text-[10px] font-mono text-amber-400/80 bg-amber-950/60 px-2 py-0.5 rounded border border-amber-800/50">
          Incomplete Coverage
        </span>
      </div>

      <div className="space-y-1.5">
        {gaps.map((gap, idx) => (
          <div key={idx} className="flex items-start gap-2 text-xs text-slate-300 font-sans">
            <span className="text-amber-400 font-mono font-bold">•</span>
            <span>{gap}</span>
          </div>
        ))}
      </div>

      <div className="pt-2 border-t border-amber-900/30 text-[11px] font-mono text-amber-400/90 italic">
        Notice: Additional evidence may be required before reaching a final conclusion.
      </div>
    </div>
  );
}
