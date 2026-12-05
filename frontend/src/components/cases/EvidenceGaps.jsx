import React from 'react';
import { AlertTriangle, ShieldCheck } from 'lucide-react';
import { Badge } from '../ui/Badge';

export default function EvidenceGaps({ gaps = [] }) {
  if (!gaps || gaps.length === 0) {
    return (
      <div className="flex items-center gap-2.5 rounded-[var(--radius-md)] border border-[var(--status-low-border)] bg-[var(--status-low-bg)] px-3.5 py-2.5 text-xs text-[var(--status-low)]">
        <ShieldCheck className="h-4 w-4 shrink-0" />
        <span>No critical telemetry coverage gaps identified in available feature schema.</span>
      </div>
    );
  }

  return (
    <div className="rounded-[var(--radius-lg)] border border-[var(--status-medium-border)] bg-[var(--status-medium-bg)] p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--status-medium-border)] pb-2">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[var(--status-medium)]">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>Evidence Gaps &amp; Telemetry Limitations</span>
        </div>
        <Badge variant="medium" mono size="sm">
          Incomplete Coverage
        </Badge>
      </div>

      <ul className="space-y-1.5">
        {gaps.map((gap, idx) => (
          <li key={idx} className="flex items-start gap-2 text-xs text-fg-primary">
            <span className="font-mono font-bold text-[var(--status-medium)]">•</span>
            <span>{gap}</span>
          </li>
        ))}
      </ul>

      <p className="pt-2 border-t border-[var(--status-medium-border)] text-[11px] text-fg-secondary italic">
        Notice: Additional evidence may be required before reaching a final conclusion.
      </p>
    </div>
  );
}
