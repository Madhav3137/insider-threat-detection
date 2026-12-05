import React from 'react';
import { ShieldCheck } from 'lucide-react';

export default function EmptyState({
  title = 'No Anomalies Detected',
  description = 'No behavioral anomaly alerts match the current filter criteria.',
  action,
  icon: Icon = ShieldCheck,
}) {
  return (
    <div className="flex flex-col items-center justify-center p-12 text-center rounded-[var(--radius-lg)] border border-dashed border-border-strong bg-surface-secondary/40">
      <div className="w-11 h-11 rounded-[var(--radius-md)] bg-surface border border-border-subtle flex items-center justify-center text-accent mb-3">
        <Icon className="w-5 h-5" aria-hidden="true" />
      </div>
      <h3 className="text-sm sm:text-base font-semibold text-fg-primary">{title}</h3>
      <p className="text-xs text-fg-secondary max-w-sm mt-1 mb-4 leading-relaxed">
        {description}
      </p>
      {action}
    </div>
  );
}
