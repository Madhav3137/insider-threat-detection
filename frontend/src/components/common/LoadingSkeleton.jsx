import React from 'react';

export function LoadingSkeleton({ count = 3, className = 'h-12' }) {
  return (
    <div className="space-y-3 animate-pulse">
      {Array.from({ length: count }).map((_, i) => (
        <div
          key={i}
          className={`w-full bg-surface-secondary rounded-[var(--radius-md)] border border-border-subtle ${className}`}
        />
      ))}
    </div>
  );
}

export function LoadingSpinner({ text = 'Loading data...', size = 'md' }) {
  const sizeClasses = size === 'sm' ? 'w-4 h-4' : size === 'lg' ? 'w-8 h-8' : 'w-6 h-6';

  return (
    <div className="flex flex-col items-center justify-center p-8 gap-3 text-fg-secondary">
      <div
        className={`${sizeClasses} border-2 border-[var(--accent-border)] border-t-accent rounded-full animate-spin`}
        aria-hidden="true"
      />
      {text && <span className="text-xs font-medium text-fg-secondary">{text}</span>}
    </div>
  );
}
