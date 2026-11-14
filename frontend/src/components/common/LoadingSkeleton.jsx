import React from 'react';

export function LoadingSkeleton({ count = 3, className = 'h-12' }) {
  return (
    <div className="space-y-3 animate-pulse">
      {Array.from({ length: count }).map((_, i) => (
        <div
          key={i}
          className={`w-full bg-slate-800/60 rounded-lg border border-slate-750 ${className}`}
        />
      ))}
    </div>
  );
}

export function LoadingSpinner({ text = 'Loading data...', size = 'md' }) {
  const sizeClasses = size === 'sm' ? 'w-4 h-4' : size === 'lg' ? 'w-8 h-8' : 'w-6 h-6';

  return (
    <div className="flex flex-col items-center justify-center p-8 gap-3 text-slate-400">
      <div
        className={`${sizeClasses} border-2 border-cyan-500/20 border-t-cyan-500 rounded-full animate-spin`}
      />
      {text && <span className="text-xs font-mono tracking-wider">{text}</span>}
    </div>
  );
}
