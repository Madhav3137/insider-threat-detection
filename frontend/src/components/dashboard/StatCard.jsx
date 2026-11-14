import React from 'react';

export default function StatCard({
  title,
  value,
  subtitle,
  icon: Icon,
  variant = 'default',
}) {
  const variantStyles = {
    default: 'border-slate-800 bg-slate-900/40 text-cyan-400',
    critical: 'border-red-900/50 bg-red-950/20 text-red-400',
    high: 'border-orange-900/50 bg-orange-950/20 text-orange-400',
    investigating: 'border-blue-900/50 bg-blue-950/20 text-blue-400',
    resolved: 'border-emerald-900/50 bg-emerald-950/20 text-emerald-400',
  };

  const style = variantStyles[variant] || variantStyles.default;

  return (
    <div className={`p-4 sm:p-5 rounded-xl border backdrop-blur-sm transition-all hover:border-slate-700 ${style}`}>
      <div className="flex items-center justify-between mb-2">
        <span className="text-xs font-medium text-slate-400 font-mono tracking-wider uppercase">
          {title}
        </span>
        {Icon && (
          <div className="p-2 rounded-lg bg-slate-800/60 border border-slate-700/50">
            <Icon className="w-4 h-4" />
          </div>
        )}
      </div>
      <div className="text-2xl sm:text-3xl font-extrabold font-mono text-slate-100 tracking-tight">
        {value ?? 0}
      </div>
      {subtitle && (
        <div className="mt-1 text-xs text-slate-500 font-mono truncate">
          {subtitle}
        </div>
      )}
    </div>
  );
}
