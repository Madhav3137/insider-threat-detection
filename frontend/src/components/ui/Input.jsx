import React, { useId } from 'react';
import { ChevronDown } from 'lucide-react';

export function Input({
  label,
  icon: Icon,
  error,
  hint,
  mono = false,
  id,
  className = '',
  wrapperClassName = '',
  ...props
}) {
  const generatedId = useId();
  const inputId = id || generatedId;

  return (
    <div className={`space-y-1.5 ${wrapperClassName}`}>
      {label && (
        <label
          htmlFor={inputId}
          className="block text-xs font-medium text-fg-secondary tracking-tight"
        >
          {label}
        </label>
      )}
      <div className="relative">
        {Icon && (
          <Icon
            className="w-4 h-4 text-fg-muted absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden="true"
          />
        )}
        <input
          id={inputId}
          className={`w-full h-9 bg-surface-secondary border ${
            error ? 'border-[var(--status-error)]' : 'border-border-strong'
          } rounded-[var(--radius-md)] ${
            Icon ? 'pl-9' : 'pl-3'
          } pr-3 text-sm text-fg-primary placeholder:text-fg-muted focus:outline-none focus:border-accent transition-colors ${
            mono ? 'font-mono' : 'font-sans'
          } ${className}`}
          {...props}
        />
      </div>
      {error && <p className="text-xs text-[var(--status-error)]">{error}</p>}
      {!error && hint && <p className="text-xs text-fg-muted">{hint}</p>}
    </div>
  );
}

export function Select({
  label,
  error,
  hint,
  children,
  id,
  className = '',
  wrapperClassName = '',
  ...props
}) {
  const generatedId = useId();
  const selectId = id || generatedId;

  return (
    <div className={`space-y-1.5 ${wrapperClassName}`}>
      {label && (
        <label
          htmlFor={selectId}
          className="block text-xs font-medium text-fg-secondary tracking-tight"
        >
          {label}
        </label>
      )}
      <div className="relative">
        <select
          id={selectId}
          className={`w-full h-9 appearance-none bg-surface-secondary border ${
            error ? 'border-[var(--status-error)]' : 'border-border-strong'
          } rounded-[var(--radius-md)] pl-3 pr-8 text-xs sm:text-sm text-fg-primary focus:outline-none focus:border-accent transition-colors cursor-pointer ${className}`}
          {...props}
        >
          {children}
        </select>
        <ChevronDown
          className="w-4 h-4 text-fg-muted absolute right-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
          aria-hidden="true"
        />
      </div>
      {error && <p className="text-xs text-[var(--status-error)]">{error}</p>}
      {!error && hint && <p className="text-xs text-fg-muted">{hint}</p>}
    </div>
  );
}
