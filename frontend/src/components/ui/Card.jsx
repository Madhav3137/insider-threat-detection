import React from 'react';

const PADDING_CLASSES = {
  none: '',
  sm: 'p-4',
  md: 'p-5',
  lg: 'p-6',
};

export function Card({
  children,
  padding = 'none',
  elevated = false,
  className = '',
  ...props
}) {
  const padCls = PADDING_CLASSES[padding] || '';
  const surfaceCls = elevated ? 'bg-surface-elevated' : 'bg-surface';

  return (
    <div
      className={`${surfaceCls} border border-border-subtle rounded-[var(--radius-lg)] shadow-[var(--shadow-card)] ${padCls} ${className}`}
      {...props}
    >
      {children}
    </div>
  );
}

export function CardHeader({
  title,
  subtitle,
  icon: Icon,
  actions,
  className = '',
  children,
}) {
  return (
    <div
      className={`px-5 py-4 border-b border-border-subtle flex flex-wrap items-center justify-between gap-3 ${className}`}
    >
      {children || (
        <>
          <div className="flex items-center gap-2.5 min-w-0">
            {Icon && (
              <div className="w-8 h-8 rounded-[var(--radius-md)] bg-surface-secondary border border-border-subtle flex items-center justify-center text-accent shrink-0">
                <Icon className="w-4 h-4" aria-hidden="true" />
              </div>
            )}
            <div className="min-w-0">
              {title && (
                <h2 className="text-[15px] font-semibold text-fg-primary tracking-[-0.015em] leading-snug truncate">
                  {title}
                </h2>
              )}
              {subtitle && (
                <p className="text-xs text-fg-secondary leading-normal truncate mt-0.5">{subtitle}</p>
              )}
            </div>
          </div>
          {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
        </>
      )}
    </div>
  );
}

export function CardBody({ children, className = '' }) {
  return <div className={`p-5 ${className}`}>{children}</div>;
}
