import React from 'react';
import { Loader2 } from 'lucide-react';

const VARIANT_CLASSES = {
  primary:
    'bg-accent text-accent-contrast hover:bg-accent-hover border border-transparent shadow-xs',
  secondary:
    'bg-surface-secondary text-fg-primary hover:bg-surface-elevated border border-border-strong',
  outline:
    'bg-transparent text-fg-primary hover:bg-surface-secondary border border-border-strong',
  ghost:
    'bg-transparent text-fg-secondary hover:text-fg-primary hover:bg-surface-secondary border border-transparent',
  danger:
    'bg-[var(--status-critical-bg)] text-[var(--status-critical)] hover:brightness-110 border border-[var(--status-critical-border)]',
};

const SIZE_CLASSES = {
  xs: 'h-7 px-2.5 text-[11px] rounded-[var(--radius-sm)] gap-1.5',
  sm: 'h-8 px-3 text-xs rounded-[var(--radius-md)] gap-1.5',
  md: 'h-9 px-4 text-xs sm:text-sm rounded-[var(--radius-md)] gap-2',
  lg: 'h-10 px-5 text-sm rounded-[var(--radius-md)] gap-2',
};

export function Button({
  children,
  variant = 'primary',
  size = 'md',
  type = 'button',
  loading = false,
  disabled = false,
  icon: Icon,
  className = '',
  ...props
}) {
  const variantCls = VARIANT_CLASSES[variant] || VARIANT_CLASSES.primary;
  const sizeCls = SIZE_CLASSES[size] || SIZE_CLASSES.md;

  return (
    <button
      type={type}
      disabled={disabled || loading}
      className={`inline-flex items-center justify-center font-medium transition-colors duration-150 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed select-none ${variantCls} ${sizeCls} ${className}`}
      {...props}
    >
      {loading ? (
        <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" aria-hidden="true" />
      ) : Icon ? (
        <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
      ) : null}
      {children}
    </button>
  );
}

const ICON_BTN_SIZES = {
  sm: 'h-8 w-8 rounded-[var(--radius-md)]',
  md: 'h-9 w-9 rounded-[var(--radius-md)]',
};

export function IconButton({
  children,
  variant = 'ghost',
  size = 'sm',
  type = 'button',
  className = '',
  ...props
}) {
  const variantCls = VARIANT_CLASSES[variant] || VARIANT_CLASSES.ghost;
  const sizeCls = ICON_BTN_SIZES[size] || ICON_BTN_SIZES.sm;

  return (
    <button
      type={type}
      className={`inline-flex items-center justify-center transition-colors duration-150 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed ${variantCls} ${sizeCls} ${className}`}
      {...props}
    >
      {children}
    </button>
  );
}
