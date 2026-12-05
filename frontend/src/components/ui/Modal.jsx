import React, { useEffect } from 'react';
import { X } from 'lucide-react';
import { IconButton } from './Button';

const MAX_WIDTH_CLASSES = {
  sm: 'max-w-sm',
  md: 'max-w-md',
  lg: 'max-w-lg',
  xl: 'max-w-xl',
  '2xl': 'max-w-2xl',
};

export function Modal({
  isOpen,
  onClose,
  title,
  subtitle,
  size = 'md',
  children,
  footer,
  className = '',
}) {
  useEffect(() => {
    if (!isOpen || !onClose) return undefined;
    const handleKeyDown = (e) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const widthCls = MAX_WIDTH_CLASSES[size] || MAX_WIDTH_CLASSES.md;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[var(--bg-overlay)] backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      onClick={(e) => {
        if (e.target === e.currentTarget && onClose) onClose();
      }}
    >
      <div
        className={`w-full ${widthCls} bg-surface border border-border-strong rounded-[var(--radius-lg)] shadow-[var(--shadow-popover)] overflow-hidden flex flex-col max-h-[90vh] ${className}`}
      >
        {(title || onClose) && (
          <div className="px-5 py-4 border-b border-border-subtle flex items-start justify-between gap-3">
            <div>
              {title && (
                <h2 className="text-[15px] font-semibold tracking-[-0.015em] text-fg-primary">
                  {title}
                </h2>
              )}
              {subtitle && <p className="text-xs text-fg-secondary mt-0.5">{subtitle}</p>}
            </div>
            {onClose && (
              <IconButton onClick={onClose} aria-label="Close dialog">
                <X className="w-4 h-4" />
              </IconButton>
            )}
          </div>
        )}
        <div className="p-5 overflow-y-auto flex-1">{children}</div>
        {footer && (
          <div className="px-5 py-3.5 border-t border-border-subtle bg-surface-secondary/50 flex items-center justify-end gap-2">
            {footer}
          </div>
        )}
      </div>
    </div>
  );
}
