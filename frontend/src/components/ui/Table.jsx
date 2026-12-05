import React from 'react';

export function TableContainer({ children, className = '' }) {
  return (
    <div
      className={`w-full max-w-full overflow-x-auto rounded-[var(--radius-lg)] border border-border-subtle bg-surface shadow-[var(--shadow-card)] ${className}`}
    >
      {children}
    </div>
  );
}

export function Table({ children, className = '' }) {
  return (
    <table className={`w-full border-collapse text-left text-xs sm:text-sm ${className}`}>
      {children}
    </table>
  );
}

export function TableHead({ children, className = '' }) {
  return (
    <thead
      className={`bg-surface-secondary/70 border-b border-border-subtle text-[11px] font-semibold uppercase tracking-[0.06em] text-fg-secondary ${className}`}
    >
      {children}
    </thead>
  );
}

export function TableHeaderCell({ children, align = 'left', className = '' }) {
  const alignCls = align === 'right' ? 'text-right' : align === 'center' ? 'text-center' : 'text-left';
  return <th className={`py-2.5 px-2.5 lg:px-3 xl:px-3.5 font-semibold whitespace-nowrap ${alignCls} ${className}`}>{children}</th>;
}

export function TableBody({ children, className = '' }) {
  return <tbody className={`divide-y divide-border-subtle ${className}`}>{children}</tbody>;
}

export function TableRow({ children, interactive = false, className = '', ...props }) {
  return (
    <tr
      className={`${interactive ? 'hover:bg-surface-secondary/60 cursor-pointer' : ''} transition-colors duration-100 ${className}`}
      {...props}
    >
      {children}
    </tr>
  );
}

export function TableCell({ children, align = 'left', mono = false, className = '' }) {
  const alignCls = align === 'right' ? 'text-right' : align === 'center' ? 'text-center' : 'text-left';
  return (
    <td
      className={`py-2.5 px-2.5 lg:px-3 xl:px-3.5 text-[13px] text-fg-primary ${mono ? 'font-mono tabular-nums' : ''} ${alignCls} ${className}`}
    >
      {children}
    </td>
  );
}
