import React from 'react';
import { ChevronLeft, ChevronRight } from 'lucide-react';
import { Button } from './Button';

export function Pagination({
  page = 1,
  totalPages = 1,
  totalItems = 0,
  onPageChange,
  className = '',
}) {
  const safePage = Math.max(1, page);
  const safeTotalPages = Math.max(1, totalPages);

  return (
    <div
      className={`flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-t border-border-subtle bg-surface text-xs text-fg-secondary ${className}`}
    >
      <div className="font-mono tabular-nums">
        Page <span className="font-semibold text-fg-primary">{safePage}</span> of{' '}
        <span className="font-semibold text-fg-primary">{safeTotalPages}</span>
        {typeof totalItems === 'number' && (
          <span className="ml-2 text-fg-muted">({totalItems.toLocaleString()} total)</span>
        )}
      </div>
      <div className="flex items-center gap-2">
        <Button
          variant="outline"
          size="xs"
          icon={ChevronLeft}
          disabled={safePage <= 1}
          onClick={() => onPageChange?.(safePage - 1)}
        >
          Previous
        </Button>
        <Button
          variant="outline"
          size="xs"
          disabled={safePage >= safeTotalPages}
          onClick={() => onPageChange?.(safePage + 1)}
        >
          Next
          <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
        </Button>
      </div>
    </div>
  );
}
