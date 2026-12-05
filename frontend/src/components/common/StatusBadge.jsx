import React from 'react';
import { Badge } from '../ui/Badge';

const STATUS_CONFIG = {
  OPEN: { label: 'Open', variant: 'critical' },
  INVESTIGATING: { label: 'Investigating', variant: 'info' },
  RESOLVED: { label: 'Resolved', variant: 'success' },
  FALSE_POSITIVE: { label: 'False Positive', variant: 'neutral' },
  CLOSED: { label: 'Closed', variant: 'neutral' },
};

export default function StatusBadge({ status, className = '' }) {
  const norm = (status || 'OPEN').toUpperCase();
  const config = STATUS_CONFIG[norm] || STATUS_CONFIG.OPEN;

  return (
    <Badge variant={config.variant} size="sm" className={className}>
      {config.label}
    </Badge>
  );
}
