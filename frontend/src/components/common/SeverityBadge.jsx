import React from 'react';
import { Badge } from '../ui/Badge';

const SEVERITY_VARIANT = {
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
};

export default function SeverityBadge({ severity, className = '' }) {
  const norm = (severity || 'LOW').toUpperCase();
  const variant = SEVERITY_VARIANT[norm] || 'low';

  return (
    <Badge
      variant={variant}
      size="sm"
      dot
      className={`uppercase tracking-[0.04em] font-semibold ${className}`}
    >
      {norm}
    </Badge>
  );
}
