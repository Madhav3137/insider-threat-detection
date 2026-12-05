import React from 'react';
import { Badge } from '../ui/Badge';

export default function SourceBadge({
  source,
  isSimulated = false,
  relatedAlertCount = 0,
}) {
  const normalized = (source || (isSimulated ? 'SIMULATOR' : 'CERT')).toUpperCase();

  if (normalized === 'MANUAL') {
    return (
      <Badge variant="neutral" mono size="sm">
        MANUAL{relatedAlertCount > 0 ? ` · ${relatedAlertCount}` : ''}
      </Badge>
    );
  }

  if (normalized === 'SIMULATOR') {
    return (
      <Badge variant="info" mono size="sm">
        SIMULATED
      </Badge>
    );
  }

  if (normalized === 'MIXED') {
    return (
      <Badge variant="warning" mono size="sm">
        MIXED
      </Badge>
    );
  }

  return (
    <Badge variant="teal" mono size="sm">
      CERT DATA
    </Badge>
  );
}
