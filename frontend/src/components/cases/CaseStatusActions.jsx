import React, { useState } from 'react';
import {
  Play,
  CheckCircle2,
  Archive,
  RotateCcw,
  AlertTriangle,
  Lock,
} from 'lucide-react';
import { updateCaseStatus } from '../../services/api';
import { Card, CardBody } from '../ui/Card';
import { Button } from '../ui/Button';
import { Badge } from '../ui/Badge';

export default function CaseStatusActions({
  caseData,
  isAnalyst,
  onStatusUpdated,
  onOpenResolveModal,
  onOpenCloseModal,
  onOpenReopenModal,
}) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  if (!caseData) return null;

  const currentStatus = (caseData.status || 'OPEN').toUpperCase();

  const handleStartInvestigation = async () => {
    try {
      setLoading(true);
      setError(null);
      const updated = await updateCaseStatus(
        caseData.case_id,
        'INVESTIGATING',
        'Analyst initiated investigation'
      );
      onStatusUpdated(updated);
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Failed to start investigation.');
    } finally {
      setLoading(false);
    }
  };

  if (!isAnalyst) {
    return (
      <Card padding="md">
        <div className="flex items-center gap-2.5 text-xs text-fg-secondary">
          <Lock className="h-4 w-4 text-fg-muted shrink-0" />
          <span>View-only mode (Read-only operator privileges). Status transitions disabled.</span>
        </div>
      </Card>
    );
  }

  return (
    <Card>
      <CardBody className="space-y-3">
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs font-semibold uppercase tracking-wider text-fg-secondary">
            Incident Lifecycle Actions
          </span>
          <Badge variant="teal" mono size="sm">
            State: {currentStatus}
          </Badge>
        </div>

        {error && (
          <div className="flex items-center gap-2 rounded-[var(--radius-md)] border border-[var(--status-critical-border)] bg-[var(--status-critical-bg)] px-3 py-2 text-xs text-[var(--status-critical)]">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <div className="flex items-center gap-2 flex-wrap">
          {currentStatus === 'OPEN' && (
            <Button
              type="button"
              variant="primary"
              size="md"
              icon={Play}
              loading={loading}
              onClick={handleStartInvestigation}
            >
              {loading ? 'Transitioning...' : 'Start Investigation'}
            </Button>
          )}

          {currentStatus === 'INVESTIGATING' && (
            <Button
              type="button"
              variant="primary"
              size="md"
              icon={CheckCircle2}
              onClick={onOpenResolveModal}
            >
              Resolve Case
            </Button>
          )}

          {currentStatus === 'RESOLVED' && (
            <>
              <Button
                type="button"
                variant="secondary"
                size="md"
                icon={Archive}
                onClick={onOpenCloseModal}
              >
                Close Case
              </Button>
              <Button
                type="button"
                variant="outline"
                size="md"
                icon={RotateCcw}
                onClick={onOpenReopenModal}
              >
                Reopen
              </Button>
            </>
          )}

          {currentStatus === 'CLOSED' && (
            <Button
              type="button"
              variant="outline"
              size="md"
              icon={RotateCcw}
              onClick={onOpenReopenModal}
            >
              Reopen Case for Investigation
            </Button>
          )}
        </div>
      </CardBody>
    </Card>
  );
}
