import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import {
  BellRing,
  Unlink,
  ExternalLink,
  Plus,
  AlertTriangle,
} from 'lucide-react';
import SeverityBadge from '../common/SeverityBadge';
import StatusBadge from '../common/StatusBadge';
import AnomalyScoreGauge from '../common/AnomalyScoreGauge';
import SourceBadge from './SourceBadge';
import { linkAlertToCase, unlinkAlertFromCase } from '../../services/api';
import { Card, CardHeader, CardBody } from '../ui/Card';
import { Button } from '../ui/Button';
import { Badge } from '../ui/Badge';
import { Modal } from '../ui/Modal';
import { Input } from '../ui/Input';
import {
  TableContainer,
  Table,
  TableHead,
  TableHeaderCell,
  TableBody,
  TableRow,
  TableCell,
} from '../ui/Table';

export default function CaseAlerts({
  caseId,
  relatedAlerts = [],
  relatedAlertIds = [],
  onAlertsChanged,
  isAnalyst,
}) {
  const [showLinkModal, setShowLinkModal] = useState(false);
  const [alertIdInput, setAlertIdInput] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [unlinkingId, setUnlinkingId] = useState(null);
  const [error, setError] = useState(null);

  const handleLinkSubmit = async (e) => {
    e.preventDefault();
    if (!alertIdInput.trim()) return;

    try {
      setSubmitting(true);
      setError(null);
      const updatedCase = await linkAlertToCase(caseId, alertIdInput.trim());
      onAlertsChanged(updatedCase);
      setShowLinkModal(false);
      setAlertIdInput('');
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Failed to link alert.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleUnlink = async (alertId) => {
    const confirmed = window.confirm(
      `Unlink anomaly alert '${alertId}' from this case? The alert itself will NOT be deleted.`
    );
    if (!confirmed) return;

    try {
      setUnlinkingId(alertId);
      setError(null);
      const updatedCase = await unlinkAlertFromCase(caseId, alertId);
      onAlertsChanged(updatedCase);
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Failed to unlink alert.');
    } finally {
      setUnlinkingId(null);
    }
  };

  const alertsList =
    relatedAlerts.length > 0
      ? relatedAlerts
      : relatedAlertIds.map((id) => ({ alert_id: id }));

  return (
    <Card>
      <CardHeader
        title="Associated Anomaly Alerts"
        icon={BellRing}
        actions={
          <div className="flex items-center gap-2">
            <Badge variant="neutral" mono size="sm">
              {alertsList.length}
            </Badge>
            {isAnalyst && (
              <Button
                type="button"
                variant="outline"
                size="xs"
                icon={Plus}
                onClick={() => setShowLinkModal(true)}
              >
                Link Alert
              </Button>
            )}
          </div>
        }
      />

      <CardBody className="space-y-4">
        {error && (
          <div className="flex items-center gap-2 rounded-[var(--radius-md)] border border-[var(--status-critical-border)] bg-[var(--status-critical-bg)] px-3 py-2.5 text-xs text-[var(--status-critical)]">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {alertsList.length === 0 ? (
          <div className="rounded-[var(--radius-md)] border border-dashed border-border-subtle bg-surface-secondary/50 p-8 text-center text-xs text-fg-muted">
            No alerts linked to this case. Click &quot;Link Alert&quot; to correlate an anomaly detection.
          </div>
        ) : (
          <TableContainer>
            <Table>
              <TableHead>
                <tr>
                  <TableHeaderCell>Alert ID</TableHeaderCell>
                  <TableHeaderCell>User</TableHeaderCell>
                  <TableHeaderCell>Date</TableHeaderCell>
                  <TableHeaderCell>Score</TableHeaderCell>
                  <TableHeaderCell>Severity</TableHeaderCell>
                  <TableHeaderCell>Status</TableHeaderCell>
                  <TableHeaderCell>Source</TableHeaderCell>
                  <TableHeaderCell align="right">Actions</TableHeaderCell>
                </tr>
              </TableHead>
              <TableBody>
                {alertsList.map((alert) => (
                  <TableRow key={alert.alert_id}>
                    <TableCell mono className="whitespace-nowrap font-semibold text-accent">
                      <Link
                        to={`/alerts/${alert.alert_id}`}
                        className="inline-flex items-center gap-1 hover:underline"
                      >
                        <span>{alert.alert_id}</span>
                        <ExternalLink className="h-3 w-3 opacity-70" />
                      </Link>
                    </TableCell>
                    <TableCell mono className="whitespace-nowrap text-xs text-fg-primary">
                      {alert.user_id ? (
                        <Link to={`/users/${alert.user_id}`} className="hover:text-accent">
                          {alert.user_id}
                        </Link>
                      ) : (
                        '—'
                      )}
                    </TableCell>
                    <TableCell mono className="whitespace-nowrap text-xs text-fg-secondary tabular-nums">
                      {alert.date || '—'}
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      {alert.anomaly_score !== undefined ? (
                        <AnomalyScoreGauge score={alert.anomaly_score} size="sm" />
                      ) : (
                        '—'
                      )}
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      {alert.severity ? <SeverityBadge severity={alert.severity} /> : '—'}
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      {alert.status ? <StatusBadge status={alert.status} /> : '—'}
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      <SourceBadge source={alert.source} isSimulated={alert.is_simulated} />
                    </TableCell>
                    <TableCell align="right" className="whitespace-nowrap">
                      {isAnalyst && (
                        <button
                          type="button"
                          disabled={unlinkingId === alert.alert_id}
                          onClick={() => handleUnlink(alert.alert_id)}
                          className="rounded-[var(--radius-sm)] p-1.5 text-fg-muted hover:text-[var(--status-critical)] hover:bg-surface-secondary transition-colors disabled:opacity-40"
                          title="Unlink alert from this case"
                        >
                          <Unlink className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        )}
      </CardBody>

      <Modal
        isOpen={showLinkModal}
        onClose={() => setShowLinkModal(false)}
        title="Link Anomaly Alert"
        subtitle={`Associate an alert record with ${caseId}`}
        size="sm"
      >
        <form onSubmit={handleLinkSubmit} className="space-y-4">
          <Input
            label="Anomaly Alert ID *"
            mono
            value={alertIdInput}
            onChange={(e) => setAlertIdInput(e.target.value)}
            placeholder="e.g., ALT-1234 or ALT-CERT-A1B2C3D4"
            required
          />
          <div className="flex items-center justify-end gap-2 pt-3 border-t border-border-subtle">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => setShowLinkModal(false)}
            >
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="sm" loading={submitting}>
              {submitting ? 'Linking...' : 'Link Alert'}
            </Button>
          </div>
        </form>
      </Modal>
    </Card>
  );
}
