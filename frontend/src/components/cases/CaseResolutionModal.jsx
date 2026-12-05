import React, { useState } from 'react';
import { CheckCircle2, AlertTriangle } from 'lucide-react';
import { resolveCase } from '../../services/api';
import { Modal } from '../ui/Modal';
import { Button } from '../ui/Button';
import { Input } from '../ui/Input';

const RESOLUTION_TYPES = [
  {
    key: 'CONFIRMED_INCIDENT',
    label: 'CONFIRMED INCIDENT',
    description:
      'Malicious insider activity, unauthorized exfiltration, or intentional sabotage confirmed by analyst investigation.',
  },
  {
    key: 'FALSE_POSITIVE',
    label: 'FALSE POSITIVE',
    description:
      'Authorized system operation (e.g. nocturnal backup, approved administrative maintenance, vulnerability scanner).',
  },
  {
    key: 'BENIGN',
    label: 'BENIGN ANOMALY',
    description:
      'Legitimate atypical employee activity justified by valid business operations without policy violation.',
  },
  {
    key: 'ACCOUNT_COMPROMISE',
    label: 'ACCOUNT / HOST COMPROMISE',
    description:
      'Activity originated from external credential theft, hijacked session, or malware infection rather than rogue insider.',
  },
  {
    key: 'POLICY_VIOLATION',
    label: 'POLICY VIOLATION',
    description:
      'Breach of corporate IT acceptable-use policy (e.g. unauthorized personal USB drive) without confirmed malicious theft.',
  },
  {
    key: 'UNDETERMINED',
    label: 'UNDETERMINED',
    description:
      'Telemetry and evidence insufficient to establish definitive root cause; closed or under continued surveillance.',
  },
];

function CaseResolutionModalInner({ onClose, caseId, onResolved }) {
  const [resolutionType, setResolutionType] = useState('FALSE_POSITIVE');
  const [summary, setSummary] = useState('');
  const [notes, setNotes] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!summary.trim() || summary.trim().length < 3) {
      setError('Please provide a meaningful resolution summary (at least 3 characters).');
      return;
    }

    try {
      setSubmitting(true);
      setError(null);
      const updatedCase = await resolveCase(
        caseId,
        resolutionType,
        summary.trim(),
        notes.trim() || undefined
      );
      onResolved(updatedCase);
      onClose();
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Resolution failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <form onSubmit={handleSubmit} className="space-y-4">
      <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary px-3.5 py-2.5 text-xs text-fg-secondary">
        <strong className="text-accent">SOC Principle: </strong>
        The ML model detected statistical anomalies. Final finding classification reflects authoritative human analyst verification.
      </div>

      {error && (
        <div className="flex items-start gap-2 rounded-[var(--radius-md)] border border-[var(--status-critical-border)] bg-[var(--status-critical-bg)] px-3 py-2.5 text-xs text-[var(--status-critical)]">
          <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      <div>
        <label className="block text-xs font-medium text-fg-secondary mb-2">
          Analyst Finding Classification *
        </label>
        <div className="space-y-2">
          {RESOLUTION_TYPES.map((type) => {
            const selected = resolutionType === type.key;
            return (
              <label
                key={type.key}
                className={`flex items-start gap-3 rounded-[var(--radius-md)] border p-3 cursor-pointer transition-colors ${
                  selected
                    ? 'border-[var(--accent-border)] bg-[var(--accent-tint)] text-fg-primary'
                    : 'border-border-subtle bg-surface-secondary text-fg-secondary hover:border-border-strong'
                }`}
              >
                <input
                  type="radio"
                  name="resolutionType"
                  value={type.key}
                  checked={selected}
                  onChange={(e) => setResolutionType(e.target.value)}
                  className="mt-0.5 accent-[var(--accent)]"
                />
                <div className="space-y-0.5">
                  <div className="font-mono text-xs font-semibold text-fg-primary">
                    {type.label}
                  </div>
                  <div className="text-[11px] leading-snug text-fg-secondary">
                    {type.description}
                  </div>
                </div>
              </label>
            );
          })}
        </div>
      </div>

      <div>
        <label className="block text-xs font-medium text-fg-secondary mb-1.5">
          Resolution Summary / Root-Cause Statement *
        </label>
        <textarea
          rows={3}
          value={summary}
          onChange={(e) => setSummary(e.target.value)}
          placeholder="State the technical conclusion of the investigation..."
          required
          className="w-full rounded-[var(--radius-md)] border border-border-subtle bg-app p-3 text-xs text-fg-primary placeholder:text-fg-muted focus:border-accent focus:outline-none transition-colors"
        />
      </div>

      <Input
        label="Additional Investigation Reference (Ticket ID, Disciplinary Action, etc.)"
        value={notes}
        onChange={(e) => setNotes(e.target.value)}
        placeholder="e.g., Ticket INC-9811; verified with HR and Infrastructure lead."
      />

      <div className="flex items-center justify-end gap-2.5 pt-3 border-t border-border-subtle">
        <Button type="button" variant="secondary" size="md" onClick={onClose}>
          Cancel
        </Button>
        <Button type="submit" variant="primary" size="md" icon={CheckCircle2} loading={submitting}>
          {submitting ? 'Resolving...' : 'Submit Case Resolution'}
        </Button>
      </div>
    </form>
  );
}

export default function CaseResolutionModal({ isOpen, onClose, caseId, onResolved }) {
  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title="Analyst Incident Resolution"
      subtitle={`Case ${caseId}`}
      size="lg"
    >
      <CaseResolutionModalInner
        onClose={onClose}
        caseId={caseId}
        onResolved={onResolved}
      />
    </Modal>
  );
}
