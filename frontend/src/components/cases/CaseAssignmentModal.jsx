import React, { useState, useEffect } from 'react';
import { AlertTriangle, User, UserCheck } from 'lucide-react';
import { assignCase, getUsers } from '../../services/api';
import { useAuth } from '../../context/useAuth';
import { Modal } from '../ui/Modal';
import { Button } from '../ui/Button';
import { Input, Select } from '../ui/Input';

function CaseAssignmentModalInner({ onClose, caseId, onAssigned }) {
  const { user: currentUser } = useAuth();
  const [assignedUserId, setAssignedUserId] = useState(() => currentUser?.user_id || '');
  const [notes, setNotes] = useState('');
  const [analysts, setAnalysts] = useState([]);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    let active = true;
    const loadUsers = async () => {
      try {
        const data = await getUsers();
        if (!active) return;
        const list = Array.isArray(data) ? data : data.items || [];
        setAnalysts(list);
      } catch {
        if (active) setAnalysts([]);
      }
    };

    loadUsers();
    return () => {
      active = false;
    };
  }, []);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!assignedUserId.trim()) {
      setError('Please select or specify an analyst user ID.');
      return;
    }

    try {
      setSubmitting(true);
      setError(null);
      const updated = await assignCase(caseId, assignedUserId.trim(), notes.trim() || undefined);
      onAssigned(updated);
      onClose();
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Assignment failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleAssignToMe = () => {
    if (currentUser) {
      setAssignedUserId(currentUser.user_id || currentUser.email);
    }
  };

  return (
    <form onSubmit={handleSubmit} className="space-y-4">
      {error && (
        <div className="flex items-start gap-2 rounded-[var(--radius-md)] border border-[var(--status-critical-border)] bg-[var(--status-critical-bg)] px-3 py-2.5 text-xs text-[var(--status-critical)]">
          <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      {currentUser && (
        <div className="flex items-center justify-between gap-2 rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary px-3 py-2.5 text-xs">
          <div className="flex items-center gap-2 text-fg-secondary min-w-0">
            <User className="h-4 w-4 text-accent shrink-0" />
            <span className="truncate">
              Signed in as: <strong className="text-fg-primary">{currentUser.name || currentUser.email}</strong>
            </span>
          </div>
          <Button type="button" variant="outline" size="xs" onClick={handleAssignToMe}>
            Assign to Me
          </Button>
        </div>
      )}

      {analysts.length > 0 ? (
        <Select
          label="Select Analyst *"
          value={assignedUserId}
          onChange={(e) => setAssignedUserId(e.target.value)}
        >
          <option value="">-- Choose SOC Analyst --</option>
          {analysts.map((a) => (
            <option key={a.user_id} value={a.user_id}>
              {a.name} ({a.email}) — {a.role}
            </option>
          ))}
        </Select>
      ) : (
        <Input
          label="Analyst User ID *"
          mono
          value={assignedUserId}
          onChange={(e) => setAssignedUserId(e.target.value)}
          placeholder="e.g., USR_1A59625E or admin@sentinel.ai"
          required
        />
      )}

      <div>
        <label className="block text-xs font-medium text-fg-secondary mb-1.5">
          Assignment Instructions (Optional)
        </label>
        <textarea
          rows={2}
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
          placeholder="e.g., Please review anomalous USB telemetry and contact user department supervisor."
          className="w-full rounded-[var(--radius-md)] border border-border-subtle bg-app px-3 py-2 text-xs text-fg-primary placeholder:text-fg-muted focus:border-accent focus:outline-none transition-colors"
        />
      </div>

      <div className="flex items-center justify-end gap-2.5 pt-3 border-t border-border-subtle">
        <Button type="button" variant="secondary" size="md" onClick={onClose}>
          Cancel
        </Button>
        <Button type="submit" variant="primary" size="md" icon={UserCheck} loading={submitting}>
          {submitting ? 'Assigning...' : 'Confirm Assignment'}
        </Button>
      </div>
    </form>
  );
}

export default function CaseAssignmentModal({ isOpen, onClose, caseId, onAssigned }) {
  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title="Assign Incident Case"
      subtitle={`Case ${caseId}`}
      size="md"
    >
      <CaseAssignmentModalInner
        onClose={onClose}
        caseId={caseId}
        onAssigned={onAssigned}
      />
    </Modal>
  );
}
