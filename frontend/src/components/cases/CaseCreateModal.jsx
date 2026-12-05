import React, { useState } from 'react';
import { Check, AlertTriangle } from 'lucide-react';
import { createCase } from '../../services/api';
import { Modal } from '../ui/Modal';
import { Button } from '../ui/Button';
import { Input, Select } from '../ui/Input';

export default function CaseCreateModal({ isOpen, onClose, onSuccess }) {
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [severity, setSeverity] = useState('HIGH');
  const [priority, setPriority] = useState('MEDIUM');
  const [affectedUsers, setAffectedUsers] = useState('');
  const [tags, setTags] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!title.trim() || title.trim().length < 3) {
      setError('Title must be at least 3 characters.');
      return;
    }

    try {
      setLoading(true);
      setError(null);

      const affectedArr = affectedUsers
        .split(',')
        .map((u) => u.trim())
        .filter(Boolean);

      const tagArr = tags
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean);

      const payload = {
        title: title.trim(),
        description: description.trim() || 'Manual SOC incident created by analyst.',
        severity,
        priority,
        affected_user_ids: affectedArr,
        tags: tagArr,
      };

      const newCase = await createCase(payload);
      onSuccess(newCase);
      onClose();
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Failed to create case.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title="Initiate New Investigation Case"
      subtitle="Log a tracked security incident in SentinelAI SOC"
      size="lg"
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        {error && (
          <div className="flex items-start gap-2 rounded-[var(--radius-md)] border border-[var(--status-critical-border)] bg-[var(--status-critical-bg)] px-3 py-2.5 text-xs text-[var(--status-critical)]">
            <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}

        <Input
          label="Case Title *"
          value={title}
          onChange={(e) => setTitle(e.target.value)}
          placeholder="e.g., Abnormal Nocturnal File Exfiltration — FIN-USER"
          required
        />

        <div>
          <label className="block text-xs font-medium text-fg-secondary mb-1.5">
            Initial Case Description / Summary
          </label>
          <textarea
            rows={3}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Provide background telemetry observations or justification for escalating..."
            className="w-full rounded-[var(--radius-md)] border border-border-subtle bg-app px-3 py-2 text-xs text-fg-primary placeholder:text-fg-muted focus:border-accent focus:outline-none transition-colors"
          />
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <Select
            label="Severity Level"
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
          >
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </Select>

          <Select
            label="Incident Priority"
            value={priority}
            onChange={(e) => setPriority(e.target.value)}
          >
            <option value="CRITICAL">CRITICAL (Urgent / P1)</option>
            <option value="HIGH">HIGH (P2)</option>
            <option value="MEDIUM">MEDIUM (P3)</option>
            <option value="LOW">LOW (P4)</option>
          </Select>
        </div>

        <Input
          label="Affected Monitored User IDs (comma-separated)"
          mono
          value={affectedUsers}
          onChange={(e) => setAffectedUsers(e.target.value)}
          placeholder="e.g., CERT_USER_01, DLM0051"
        />

        <Input
          label="Categorization Tags (comma-separated)"
          mono
          value={tags}
          onChange={(e) => setTags(e.target.value)}
          placeholder="e.g., usb-leak, after-hours, privileged-access"
        />

        <div className="flex items-center justify-end gap-2.5 pt-3 border-t border-border-subtle">
          <Button type="button" variant="secondary" size="md" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" size="md" icon={Check} loading={loading}>
            {loading ? 'Creating Incident...' : 'Create Incident Case'}
          </Button>
        </div>
      </form>
    </Modal>
  );
}
