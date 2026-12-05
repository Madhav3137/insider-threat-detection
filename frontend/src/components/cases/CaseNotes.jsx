import React, { useState } from 'react';
import {
  MessageSquare,
  Send,
  User,
  Clock,
  AlertTriangle,
  Lock,
} from 'lucide-react';
import { addCaseNote } from '../../services/api';
import { Card, CardHeader, CardBody } from '../ui/Card';
import { Button } from '../ui/Button';
import { Badge } from '../ui/Badge';

function formatNoteTime(isoStr) {
  if (!isoStr) return '';
  try {
    const d = new Date(isoStr);
    return d.toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return isoStr;
  }
}

export default function CaseNotes({ caseId, notes = [], onNoteAdded, isAnalyst }) {
  const [text, setText] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!text.trim()) return;

    try {
      setSubmitting(true);
      setError(null);
      const updatedCase = await addCaseNote(caseId, text.trim());
      onNoteAdded(updatedCase);
      setText('');
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Failed to append note.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Card>
      <CardHeader
        title="Analyst Investigation Notes"
        subtitle="Append-only audit log"
        icon={MessageSquare}
        actions={
          <Badge variant="neutral" mono size="sm">
            {notes.length}
          </Badge>
        }
      />

      <CardBody className="space-y-4">
        {error && (
          <div className="flex items-center gap-2 rounded-[var(--radius-md)] border border-[var(--status-critical-border)] bg-[var(--status-critical-bg)] px-3 py-2.5 text-xs text-[var(--status-critical)]">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <div className="space-y-3 max-h-[420px] overflow-y-auto pr-1">
          {notes.length === 0 ? (
            <div className="rounded-[var(--radius-md)] border border-dashed border-border-subtle bg-surface-secondary/50 p-8 text-center text-xs text-fg-muted">
              No investigation notes yet. Add initial triage findings below.
            </div>
          ) : (
            notes.map((note) => (
              <div
                key={note.note_id || note.created_at}
                className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5 space-y-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex items-center gap-2">
                    <div className="flex h-5 w-5 items-center justify-center rounded-full border border-border-subtle bg-surface text-accent">
                      <User className="h-3 w-3" />
                    </div>
                    <span className="font-semibold text-fg-primary">
                      {note.author?.name || note.author?.email || 'SOC Analyst'}
                    </span>
                    {note.author?.role && (
                      <Badge variant="neutral" mono size="sm">
                        {note.author.role}
                      </Badge>
                    )}
                  </div>
                  <div className="flex items-center gap-1.5 font-mono text-[11px] text-fg-muted tabular-nums">
                    <Clock className="h-3 w-3" />
                    <span>{formatNoteTime(note.created_at)}</span>
                  </div>
                </div>
                <p className="text-xs text-fg-secondary leading-relaxed whitespace-pre-wrap pl-7">
                  {note.text}
                </p>
              </div>
            ))
          )}
        </div>

        {isAnalyst ? (
          <form onSubmit={handleSubmit} className="pt-3 border-t border-border-subtle space-y-2.5">
            <div className="relative">
              <textarea
                rows={3}
                value={text}
                onChange={(e) => setText(e.target.value)}
                placeholder="Record investigation observations, telemetry correlations, or interview findings..."
                className="w-full rounded-[var(--radius-md)] border border-border-subtle bg-app p-3 pb-7 text-xs text-fg-primary placeholder:text-fg-muted focus:border-accent focus:outline-none transition-colors"
              />
              <span className="absolute right-3 bottom-2 font-mono text-[10px] text-fg-muted tabular-nums">
                {text.length} / 5000
              </span>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] text-fg-muted">
                Notes are permanently recorded with your authenticated signature.
              </span>
              <Button
                type="submit"
                variant="primary"
                size="sm"
                icon={Send}
                loading={submitting}
                disabled={!text.trim()}
              >
                {submitting ? 'Recording...' : 'Add Note'}
              </Button>
            </div>
          </form>
        ) : (
          <div className="flex items-center gap-2 rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary px-3 py-2.5 text-xs text-fg-muted">
            <Lock className="h-4 w-4 shrink-0" />
            <span>Analyst note submission restricted to SOC Operator roles.</span>
          </div>
        )}
      </CardBody>
    </Card>
  );
}
