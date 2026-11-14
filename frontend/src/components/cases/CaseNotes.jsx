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
    <div className="bg-[#0d1322] border border-slate-800 rounded-xl p-5 sm:p-6 shadow-xl space-y-4">
      {/* Header */}
      <div className="flex items-center justify-between border-b border-slate-800 pb-3">
        <div className="flex items-center gap-2">
          <MessageSquare className="w-4 h-4 text-cyan-400" />
          <h3 className="text-sm font-mono font-bold text-slate-100 uppercase tracking-wider">
            Analyst Investigation Notes
          </h3>
          <span className="px-2 py-0.5 rounded-full bg-slate-800 text-[10px] font-mono text-slate-400">
            {notes.length}
          </span>
        </div>
        <span className="text-[10px] font-mono text-slate-500 uppercase tracking-wider">
          Append-Only Audit Log
        </span>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-red-950/60 border border-red-800/80 text-xs font-mono text-red-300 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Notes List */}
      <div className="space-y-3 max-h-[420px] overflow-y-auto pr-1">
        {notes.length === 0 ? (
          <div className="p-8 text-center rounded-lg bg-slate-900/40 border border-slate-800/80 text-slate-500 text-xs font-mono">
            No investigation notes yet. Add initial triage findings below.
          </div>
        ) : (
          notes.map((note) => (
            <div
              key={note.note_id || note.created_at}
              className="p-3.5 rounded-lg bg-slate-900/70 border border-slate-800/90 space-y-2"
            >
              <div className="flex items-center justify-between text-xs font-mono">
                <div className="flex items-center gap-2">
                  <div className="w-5 h-5 rounded-full bg-slate-800 border border-slate-700 flex items-center justify-center text-[10px] text-cyan-400 font-bold">
                    <User className="w-3 h-3" />
                  </div>
                  <span className="font-bold text-slate-200">
                    {note.author?.name || note.author?.email || 'SOC Analyst'}
                  </span>
                  {note.author?.role && (
                    <span className="text-[10px] px-1.5 py-0.2 rounded bg-slate-800 text-slate-400 font-mono">
                      {note.author.role}
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-1.5 text-[11px] text-slate-500">
                  <Clock className="w-3 h-3" />
                  <span>{formatNoteTime(note.created_at)}</span>
                </div>
              </div>
              <p className="text-xs text-slate-300 font-sans leading-relaxed whitespace-pre-wrap pl-7">
                {note.text}
              </p>
            </div>
          ))
        )}
      </div>

      {/* Add Note Form */}
      {isAnalyst ? (
        <form onSubmit={handleSubmit} className="pt-2 border-t border-slate-800 space-y-2">
          <div className="relative">
            <textarea
              rows={3}
              value={text}
              onChange={(e) => setText(e.target.value)}
              placeholder="Record investigation observations, telemetry correlations, or interview findings..."
              className="w-full bg-slate-950/90 border border-slate-700/80 rounded-lg p-3 text-xs text-slate-200 placeholder-slate-500 font-mono focus:outline-none focus:border-cyan-500 transition-colors"
            />
            <span className="absolute right-3 bottom-2.5 text-[10px] font-mono text-slate-500">
              {text.length} / 5000
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-mono text-slate-500">
              Notes are permanently recorded with your authenticated signature.
            </span>
            <button
              type="submit"
              disabled={submitting || !text.trim()}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-mono font-bold shadow-lg shadow-cyan-600/20 disabled:opacity-40 transition-all cursor-pointer"
            >
              <Send className="w-3 h-3" />
              <span>{submitting ? 'Recording...' : 'Add Note'}</span>
            </button>
          </div>
        </form>
      ) : (
        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-500 flex items-center gap-2">
          <Lock className="w-4 h-4 text-slate-600" />
          <span>Analyst note submission restricted to SOC Operator roles.</span>
        </div>
      )}
    </div>
  );
}
