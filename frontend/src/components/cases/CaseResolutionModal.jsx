import React, { useState, useEffect } from 'react';
import { X, CheckCircle2, AlertTriangle, ShieldCheck } from 'lucide-react';
import { resolveCase } from '../../services/api';

const RESOLUTION_TYPES = [
  {
    key: 'CONFIRMED_INCIDENT',
    label: 'CONFIRMED INCIDENT',
    description: 'Malicious insider activity, unauthorized exfiltration, or intentional sabotage confirmed by analyst investigation.',
  },
  {
    key: 'FALSE_POSITIVE',
    label: 'FALSE POSITIVE',
    description: 'Authorized system operation (e.g. nocturnal backup, approved administrative maintenance, vulnerability scanner).',
  },
  {
    key: 'BENIGN',
    label: 'BENIGN ANOMALY',
    description: 'Legitimate atypical employee activity justified by valid business operations without policy violation.',
  },
  {
    key: 'ACCOUNT_COMPROMISE',
    label: 'ACCOUNT / HOST COMPROMISE',
    description: 'Activity originated from external credential theft, hijacked session, or malware infection rather than rogue insider.',
  },
  {
    key: 'POLICY_VIOLATION',
    label: 'POLICY VIOLATION',
    description: 'Breach of corporate IT acceptable-use policy (e.g. unauthorized personal USB drive) without confirmed malicious theft.',
  },
  {
    key: 'UNDETERMINED',
    label: 'UNDETERMINED',
    description: 'Telemetry and evidence insufficient to establish definitive root cause; closed or under continued surveillance.',
  },
];

export default function CaseResolutionModal({ isOpen, onClose, caseId, onResolved }) {
  const [resolutionType, setResolutionType] = useState('FALSE_POSITIVE');
  const [summary, setSummary] = useState('');
  const [notes, setNotes] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (!isOpen) return;
    setResolutionType('FALSE_POSITIVE');
    setSummary('');
    setNotes('');
    setError(null);
  }, [isOpen]);

  if (!isOpen) return null;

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
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm animate-fade-in">
      <div
        className="w-full max-w-xl bg-[#0d1322] border border-slate-700/80 rounded-xl shadow-2xl overflow-hidden flex flex-col max-h-[90vh]"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800 bg-slate-950/60">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-emerald-500/20 border border-emerald-500/40 flex items-center justify-center text-emerald-400">
              <CheckCircle2 className="w-4 h-4" />
            </div>
            <div>
              <h2 className="text-sm font-mono font-bold text-slate-100 uppercase tracking-wide">
                Analyst Incident Resolution
              </h2>
              <p className="text-[11px] text-slate-400 font-mono">Case {caseId}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1 rounded-lg hover:bg-slate-800 text-slate-400 hover:text-slate-200 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Advisory Banner */}
        <div className="px-6 py-3 bg-slate-900/60 border-b border-slate-800 text-[11px] font-mono text-slate-400">
          <span className="text-cyan-400 font-bold">SOC Principle: </span>
          The ML model detected statistical anomalies. Final finding classification reflects authoritative human analyst verification.
        </div>

        {/* Error Alert */}
        {error && (
          <div className="mx-6 mt-4 p-3 rounded-lg bg-red-950/60 border border-red-800/80 text-xs font-mono text-red-300 flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}

        {/* Form Body */}
        <form onSubmit={handleSubmit} className="p-6 space-y-4 overflow-y-auto">
          {/* Finding Taxonomy Radio/Select */}
          <div>
            <label className="block text-xs font-mono font-semibold text-slate-300 mb-2">
              Analyst Finding Classification <span className="text-cyan-400">*</span>
            </label>
            <div className="space-y-2">
              {RESOLUTION_TYPES.map((type) => (
                <label
                  key={type.key}
                  className={`flex items-start gap-3 p-3 rounded-lg border cursor-pointer transition-colors ${
                    resolutionType === type.key
                      ? 'bg-emerald-950/30 border-emerald-600/60 text-emerald-200'
                      : 'bg-slate-950/60 border-slate-800 text-slate-400 hover:bg-slate-900'
                  }`}
                >
                  <input
                    type="radio"
                    name="resolutionType"
                    value={type.key}
                    checked={resolutionType === type.key}
                    onChange={(e) => setResolutionType(e.target.value)}
                    className="mt-0.5 text-emerald-500 focus:ring-0"
                  />
                  <div className="space-y-0.5">
                    <div className="text-xs font-mono font-bold">{type.label}</div>
                    <div className="text-[11px] text-slate-400 font-sans leading-tight">
                      {type.description}
                    </div>
                  </div>
                </label>
              ))}
            </div>
          </div>

          {/* Resolution Summary */}
          <div>
            <label className="block text-xs font-mono font-semibold text-slate-300 mb-1">
              Resolution Summary / Root-Cause Statement <span className="text-cyan-400">*</span>
            </label>
            <textarea
              rows={3}
              value={summary}
              onChange={(e) => setSummary(e.target.value)}
              placeholder="State the technical conclusion of the investigation..."
              required
              className="w-full bg-slate-950 border border-slate-700/80 rounded-lg p-3 text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-emerald-500 transition-colors"
            />
          </div>

          {/* Additional Notes */}
          <div>
            <label className="block text-xs font-mono font-semibold text-slate-300 mb-1">
              Additional Investigation Reference (Ticket ID, Disciplinary Action, etc.)
            </label>
            <input
              type="text"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="e.g., Ticket INC-9811; verified with HR and Infrastructure lead."
              className="w-full bg-slate-950 border border-slate-700/80 rounded-lg px-3 py-2 text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-emerald-500 transition-colors"
            />
          </div>

          {/* Footer */}
          <div className="flex items-center justify-end gap-3 pt-3 border-t border-slate-800">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-mono font-medium transition-colors"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-2 px-5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-mono font-bold shadow-lg shadow-emerald-600/20 disabled:opacity-50 transition-all cursor-pointer"
            >
              <CheckCircle2 className="w-4 h-4" />
              <span>{submitting ? 'Resolving...' : 'Submit Case Resolution'}</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
