import React, { useState, useEffect } from 'react';
import { X, UserCheck, AlertTriangle, User, Check } from 'lucide-react';
import { assignCase, getUsers } from '../../services/api';
import { useAuth } from '../../context/AuthContext';

export default function CaseAssignmentModal({ isOpen, onClose, caseId, onAssigned }) {
  const { user: currentUser } = useAuth();
  const [assignedUserId, setAssignedUserId] = useState('');
  const [notes, setNotes] = useState('');
  const [analysts, setAnalysts] = useState([]);
  const [loadingUsers, setLoadingUsers] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (!isOpen) return;
    setAssignedUserId(currentUser?.user_id || '');
    setNotes('');
    setError(null);

    const loadUsers = async () => {
      try {
        setLoadingUsers(true);
        const data = await getUsers();
        // If users API returns array or items
        const list = Array.isArray(data) ? data : data.items || [];
        setAnalysts(list);
      } catch (err) {
        // Non-admin will get 403, fallback to self-assignment or manual ID
        setAnalysts([]);
      } finally {
        setLoadingUsers(false);
      }
    };

    loadUsers();
  }, [isOpen, currentUser]);

  if (!isOpen) return null;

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
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm animate-fade-in">
      <div
        className="w-full max-w-md bg-[#0d1322] border border-slate-700/80 rounded-xl shadow-2xl overflow-hidden flex flex-col"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-800 bg-slate-950/60">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-blue-500/20 border border-blue-500/40 flex items-center justify-center text-blue-400">
              <UserCheck className="w-4 h-4" />
            </div>
            <div>
              <h2 className="text-sm font-mono font-bold text-slate-100 uppercase tracking-wide">
                Assign Incident Case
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

        {/* Error Alert */}
        {error && (
          <div className="mx-5 mt-4 p-3 rounded-lg bg-red-950/60 border border-red-800/80 text-xs font-mono text-red-300 flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}

        {/* Form Body */}
        <form onSubmit={handleSubmit} className="p-5 space-y-4">
          {/* Quick self-assign */}
          {currentUser && (
            <div className="flex items-center justify-between p-3 rounded-lg bg-slate-900/80 border border-slate-800 text-xs font-mono">
              <div className="flex items-center gap-2">
                <User className="w-4 h-4 text-cyan-400" />
                <span className="text-slate-300">Logged in as: {currentUser.name || currentUser.email}</span>
              </div>
              <button
                type="button"
                onClick={handleAssignToMe}
                className="px-2.5 py-1 rounded bg-cyan-600/20 hover:bg-cyan-600/30 text-cyan-300 border border-cyan-500/40 text-[11px] font-mono transition-colors cursor-pointer"
              >
                Assign to Me
              </button>
            </div>
          )}

          {/* User Selection or Manual ID */}
          <div>
            <label className="block text-xs font-mono font-semibold text-slate-300 mb-1">
              Select or Enter Analyst User ID <span className="text-cyan-400">*</span>
            </label>
            {analysts.length > 0 ? (
              <select
                value={assignedUserId}
                onChange={(e) => setAssignedUserId(e.target.value)}
                className="w-full bg-slate-950 border border-slate-700/80 rounded-lg px-3 py-2 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
              >
                <option value="">-- Choose SOC Analyst --</option>
                {analysts.map((a) => (
                  <option key={a.user_id} value={a.user_id}>
                    {a.name} ({a.email}) — {a.role}
                  </option>
                ))}
              </select>
            ) : (
              <input
                type="text"
                value={assignedUserId}
                onChange={(e) => setAssignedUserId(e.target.value)}
                placeholder="e.g., USR_1A59625E or admin@sentinel.ai"
                required
                className="w-full bg-slate-950 border border-slate-700/80 rounded-lg px-3 py-2 text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              />
            )}
          </div>

          {/* Instructions / Notes */}
          <div>
            <label className="block text-xs font-mono font-semibold text-slate-300 mb-1">
              Assignment Instructions (Optional)
            </label>
            <textarea
              rows={2}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="e.g., Please review anomalous USB telemetry and contact user department supervisor."
              className="w-full bg-slate-950 border border-slate-700/80 rounded-lg px-3 py-2 text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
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
              className="inline-flex items-center gap-2 px-5 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-mono font-bold shadow-lg shadow-blue-600/20 disabled:opacity-50 transition-all cursor-pointer"
            >
              {submitting ? 'Assigning...' : 'Confirm Assignment'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
