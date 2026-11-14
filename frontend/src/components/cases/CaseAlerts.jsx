import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import {
  BellRing,
  Link as LinkIcon,
  Unlink,
  ExternalLink,
  Plus,
  X,
  AlertTriangle,
  Check,
} from 'lucide-react';
import SeverityBadge from '../common/SeverityBadge';
import StatusBadge from '../common/StatusBadge';
import AnomalyScoreGauge from '../common/AnomalyScoreGauge';
import SourceBadge from './SourceBadge';
import { linkAlertToCase, unlinkAlertFromCase } from '../../services/api';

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
    const confirm = window.confirm(
      `Unlink anomaly alert '${alertId}' from this case? The alert itself will NOT be deleted.`
    );
    if (!confirm) return;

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

  // Combine populated objects or fallback to IDs if detailed object not loaded
  const alertsList = relatedAlerts.length > 0
    ? relatedAlerts
    : relatedAlertIds.map((id) => ({ alert_id: id }));

  return (
    <div className="bg-[#0d1322] border border-slate-800 rounded-xl p-5 sm:p-6 shadow-xl space-y-4">
      {/* Header */}
      <div className="flex items-center justify-between border-b border-slate-800 pb-3">
        <div className="flex items-center gap-2">
          <BellRing className="w-4 h-4 text-cyan-400" />
          <h3 className="text-sm font-mono font-bold text-slate-100 uppercase tracking-wider">
            Associated Anomaly Alerts
          </h3>
          <span className="px-2 py-0.5 rounded-full bg-slate-800 text-[10px] font-mono text-slate-400">
            {alertsList.length}
          </span>
        </div>
        {isAnalyst && (
          <button
            type="button"
            onClick={() => setShowLinkModal(true)}
            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-mono rounded bg-slate-800 hover:bg-cyan-950/80 text-cyan-400 hover:text-cyan-300 border border-slate-700 hover:border-cyan-800 transition-colors cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Link Alert</span>
          </button>
        )}
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-red-950/60 border border-red-800/80 text-xs font-mono text-red-300 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Alerts Table */}
      {alertsList.length === 0 ? (
        <div className="p-8 text-center rounded-lg bg-slate-900/40 border border-slate-800/80 text-slate-500 text-xs font-mono">
          No alerts linked to this case. Click "Link Alert" to correlate an anomaly detection.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/60 text-slate-400 uppercase font-mono tracking-wider border-b border-slate-800/80">
              <tr>
                <th className="py-2.5 px-3 font-semibold">Alert ID</th>
                <th className="py-2.5 px-3 font-semibold">User</th>
                <th className="py-2.5 px-3 font-semibold">Date</th>
                <th className="py-2.5 px-3 font-semibold">Score</th>
                <th className="py-2.5 px-3 font-semibold">Severity</th>
                <th className="py-2.5 px-3 font-semibold">Status</th>
                <th className="py-2.5 px-3 font-semibold">Source</th>
                <th className="py-2.5 px-3 font-semibold text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-850">
              {alertsList.map((alert) => (
                <tr key={alert.alert_id} className="hover:bg-slate-850/40 transition-colors">
                  <td className="py-3 px-3 font-mono font-bold text-cyan-400 whitespace-nowrap">
                    <Link
                      to={`/alerts/${alert.alert_id}`}
                      className="hover:underline inline-flex items-center gap-1"
                    >
                      <span>{alert.alert_id}</span>
                      <ExternalLink className="w-3 h-3 opacity-60" />
                    </Link>
                  </td>
                  <td className="py-3 px-3 font-mono text-slate-300">
                    {alert.user_id ? (
                      <Link to={`/users/${alert.user_id}`} className="hover:text-cyan-300">
                        {alert.user_id}
                      </Link>
                    ) : (
                      '—'
                    )}
                  </td>
                  <td className="py-3 px-3 font-mono text-slate-400">{alert.date || '—'}</td>
                  <td className="py-3 px-3">
                    {alert.anomaly_score !== undefined ? (
                      <AnomalyScoreGauge score={alert.anomaly_score} size="sm" />
                    ) : (
                      '—'
                    )}
                  </td>
                  <td className="py-3 px-3">
                    {alert.severity ? <SeverityBadge severity={alert.severity} /> : '—'}
                  </td>
                  <td className="py-3 px-3">
                    {alert.status ? <StatusBadge status={alert.status} /> : '—'}
                  </td>
                  <td className="py-3 px-3">
                    <SourceBadge source={alert.source} isSimulated={alert.is_simulated} />
                  </td>
                  <td className="py-3 px-3 text-right whitespace-nowrap">
                    {isAnalyst && (
                      <button
                        type="button"
                        disabled={unlinkingId === alert.alert_id}
                        onClick={() => handleUnlink(alert.alert_id)}
                        className="p-1 rounded text-slate-400 hover:text-red-400 hover:bg-slate-800 transition-colors"
                        title="Unlink alert from this case"
                      >
                        <Unlink className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Link Alert Modal */}
      {showLinkModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm animate-fade-in">
          <div
            className="w-full max-w-md bg-[#0d1322] border border-slate-700/80 rounded-xl shadow-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between px-5 py-4 border-b border-slate-800 bg-slate-950/60">
              <div className="flex items-center gap-2">
                <LinkIcon className="w-4 h-4 text-cyan-400" />
                <h3 className="text-sm font-mono font-bold text-slate-100 uppercase">
                  Link Anomaly Alert
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setShowLinkModal(false)}
                className="p-1 rounded text-slate-400 hover:text-slate-200"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleLinkSubmit} className="p-5 space-y-4">
              <div>
                <label className="block text-xs font-mono font-semibold text-slate-300 mb-1">
                  Anomaly Alert ID <span className="text-cyan-400">*</span>
                </label>
                <input
                  type="text"
                  value={alertIdInput}
                  onChange={(e) => setAlertIdInput(e.target.value)}
                  placeholder="e.g., ALT-1234 or ALT-CERT-A1B2C3D4"
                  required
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                />
              </div>
              <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setShowLinkModal(false)}
                  className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-mono"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="px-4 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-mono font-bold disabled:opacity-50"
                >
                  {submitting ? 'Linking...' : 'Link Alert'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
