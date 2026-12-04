import React, { useState, useEffect, useCallback } from 'react';
import { useParams, Link, useNavigate } from 'react-router-dom';
import {
  ArrowLeft,
  Calendar,
  Cpu,
  Activity,
  CheckCircle2,
  Layers,
  FolderKanban,
  AlertTriangle,
} from 'lucide-react';
import { getAlert, updateAlertStatus, explainAlert, createCaseFromAlert } from '../services/api';
import SeverityBadge from '../components/common/SeverityBadge';
import StatusBadge from '../components/common/StatusBadge';
import AnomalyScoreGauge from '../components/common/AnomalyScoreGauge';
import DeviationBarChart from '../components/alerts/DeviationBarChart';
import AIIncidentBriefCard from '../components/alerts/AIIncidentBriefCard';
import ErrorAlert from '../components/common/ErrorAlert';
import { LoadingSpinner } from '../components/common/LoadingSkeleton';
import { useAuth } from '../context/useAuth';

export default function AlertDetailPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { isAnalyst, isViewer } = useAuth();
  const [alert, setAlert] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Status updating state
  const [updatingStatus, setUpdatingStatus] = useState(false);
  const [statusMessage, setStatusMessage] = useState(null);

  // Case escalation state
  const [creatingCase, setCreatingCase] = useState(false);
  const [caseError, setCaseError] = useState(null);
  const [linkedCaseId, setLinkedCaseId] = useState(null);

  // AI Brief generation state
  const [generatingBrief, setGeneratingBrief] = useState(false);
  const [briefSource, setBriefSource] = useState('fallback');
  const [briefError, setBriefError] = useState(null);

  const fetchAlertDetail = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await getAlert(id);
      setAlert(data);
      if (data.case_id) {
        setLinkedCaseId(data.case_id);
      }
      if (data.incident_brief) {
        setBriefSource('cached');
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) fetchAlertDetail();
    });
    return () => {
      cancelled = true;
    };
  }, [fetchAlertDetail]);

  const handleCreateCase = async () => {
    try {
      setCreatingCase(true);
      setCaseError(null);
      const newCase = await createCaseFromAlert(id);
      setLinkedCaseId(newCase.case_id);
      navigate(`/cases/${newCase.case_id}`);
    } catch (err) {
      const match = err.message && err.message.match(/(CASE-\d{8}-\d{4})/);
      if (match) {
        setLinkedCaseId(match[1]);
        setCaseError(`Alert is already part of an active case: ${match[1]}`);
      } else {
        setCaseError(err.message);
      }
    } finally {
      setCreatingCase(false);
    }
  };

  const handleStatusChange = async (newStatus) => {
    try {
      setUpdatingStatus(true);
      setStatusMessage(null);
      const updated = await updateAlertStatus(id, newStatus);
      setAlert(updated);
      setStatusMessage(`Alert status successfully transitioned to ${newStatus}.`);
      setTimeout(() => setStatusMessage(null), 4000);
    } catch (err) {
      setError(`Status update failed: ${err.message}`);
    } finally {
      setUpdatingStatus(false);
    }
  };

  const handleGenerateBrief = async (regenerate = false) => {
    if (generatingBrief) return;
    try {
      setGeneratingBrief(true);
      setBriefError(null);
      const response = await explainAlert(id, regenerate);
      if (response?.success && response?.incident_brief) {
        setAlert((prev) => ({
          ...prev,
          incident_brief: response.incident_brief,
        }));
        const allowedSources = ['gemini', 'fallback', 'cached'];
        setBriefSource(
          allowedSources.includes(response.source) ? response.source : 'fallback'
        );
      }
    } catch (err) {
      setBriefError(`AI reasoning error: ${err.message}`);
    } finally {
      setGeneratingBrief(false);
    }
  };

  if (loading) {
    return <LoadingSpinner text="Retrieving telemetry & behavioral vectors..." size="lg" />;
  }

  if (error && !alert) {
    return (
      <div className="space-y-4">
        <Link
          to="/alerts"
          className="inline-flex items-center gap-1.5 text-xs font-mono text-cyan-400 hover:text-cyan-300"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>Back to Alerts Queue</span>
        </Link>
        <ErrorAlert title="Alert Retrieval Error" message={error} onRetry={fetchAlertDetail} />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Top Navigation & Status Feedback */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <Link
          to="/alerts"
          className="inline-flex items-center gap-2 text-xs font-mono text-slate-400 hover:text-slate-200 transition-colors w-fit"
        >
          <ArrowLeft className="w-4 h-4" />
          <span>Return to Threat Queue</span>
        </Link>

        {statusMessage && (
          <div className="flex items-center gap-2 px-3 py-1 rounded bg-emerald-950/80 border border-emerald-800 text-emerald-300 text-xs font-mono animate-fade-in">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
            <span>{statusMessage}</span>
          </div>
        )}
      </div>

      {/* Main Alert Banner */}
      <div className="p-6 rounded-xl border border-slate-800 bg-[#0d121f] shadow-xl">
        <div className="grid grid-cols-1 lg:grid-cols-4 gap-6 items-center">
          {/* User & Telemetry Identifiers */}
          <div className="lg:col-span-2 space-y-2">
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="text-2xl font-black font-mono text-slate-100 tracking-tight">
                User {alert.user_id}
              </span>
              <SeverityBadge severity={alert.severity} />
              <StatusBadge status={alert.status} />
              {alert.is_anomaly === false || alert.alert_type === 'INFORMATIONAL_OBSERVATION' ? (
                <span className="px-2 py-0.5 rounded bg-slate-800 border border-slate-600 text-slate-300 text-[10px] font-mono font-bold uppercase">
                  Informational Observation
                </span>
              ) : (
                <span className="px-2 py-0.5 rounded bg-cyan-950/70 border border-cyan-800 text-cyan-300 text-[10px] font-mono font-bold uppercase">
                  Model Anomaly
                </span>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-4 text-xs font-mono text-slate-400">
              <div className="flex items-center gap-1.5">
                <Calendar className="w-3.5 h-3.5 text-slate-500" />
                <span>Date: <strong className="text-slate-200">{alert.date}</strong></span>
              </div>
              <div className="flex items-center gap-1.5">
                <Cpu className="w-3.5 h-3.5 text-slate-500" />
                <span>Model: <strong className="text-slate-200">{alert.model_version}</strong></span>
              </div>
            </div>

            <p className="text-xs text-slate-400 leading-relaxed font-mono pt-1">
              {alert.is_anomaly === false || alert.alert_type === 'INFORMATIONAL_OBSERVATION'
                ? 'Elevated behavioral score observation recorded below the Isolation Forest anomaly threshold (not flagged as a model anomaly).'
                : 'Multi-vector anomaly detected by unsupervised Isolation Forest decision trees.'}
            </p>
          </div>

          {/* Anomaly Gauge */}
          <div className="lg:col-span-1">
            <AnomalyScoreGauge score={alert.anomaly_score} size="lg" />
          </div>

          {/* Status Mutation Controls */}
          <div className="lg:col-span-1 p-4 rounded-lg bg-slate-900/60 border border-slate-800 space-y-2">
            <label className="text-[11px] font-mono text-slate-400 uppercase tracking-wider block">
              Investigative Status
            </label>
            <select
              value={alert.status}
              disabled={updatingStatus || isViewer}
              onChange={(e) => handleStatusChange(e.target.value)}
              className="w-full px-3 py-1.5 rounded-lg bg-slate-850 border border-slate-750 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500 cursor-pointer disabled:opacity-50"
            >
              <option value="OPEN">OPEN (Pending Review)</option>
              <option value="INVESTIGATING">INVESTIGATING (Under Triage)</option>
              <option value="RESOLVED">RESOLVED (Remediated)</option>
              <option value="FALSE_POSITIVE">FALSE POSITIVE (Dismissed)</option>
            </select>
            <div className="text-[10px] text-slate-500 font-mono">
              {isViewer
                ? 'Read-only access: Analyst or Admin permissions required to modify status.'
                : 'Status changes persist directly to MongoDB.'}
            </div>
          </div>
        </div>
      </div>

      {/* Case Incident Escalation Banner */}
      <div className="p-4 rounded-xl border border-slate-800 bg-[#0d121f] shadow-md">
        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-lg bg-cyan-950/60 border border-cyan-800/80 flex items-center justify-center text-cyan-400">
              <FolderKanban className="w-5 h-5" />
            </div>
            <div>
              <div className="text-xs font-bold text-slate-200 font-mono flex items-center gap-2">
                <span>SOC Incident Case Management</span>
                {linkedCaseId && (
                  <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-cyan-950 text-cyan-300 border border-cyan-800">
                    {linkedCaseId}
                  </span>
                )}
              </div>
              <p className="text-[11px] text-slate-400 font-mono">
                {linkedCaseId
                  ? 'This alert is formally associated with an active investigation case dossier.'
                  : 'Escalate this anomaly alert to create an official investigation dossier with analyst assignment and audit timeline.'}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3 self-end sm:self-center">
            {linkedCaseId ? (
              <Link
                to={`/cases/${linkedCaseId}`}
                className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 text-xs font-bold font-mono inline-flex items-center gap-2 transition-colors shadow-lg shadow-cyan-950/40"
              >
                <FolderKanban className="w-4 h-4" />
                <span>Open Incident Dossier</span>
              </Link>
            ) : isAnalyst ? (
              <button
                type="button"
                onClick={handleCreateCase}
                disabled={creatingCase}
                className="px-4 py-2 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-300 hover:text-cyan-200 text-xs font-bold font-mono inline-flex items-center gap-2 transition-colors disabled:opacity-50 cursor-pointer"
              >
                <FolderKanban className="w-4 h-4" />
                <span>{creatingCase ? 'Creating Case...' : 'Escalate to Incident Case'}</span>
              </button>
            ) : (
              <span className="text-[11px] text-slate-500 font-mono">
                Analyst role required to escalate
              </span>
            )}
          </div>
        </div>

        {caseError && (
          <div className="mt-3 p-3 rounded bg-amber-950/40 border border-amber-800/60 flex items-center justify-between text-xs font-mono text-amber-300">
            <div className="flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-400 flex-shrink-0" />
              <span>{caseError}</span>
            </div>
            {linkedCaseId && (
              <Link
                to={`/cases/${linkedCaseId}`}
                className="ml-4 underline text-cyan-400 hover:text-cyan-300 whitespace-nowrap"
              >
                View Existing Case &rarr;
              </Link>
            )}
          </div>
        )}
      </div>

      {/* Grid: Behavioral Deviations Table + Chart */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Left: Why Was This Flagged? Table */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0d121f] shadow-lg space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-bold text-slate-100 font-mono uppercase tracking-wide flex items-center gap-2">
                <Activity className="w-4 h-4 text-cyan-400" />
                <span>Why Was This Flagged?</span>
              </h2>
              <p className="text-[11px] text-slate-400 font-mono mt-0.5">
                Observed feature counts vs. training population baselines
              </p>
            </div>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-950/80 border border-cyan-800 text-cyan-300">
              Statistical Z-Score
            </span>
          </div>

          <div className="overflow-x-auto rounded-lg border border-slate-800">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-900/90 text-slate-400 uppercase tracking-wider text-[11px] border-b border-slate-800">
                <tr>
                  <th className="py-2.5 px-3">Behavioral Metric</th>
                  <th className="py-2.5 px-3">Observed</th>
                  <th className="py-2.5 px-3">Baseline</th>
                  <th className="py-2.5 px-3 text-right">Deviation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-850">
                {alert.behavioral_deviations?.map((dev, idx) => {
                  const z = Number(dev.z_score);
                  const isHigh = Math.abs(z) >= 5.0;
                  return (
                    <tr key={idx} className="hover:bg-slate-850/40">
                      <td className="py-2.5 px-3 font-semibold text-slate-200">
                        {dev.feature.replace(/_/g, ' ')}
                      </td>
                      <td className="py-2.5 px-3 text-cyan-400 font-bold">
                        {dev.value}
                      </td>
                      <td className="py-2.5 px-3 text-slate-400">
                        {dev.baseline_mean ?? 'N/A'}
                      </td>
                      <td className="py-2.5 px-3 text-right">
                        <span
                          className={`inline-block px-2 py-0.5 rounded text-[11px] font-bold ${
                            isHigh
                              ? 'bg-red-950/80 text-red-300 border border-red-800/80'
                              : 'bg-orange-950/80 text-orange-300 border border-orange-800/80'
                          }`}
                        >
                          +{z.toFixed(2)}σ
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right: Deviation Comparison Chart */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0d121f] shadow-lg space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-bold text-slate-100 font-mono uppercase tracking-wide flex items-center gap-2">
                <Layers className="w-4 h-4 text-purple-400" />
                <span>Behavioral Profile Comparison</span>
              </h2>
              <p className="text-[11px] text-slate-400 font-mono mt-0.5">
                Observed daily activity versus normal user population mean
              </p>
            </div>
          </div>
          <DeviationBarChart deviations={alert.behavioral_deviations} />
        </div>
      </div>

      {/* AI Investigation Section */}
      <AIIncidentBriefCard
        brief={alert.incident_brief}
        source={briefSource}
        generating={generatingBrief}
        canGenerate={isAnalyst}
        error={briefError}
        onGenerate={isAnalyst ? () => handleGenerateBrief(false) : undefined}
        onRegenerate={isAnalyst ? () => handleGenerateBrief(true) : undefined}
      />

      {/* Complete Feature Telemetry Breakdown */}
      {alert.features && Object.keys(alert.features).length > 0 && (
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0d121f] shadow-lg space-y-3">
          <h3 className="text-xs font-bold text-slate-300 font-mono uppercase tracking-wider">
            Engineered Feature Vectors (20 Primary Behavioral Attributes)
          </h3>
          <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-5 gap-2.5">
            {Object.entries(alert.features).map(([key, val]) => (
              <div
                key={key}
                className="p-2.5 rounded bg-slate-900/60 border border-slate-800 font-mono text-[11px]"
              >
                <div className="text-slate-500 truncate text-[10px]">
                  {key.replace(/_/g, ' ')}
                </div>
                <div className="text-slate-200 font-bold mt-0.5">{val}</div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
