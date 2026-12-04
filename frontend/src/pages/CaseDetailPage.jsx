import React, { useState, useEffect, useCallback } from 'react';
import { useParams, Link } from 'react-router-dom';
import {
  ArrowLeft,
  Users,
  Tag,
  CheckCircle2,
  Archive,
  RotateCcw,
  Radio,
  FileText,
  User,
} from 'lucide-react';
import {
  getCase,
  closeCase,
  reopenCase,
  getCaseInvestigation,
  generateCaseInvestigation,
  getCaseChecklist,
  updateCaseChecklistStep,
} from '../services/api';
import { websocketService } from '../services/websocket';
import { useAuth } from '../context/useAuth';
import CaseHeader from '../components/cases/CaseHeader';
import CaseStatusActions from '../components/cases/CaseStatusActions';
import CaseNotes from '../components/cases/CaseNotes';
import CaseTimeline from '../components/cases/CaseTimeline';
import CaseAlerts from '../components/cases/CaseAlerts';
import CaseAssignmentModal from '../components/cases/CaseAssignmentModal';
import CaseResolutionModal from '../components/cases/CaseResolutionModal';
import EvidenceSummary from '../components/cases/EvidenceSummary';
import CaseInvestigationPanel from '../components/cases/CaseInvestigationPanel';
import ErrorAlert from '../components/common/ErrorAlert';
import { LoadingSpinner } from '../components/common/LoadingSkeleton';

export default function CaseDetailPage() {
  const { caseId } = useParams();
  const { isAnalyst } = useAuth();

  const [caseData, setCaseData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [liveToast, setLiveToast] = useState(null);

  // Investigation & Checklist state
  const [investigationData, setInvestigationData] = useState(null);
  const [investigationLoading, setInvestigationLoading] = useState(false);
  const [generatingInvestigation, setGeneratingInvestigation] = useState(false);
  const [investigationError, setInvestigationError] = useState(null);
  const [checklistItems, setChecklistItems] = useState({});
  const [checklistLoading, setChecklistLoading] = useState(false);
  const [togglingStepIndex, setTogglingStepIndex] = useState(null);
  const [checklistError, setChecklistError] = useState(null);

  // Modals state
  const [showAssignModal, setShowAssignModal] = useState(false);
  const [showResolveModal, setShowResolveModal] = useState(false);
  const [showCloseModal, setShowCloseModal] = useState(false);
  const [showReopenModal, setShowReopenModal] = useState(false);
  const [reopenReason, setReopenReason] = useState('');
  const [actionLoading, setActionLoading] = useState(false);
  const [actionError, setActionError] = useState(null);

  const mergeCaseUpdate = useCallback((prevCase, incomingCase) => {
    if (!incomingCase) return prevCase;

    const hasIncomingChecklist =
      Object.prototype.hasOwnProperty.call(incomingCase, 'investigation_checklist') &&
      incomingCase.investigation_checklist &&
      typeof incomingCase.investigation_checklist === 'object' &&
      !Array.isArray(incomingCase.investigation_checklist);

    const preservedChecklist = !hasIncomingChecklist && prevCase?.investigation_checklist
      ? { investigation_checklist: prevCase.investigation_checklist }
      : {};

    const rawIncoming = incomingCase.related_alerts || incomingCase.alerts_detail;
    if (Array.isArray(rawIncoming)) {
      const seen = new Set();
      const deduped = rawIncoming.filter((a) => {
        const key = a?.alert_id;
        if (!key || seen.has(key)) return false;
        seen.add(key);
        return true;
      });
      return {
        ...(prevCase || {}),
        ...incomingCase,
        ...preservedChecklist,
        related_alerts: deduped,
        alerts_detail: deduped,
      };
    }

    const prevIds = prevCase?.related_alert_ids || [];
    const nextIds = incomingCase.related_alert_ids || [];
    const idsUnchanged =
      prevIds.length === nextIds.length &&
      prevIds.every((id, idx) => id === nextIds[idx]);

    if (idsUnchanged && prevCase) {
      const preserved = prevCase.related_alerts || prevCase.alerts_detail;
      if (Array.isArray(preserved)) {
        return {
          ...(prevCase || {}),
          ...incomingCase,
          ...preservedChecklist,
          related_alerts: preserved,
          alerts_detail: preserved,
        };
      }
    }

    return {
      ...(prevCase || {}),
      ...incomingCase,
      ...preservedChecklist,
    };
  }, []);

  const fetchCaseDetail = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await getCase(caseId, { populate_alerts: true });
      setCaseData(data);
      if (data?.investigation_checklist && typeof data.investigation_checklist === 'object') {
        setChecklistItems(data.investigation_checklist);
      }
    } catch (err) {
      setError(err.response?.data?.detail || err.message || `Case '${caseId}' not found.`);
    } finally {
      setLoading(false);
    }
  }, [caseId]);

  const fetchChecklist = useCallback(async () => {
    try {
      setChecklistLoading(true);
      setChecklistError(null);
      const res = await getCaseChecklist(caseId);
      if (res?.case_id === caseId) {
        setChecklistItems(res.items || {});
      }
    } catch (err) {
      setChecklistError(err.response?.data?.detail || err.message || 'Failed to load checklist state.');
    } finally {
      setChecklistLoading(false);
    }
  }, [caseId]);

  const fetchInvestigation = useCallback(async () => {
    try {
      setInvestigationLoading(true);
      setInvestigationError(null);
      const data = await getCaseInvestigation(caseId);
      setInvestigationData(data);
    } catch (err) {
      if (err.response?.status === 404) {
        // Not yet generated - normal initial state
        setInvestigationData(null);
      } else {
        const msg = err.response?.data?.detail || err.message;
        setInvestigationError(msg);
      }
    } finally {
      setInvestigationLoading(false);
    }
  }, [caseId]);

  useEffect(() => {
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) {
        setChecklistItems({});
        setChecklistError(null);
        setTogglingStepIndex(null);
        fetchCaseDetail();
        fetchInvestigation();
        fetchChecklist();
      }
    });
    return () => {
      cancelled = true;
    };
  }, [fetchCaseDetail, fetchInvestigation, fetchChecklist]);

  const handleToggleChecklistStep = async (stepIndex, completed, stepText) => {
    if (!isAnalyst || togglingStepIndex !== null) return;
    try {
      setTogglingStepIndex(stepIndex);
      setChecklistError(null);
      const res = await updateCaseChecklistStep(caseId, {
        step_index: stepIndex,
        completed,
        step_text: stepText,
      });
      if (res?.case_id === caseId) {
        const updatedItems = res.items || {};
        setChecklistItems(updatedItems);
        setCaseData((prev) =>
          prev ? { ...prev, investigation_checklist: updatedItems } : prev
        );
      }
    } catch (err) {
      setChecklistError(
        err.response?.data?.detail || err.message || 'Failed to save checklist step.'
      );
    } finally {
      setTogglingStepIndex(null);
    }
  };

  const handleGenerateInvestigation = async (isRegenerate = false) => {
    try {
      setGeneratingInvestigation(true);
      setInvestigationError(null);
      const res = await generateCaseInvestigation(caseId, isRegenerate);
      setInvestigationData(res);
      setLiveToast(
        isRegenerate
          ? 'AI Investigation regenerated successfully.'
          : 'AI Investigation generated successfully.'
      );
      setTimeout(() => setLiveToast(null), 4000);
      fetchCaseDetail();
      fetchChecklist();
    } catch (err) {
      const msg = err.response?.data?.detail || err.message || 'Failed to generate investigation.';
      setInvestigationError(msg);
    } finally {
      setGeneratingInvestigation(false);
    }
  };

  // Real-time WebSocket listener
  useEffect(() => {
    const unsub = websocketService.subscribe((msg) => {
      if (!msg || !msg.type) return;

      const eventCaseId = msg.case?.case_id || msg.case_id || msg.data?.case_id;
      if (eventCaseId === caseId) {
        // Automatically sync updated case state without wiping populated alerts or omitted checklist
        if (msg.case) {
          const incomingAlerts = msg.case.related_alerts || msg.case.alerts_detail;
          setCaseData((prev) => mergeCaseUpdate(prev, msg.case));
          if (
            Object.prototype.hasOwnProperty.call(msg.case, 'investigation_checklist') &&
            msg.case.investigation_checklist &&
            typeof msg.case.investigation_checklist === 'object' &&
            !Array.isArray(msg.case.investigation_checklist)
          ) {
            setChecklistItems(msg.case.investigation_checklist);
          }
          if (msg.type !== 'CASE_CHECKLIST_UPDATED' && !Array.isArray(incomingAlerts)) {
            fetchCaseDetail();
          }
        } else if (msg.type !== 'CASE_CHECKLIST_UPDATED') {
          fetchCaseDetail();
        }

        if (msg.type === 'CASE_INVESTIGATED' || msg.type === 'CASE_UPDATED') {
          fetchInvestigation();
        }

        const actionLabel = msg.type.replace('CASE_', '').replace(/_/g, ' ');
        setLiveToast(`Live SOC Update: ${actionLabel}`);
        setTimeout(() => setLiveToast(null), 4000);
      }
    });

    return () => unsub();
  }, [caseId, fetchCaseDetail, fetchInvestigation, mergeCaseUpdate]);

  const handleCloseCase = async () => {
    try {
      setActionLoading(true);
      setActionError(null);
      const updated = await closeCase(caseId);
      setCaseData((prev) => mergeCaseUpdate(prev, updated));
      setShowCloseModal(false);
      setLiveToast('Case successfully closed.');
      setTimeout(() => setLiveToast(null), 4000);
    } catch (err) {
      setActionError(err.response?.data?.detail || err.message || 'Failed to close case.');
    } finally {
      setActionLoading(false);
    }
  };

  const handleReopenCase = async (e) => {
    e.preventDefault();
    if (!reopenReason.trim()) {
      setActionError('Please enter an audit reason for reopening this case.');
      return;
    }

    try {
      setActionLoading(true);
      setActionError(null);
      const updated = await reopenCase(caseId, reopenReason.trim());
      setCaseData((prev) => mergeCaseUpdate(prev, updated));
      setShowReopenModal(false);
      setReopenReason('');
      setLiveToast('Case reopened for active investigation.');
      setTimeout(() => setLiveToast(null), 4000);
    } catch (err) {
      setActionError(err.response?.data?.detail || err.message || 'Failed to reopen case.');
    } finally {
      setActionLoading(false);
    }
  };

  if (loading) {
    return <LoadingSpinner text={`Retrieving incident case dossier ${caseId}...`} size="lg" />;
  }

  if (error || !caseData) {
    return (
      <div className="space-y-4">
        <Link
          to="/cases"
          className="inline-flex items-center gap-1.5 text-xs font-mono text-cyan-400 hover:text-cyan-300"
        >
          <ArrowLeft className="w-4 h-4" />
          <span>Back to Cases Queue</span>
        </Link>
        <ErrorAlert message={error || `Case '${caseId}' not found.`} />
      </div>
    );
  }

  const affectedUsers = caseData.affected_user_ids || [];
  const tags = caseData.tags || [];

  return (
    <div className="space-y-6 animate-fade-in">
      {/* Live Toast */}
      {liveToast && (
        <div className="flex items-center justify-between p-3 rounded-lg bg-cyan-950/80 border border-cyan-700/80 text-xs font-mono text-cyan-200 shadow-lg shadow-cyan-950/40">
          <div className="flex items-center gap-2">
            <Radio className="w-4 h-4 text-cyan-400 animate-pulse" />
            <span>{liveToast}</span>
          </div>
          <button
            type="button"
            onClick={() => setLiveToast(null)}
            className="text-cyan-400 hover:text-cyan-200 text-xs"
          >
            ✕
          </button>
        </div>
      )}

      {/* Case Header */}
      <CaseHeader
        caseData={caseData}
        onOpenAssignModal={() => setShowAssignModal(true)}
        isAnalyst={isAnalyst}
      />

      {/* Main Multi-Column SOC Dossier Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left Column (2 Cols on Desktop) */}
        <div className="lg:col-span-2 space-y-6">
          {/* Case Scope & Summary */}
          <div className="bg-[#0d1322] border border-slate-800 rounded-xl p-5 sm:p-6 shadow-xl space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <FileText className="w-4 h-4 text-cyan-400" />
                <h3 className="text-sm font-mono font-bold text-slate-100 uppercase tracking-wider">
                  Case Scope & Background
                </h3>
              </div>
              <span className="text-[10px] font-mono text-slate-500">Incident Dossier</span>
            </div>

            {/* Description */}
            <div className="space-y-1">
              <span className="text-[11px] font-mono uppercase tracking-wider text-slate-500">
                Incident Description
              </span>
              <p className="text-xs text-slate-300 font-sans leading-relaxed whitespace-pre-wrap">
                {caseData.description || 'No background description provided.'}
              </p>
            </div>

            {/* Affected Users & Tags Grid */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-3 border-t border-slate-800/80">
              {/* Affected Users */}
              <div className="space-y-2">
                <div className="flex items-center gap-1.5 text-xs font-mono font-semibold text-slate-400">
                  <Users className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Monitored Personnel Involved</span>
                </div>
                {affectedUsers.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {affectedUsers.map((u) => (
                      <Link
                        key={u}
                        to={`/users/${u}`}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-900 hover:bg-slate-850 border border-slate-800 hover:border-cyan-800 text-cyan-300 font-mono text-xs transition-colors"
                        title={`View behavioral profile for ${u}`}
                      >
                        <User className="w-3 h-3 opacity-60" />
                        <span>{u}</span>
                      </Link>
                    ))}
                  </div>
                ) : (
                  <span className="text-xs font-mono text-slate-500">No personnel specified</span>
                )}
              </div>

              {/* Categorization Tags */}
              <div className="space-y-2">
                <div className="flex items-center gap-1.5 text-xs font-mono font-semibold text-slate-400">
                  <Tag className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Investigation Tags</span>
                </div>
                {tags.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {tags.map((t) => (
                      <span
                        key={t}
                        className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-400 font-mono text-xs"
                      >
                        #{t}
                      </span>
                    ))}
                  </div>
                ) : (
                  <span className="text-xs font-mono text-slate-500">No tags assigned</span>
                )}
              </div>
            </div>
          </div>

          {/* Telemetry Evidence & Observed Feature Deviations */}
          <EvidenceSummary
            caseData={caseData}
            alerts={caseData.related_alerts || caseData.alerts_detail || []}
            evidencePackage={investigationData?.evidence_package}
          />

          {/* Grounded AI Investigation & Playbook Triage Panel */}
          <CaseInvestigationPanel
            caseId={caseId}
            alerts={caseData.related_alerts || caseData.alerts_detail || []}
            investigationData={investigationData}
            loading={investigationLoading}
            generating={generatingInvestigation}
            error={investigationError}
            onGenerate={handleGenerateInvestigation}
            isAnalyst={isAnalyst}
            checklistItems={checklistItems}
            checklistLoading={checklistLoading}
            togglingStepIndex={togglingStepIndex}
            checklistError={checklistError}
            onToggleChecklistStep={handleToggleChecklistStep}
          />

          {/* Associated Alerts Component */}
          <CaseAlerts
            caseId={caseId}
            relatedAlerts={caseData.related_alerts || caseData.alerts_detail || []}
            relatedAlertIds={caseData.related_alert_ids || []}
            onAlertsChanged={(updated) => setCaseData((prev) => mergeCaseUpdate(prev, updated))}
            isAnalyst={isAnalyst}
          />

          {/* Analyst Notes Component */}
          <CaseNotes
            caseId={caseId}
            notes={caseData.notes || []}
            onNoteAdded={(updated) => setCaseData((prev) => mergeCaseUpdate(prev, updated))}
            isAnalyst={isAnalyst}
          />

          {/* Resolution Finding Dossier (If Resolved or Closed) */}
          {caseData.resolution && (
            <div className="bg-[#0d1322] border border-emerald-900/60 rounded-xl p-5 sm:p-6 shadow-xl space-y-3">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  <h3 className="text-sm font-mono font-bold text-slate-100 uppercase tracking-wider">
                    Authoritative Analyst Resolution
                  </h3>
                </div>
                <span className="px-2 py-0.5 rounded bg-emerald-950/80 border border-emerald-800 text-[11px] font-mono font-bold text-emerald-300">
                  {caseData.resolution.resolution_type}
                </span>
              </div>

              <div className="space-y-1">
                <span className="text-[11px] font-mono text-slate-500 uppercase">Finding Statement:</span>
                <p className="text-xs text-slate-200 font-sans leading-relaxed">
                  {caseData.resolution.summary}
                </p>
              </div>

              {caseData.resolution.notes && (
                <div className="space-y-1 pt-2 border-t border-slate-850">
                  <span className="text-[11px] font-mono text-slate-500 uppercase">Action References:</span>
                  <p className="text-xs text-slate-400 font-mono">{caseData.resolution.notes}</p>
                </div>
              )}

              <div className="text-[11px] font-mono text-slate-500 pt-1">
                Resolved by{' '}
                <span className="text-slate-300">
                  {caseData.resolution.resolved_by?.name || caseData.resolution.resolved_by?.email}
                </span>{' '}
                on {new Date(caseData.resolution.resolved_at).toLocaleString()}
              </div>
            </div>
          )}
        </div>

        {/* Right Column (1 Col on Desktop) */}
        <div className="space-y-6">
          {/* Status Actions */}
          <CaseStatusActions
            caseData={caseData}
            isAnalyst={isAnalyst}
            onStatusUpdated={(updated) => setCaseData((prev) => mergeCaseUpdate(prev, updated))}
            onOpenResolveModal={() => setShowResolveModal(true)}
            onOpenCloseModal={() => setShowCloseModal(true)}
            onOpenReopenModal={() => setShowReopenModal(true)}
          />

          {/* Audit Timeline */}
          <CaseTimeline timeline={caseData.timeline || []} />
        </div>
      </div>

      {/* Assignment Modal */}
      <CaseAssignmentModal
        isOpen={showAssignModal}
        onClose={() => setShowAssignModal(false)}
        caseId={caseId}
        onAssigned={(updated) => setCaseData((prev) => mergeCaseUpdate(prev, updated))}
      />

      {/* Resolution Modal */}
      <CaseResolutionModal
        isOpen={showResolveModal}
        onClose={() => setShowResolveModal(false)}
        caseId={caseId}
        onResolved={(updated) => setCaseData((prev) => mergeCaseUpdate(prev, updated))}
      />

      {/* Close Case Confirmation Modal */}
      {showCloseModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm animate-fade-in">
          <div
            className="w-full max-w-md bg-[#0d1322] border border-slate-700/80 rounded-xl shadow-2xl p-6 space-y-4"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center gap-3">
              <div className="w-9 h-9 rounded-lg bg-slate-800 border border-slate-700 flex items-center justify-center text-slate-300">
                <Archive className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-sm font-mono font-bold text-slate-100 uppercase">
                  Close Investigation Case?
                </h3>
                <p className="text-xs text-slate-400 font-mono">Case {caseId}</p>
              </div>
            </div>

            <p className="text-xs text-slate-300 font-sans leading-relaxed">
              Closed cases remain permanently preserved as historical SOC records. You may reopen this case at any time if subsequent anomalous telemetry emerges.
            </p>

            {actionError && (
              <div className="p-2.5 rounded bg-red-950/60 border border-red-800 text-xs font-mono text-red-300">
                {actionError}
              </div>
            )}

            <div className="flex items-center justify-end gap-3 pt-2">
              <button
                type="button"
                onClick={() => setShowCloseModal(false)}
                className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-mono"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={actionLoading}
                onClick={handleCloseCase}
                className="px-5 py-2 rounded-lg bg-slate-700 hover:bg-slate-600 text-white text-xs font-mono font-bold disabled:opacity-50"
              >
                {actionLoading ? 'Closing...' : 'Confirm Case Closure'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Reopen Case Modal */}
      {showReopenModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm animate-fade-in">
          <div
            className="w-full max-w-md bg-[#0d1322] border border-slate-700/80 rounded-xl shadow-2xl p-6 space-y-4"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center gap-3">
              <div className="w-9 h-9 rounded-lg bg-amber-500/20 border border-amber-500/40 flex items-center justify-center text-amber-400">
                <RotateCcw className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-sm font-mono font-bold text-slate-100 uppercase">
                  Reopen Incident Case
                </h3>
                <p className="text-xs text-slate-400 font-mono">Case {caseId}</p>
              </div>
            </div>

            <p className="text-xs text-slate-400 font-sans leading-relaxed">
              Reopening will return the case to <span className="font-bold text-blue-400">INVESTIGATING</span> status. A documented reason is required for SOC audit compliance.
            </p>

            {actionError && (
              <div className="p-2.5 rounded bg-red-950/60 border border-red-800 text-xs font-mono text-red-300">
                {actionError}
              </div>
            )}

            <form onSubmit={handleReopenCase} className="space-y-4">
              <div>
                <label className="block text-xs font-mono font-semibold text-slate-300 mb-1">
                  Audit Reason for Reopening <span className="text-cyan-400">*</span>
                </label>
                <textarea
                  rows={3}
                  value={reopenReason}
                  onChange={(e) => setReopenReason(e.target.value)}
                  placeholder="e.g., Subsequent telemetry received showing lateral movement from monitored user workstation."
                  required
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg p-3 text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-amber-500"
                />
              </div>

              <div className="flex items-center justify-end gap-3 pt-2">
                <button
                  type="button"
                  onClick={() => setShowReopenModal(false)}
                  className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-mono"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={actionLoading}
                  className="px-5 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-mono font-bold disabled:opacity-50"
                >
                  {actionLoading ? 'Reopening...' : 'Reopen Case'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
