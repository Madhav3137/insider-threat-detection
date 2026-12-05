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
          className="inline-flex items-center gap-1.5 text-xs font-medium text-accent hover:underline"
        >
          <ArrowLeft className="h-4 w-4" />
          <span>Back to Cases Queue</span>
        </Link>
        <ErrorAlert message={error || `Case '${caseId}' not found.`} />
      </div>
    );
  }

  const affectedUsers = caseData.affected_user_ids || [];
  const tags = caseData.tags || [];

  return (
    <div className="space-y-6">
      {/* Live Toast */}
      {liveToast && (
        <div
          className="flex items-center justify-between rounded-[var(--radius-md)] border border-[var(--accent-border)] bg-[var(--accent-tint)] px-3.5 py-2.5 text-xs font-medium text-fg-primary"
          style={{ boxShadow: 'var(--shadow-card)' }}
        >
          <div className="flex items-center gap-2">
            <Radio className="h-4 w-4 text-accent animate-pulse" />
            <span>{liveToast}</span>
          </div>
          <button
            type="button"
            onClick={() => setLiveToast(null)}
            className="text-accent hover:opacity-80 text-xs font-mono px-1"
            aria-label="Dismiss notification"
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
          <div
            className="rounded-[var(--radius-lg)] border border-border-subtle bg-surface p-5 sm:p-6 space-y-4"
            style={{ boxShadow: 'var(--shadow-card)' }}
          >
            <div className="flex items-center justify-between border-b border-border-subtle pb-3">
              <div className="flex items-center gap-2">
                <FileText className="h-4 w-4 text-accent" />
                <h3 className="text-sm font-semibold text-fg-primary">
                  Case Scope &amp; Background
                </h3>
              </div>
              <span className="text-[11px] font-mono text-fg-muted">Incident Dossier</span>
            </div>

            {/* Description */}
            <div className="space-y-1.5">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-fg-muted block">
                Incident Description
              </span>
              <p className="text-xs text-fg-secondary leading-relaxed whitespace-pre-wrap">
                {caseData.description || 'No background description provided.'}
              </p>
            </div>

            {/* Affected Users & Tags Grid */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-3 border-t border-border-subtle">
              {/* Affected Users */}
              <div className="space-y-2">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-fg-secondary">
                  <Users className="h-3.5 w-3.5 text-accent" />
                  <span>Monitored Personnel Involved</span>
                </div>
                {affectedUsers.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {affectedUsers.map((u) => (
                      <Link
                        key={u}
                        to={`/users/${u}`}
                        className="inline-flex items-center gap-1 rounded-[var(--radius-sm)] border border-border-subtle bg-surface-secondary px-2 py-0.5 font-mono text-xs text-accent hover:border-[var(--accent-border)] transition-colors"
                        title={`View behavioral profile for ${u}`}
                      >
                        <User className="h-3 w-3 opacity-70" />
                        <span>{u}</span>
                      </Link>
                    ))}
                  </div>
                ) : (
                  <span className="text-xs text-fg-muted">No personnel specified</span>
                )}
              </div>

              {/* Categorization Tags */}
              <div className="space-y-2">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-fg-secondary">
                  <Tag className="h-3.5 w-3.5 text-accent" />
                  <span>Investigation Tags</span>
                </div>
                {tags.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {tags.map((t) => (
                      <span
                        key={t}
                        className="rounded-[var(--radius-sm)] border border-border-subtle bg-surface-secondary px-2 py-0.5 font-mono text-xs text-fg-secondary"
                      >
                        #{t}
                      </span>
                    ))}
                  </div>
                ) : (
                  <span className="text-xs text-fg-muted">No tags assigned</span>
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
            <div
              className="rounded-[var(--radius-lg)] border border-[var(--status-low-border)] bg-surface p-5 sm:p-6 space-y-3"
              style={{ boxShadow: 'var(--shadow-card)' }}
            >
              <div className="flex items-center justify-between border-b border-border-subtle pb-3">
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="h-4 w-4 text-[var(--status-low)]" />
                  <h3 className="text-sm font-semibold text-fg-primary">
                    Authoritative Analyst Resolution
                  </h3>
                </div>
                <span className="rounded-[var(--radius-sm)] border border-[var(--status-low-border)] bg-[var(--status-low-bg)] px-2 py-0.5 font-mono text-[11px] font-semibold text-[var(--status-low)]">
                  {caseData.resolution.resolution_type}
                </span>
              </div>

              <div className="space-y-1">
                <span className="text-[11px] font-semibold uppercase text-fg-muted">
                  Finding Statement
                </span>
                <p className="text-xs text-fg-primary leading-relaxed">
                  {caseData.resolution.summary}
                </p>
              </div>

              {caseData.resolution.notes && (
                <div className="space-y-1 pt-2 border-t border-border-subtle">
                  <span className="text-[11px] font-semibold uppercase text-fg-muted">
                    Action References
                  </span>
                  <p className="font-mono text-xs text-fg-secondary">{caseData.resolution.notes}</p>
                </div>
              )}

              <div className="pt-1 font-mono text-[11px] text-fg-muted">
                Resolved by{' '}
                <span className="text-fg-primary font-medium">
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
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 backdrop-blur-sm"
          style={{ backgroundColor: 'var(--bg-overlay)' }}
          onClick={() => setShowCloseModal(false)}
        >
          <div
            className="w-full max-w-md rounded-[var(--radius-lg)] border border-border-strong bg-surface p-6 space-y-4"
            style={{ boxShadow: 'var(--shadow-popover)' }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center gap-3">
              <div className="flex h-9 w-9 items-center justify-center rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary text-fg-secondary">
                <Archive className="h-5 w-5" />
              </div>
              <div>
                <h3 className="text-sm font-semibold text-fg-primary">
                  Close Investigation Case?
                </h3>
                <p className="font-mono text-xs text-fg-muted">Case {caseId}</p>
              </div>
            </div>

            <p className="text-xs text-fg-secondary leading-relaxed">
              Closed cases remain permanently preserved as historical SOC records. You may reopen this case at any time if subsequent anomalous telemetry emerges.
            </p>

            {actionError && (
              <div className="rounded-[var(--radius-md)] border border-[var(--status-critical-border)] bg-[var(--status-critical-bg)] p-2.5 text-xs text-[var(--status-critical)]">
                {actionError}
              </div>
            )}

            <div className="flex items-center justify-end gap-2.5 pt-2 border-t border-border-subtle">
              <button
                type="button"
                onClick={() => setShowCloseModal(false)}
                className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary px-4 py-2 text-xs font-medium text-fg-primary hover:bg-surface-elevated transition-colors"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={actionLoading}
                onClick={handleCloseCase}
                className="rounded-[var(--radius-md)] bg-accent hover:bg-accent-hover px-4 py-2 text-xs font-semibold text-accent-contrast disabled:opacity-50 transition-colors"
              >
                {actionLoading ? 'Closing...' : 'Confirm Case Closure'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Reopen Case Modal */}
      {showReopenModal && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 backdrop-blur-sm"
          style={{ backgroundColor: 'var(--bg-overlay)' }}
          onClick={() => setShowReopenModal(false)}
        >
          <div
            className="w-full max-w-md rounded-[var(--radius-lg)] border border-border-strong bg-surface p-6 space-y-4"
            style={{ boxShadow: 'var(--shadow-popover)' }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center gap-3">
              <div className="flex h-9 w-9 items-center justify-center rounded-[var(--radius-md)] border border-[var(--status-medium-border)] bg-[var(--status-medium-bg)] text-[var(--status-medium)]">
                <RotateCcw className="h-5 w-5" />
              </div>
              <div>
                <h3 className="text-sm font-semibold text-fg-primary">
                  Reopen Incident Case
                </h3>
                <p className="font-mono text-xs text-fg-muted">Case {caseId}</p>
              </div>
            </div>

            <p className="text-xs text-fg-secondary leading-relaxed">
              Reopening will return the case to <strong className="text-accent">INVESTIGATING</strong> status. A documented reason is required for SOC audit compliance.
            </p>

            {actionError && (
              <div className="rounded-[var(--radius-md)] border border-[var(--status-critical-border)] bg-[var(--status-critical-bg)] p-2.5 text-xs text-[var(--status-critical)]">
                {actionError}
              </div>
            )}

            <form onSubmit={handleReopenCase} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-fg-secondary mb-1.5">
                  Audit Reason for Reopening *
                </label>
                <textarea
                  rows={3}
                  value={reopenReason}
                  onChange={(e) => setReopenReason(e.target.value)}
                  placeholder="e.g., Subsequent telemetry received showing lateral movement from monitored user workstation."
                  required
                  className="w-full rounded-[var(--radius-md)] border border-border-subtle bg-app p-3 text-xs text-fg-primary placeholder:text-fg-muted focus:border-accent focus:outline-none transition-colors"
                />
              </div>

              <div className="flex items-center justify-end gap-2.5 pt-2 border-t border-border-subtle">
                <button
                  type="button"
                  onClick={() => setShowReopenModal(false)}
                  className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary px-4 py-2 text-xs font-medium text-fg-primary hover:bg-surface-elevated transition-colors"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={actionLoading}
                  className="rounded-[var(--radius-md)] bg-accent hover:bg-accent-hover px-4 py-2 text-xs font-semibold text-accent-contrast disabled:opacity-50 transition-colors"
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
