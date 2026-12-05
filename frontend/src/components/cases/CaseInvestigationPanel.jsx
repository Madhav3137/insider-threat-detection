import React from 'react';
import {
  Sparkles,
  RefreshCw,
  HelpCircle,
  AlertCircle,
  CheckCircle2,
  BookOpen,
  Shield,
  Layers,
  FileText,
  Activity,
  Lightbulb,
} from 'lucide-react';
import KnowledgeSourceCard from './KnowledgeSourceCard';
import InvestigationSteps from './InvestigationSteps';
import EvidenceGaps from './EvidenceGaps';
import InvestigationMetadata from './InvestigationMetadata';
import { Card, CardHeader, CardBody } from '../ui/Card';
import { Button } from '../ui/Button';
import { Badge } from '../ui/Badge';

export default function CaseInvestigationPanel({
  caseId: _caseId,
  alerts = [],
  investigationData,
  loading = false,
  generating = false,
  error = null,
  onGenerate,
  isAnalyst = false,
  checklistItems = {},
  checklistLoading = false,
  togglingStepIndex = null,
  checklistError = null,
  onToggleChecklistStep,
}) {
  const brief = investigationData?.brief || null;
  const status = investigationData?.status || (brief ? 'GENERATED' : 'NOT_GENERATED');
  const isFallback = investigationData?.is_fallback || false;
  const ragMetadata = investigationData?.rag_metadata || null;
  const knowledgeSources = brief?.knowledge_sources || [];
  const keyIndicators = Array.isArray(brief?.key_indicators) ? brief.key_indicators : [];
  const supportingConcerns = Array.isArray(brief?.evidence_supporting_concern)
    ? brief.evidence_supporting_concern
    : [];
  const analystQuestions = Array.isArray(brief?.analyst_questions) ? brief.analyst_questions : [];
  const alertScores = alerts.map((a) => a.anomaly_score).filter((s) => typeof s === 'number');
  const peakAlertScore = alertScores.length > 0 ? Math.max(...alertScores) : null;

  const rawConfidence = brief?.confidence;
  const confidencePct =
    typeof rawConfidence === 'number'
      ? Math.round(rawConfidence * 100)
      : rawConfidence === 'high'
      ? 85
      : rawConfidence === 'medium'
      ? 65
      : rawConfidence === 'low'
      ? 40
      : null;

  return (
    <Card>
      <CardHeader
        title="AI-Assisted Case Investigation & Playbook Triage"
        subtitle="Synthesizes empirical feature anomalies with SentinelAI security playbooks to guide analyst investigation"
        icon={Sparkles}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {status === 'NOT_GENERATED' ? (
              <Badge variant="neutral" mono size="sm">
                Not Generated
              </Badge>
            ) : isFallback ? (
              <Badge variant="warning" mono size="sm">
                Deterministic Fallback
              </Badge>
            ) : (
              <Badge variant="success" mono size="sm">
                <CheckCircle2 className="h-3 w-3" />
                Grounded AI Brief
              </Badge>
            )}

            {isAnalyst ? (
              <Button
                type="button"
                variant="primary"
                size="xs"
                icon={RefreshCw}
                loading={generating}
                disabled={generating || loading}
                onClick={() => onGenerate(!!brief)}
              >
                {generating
                  ? 'Analyzing Case...'
                  : brief
                  ? 'Regenerate Investigation'
                  : 'Generate AI Investigation'}
              </Button>
            ) : (
              <Badge
                variant="neutral"
                mono
                size="sm"
                title="VIEWER role has read-only access. ANALYST or ADMIN role is required to generate investigations."
              >
                Read-Only Access (VIEWER)
              </Badge>
            )}
          </div>
        }
      />

      <CardBody className="space-y-6">
        {error && (
          <div className="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-[var(--status-critical-border)] bg-[var(--status-critical-bg)] p-3.5 text-xs text-[var(--status-critical)]">
            <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
            <div className="space-y-1">
              <span className="font-semibold block">Investigation Generation Notice</span>
              <p className="leading-relaxed text-fg-primary">{error}</p>
            </div>
          </div>
        )}

        {generating && (
          <div className="rounded-[var(--radius-lg)] border border-[var(--accent-border)] bg-[var(--accent-tint)] p-8 text-center space-y-3">
            <div className="inline-flex h-11 w-11 items-center justify-center rounded-full border border-[var(--accent-border)] bg-surface text-accent">
              <Sparkles className="h-5 w-5 animate-spin" />
            </div>
            <div className="space-y-1">
              <h4 className="text-sm font-semibold text-fg-primary">
                Synthesizing Grounded Investigation Brief
              </h4>
              <p className="text-xs text-fg-secondary max-w-md mx-auto">
                Correlating empirical 20-feature anomalies, querying knowledge base playbooks, and structuring SOC triage guidance...
              </p>
            </div>
          </div>
        )}

        {!generating && !brief && (
          <div className="rounded-[var(--radius-lg)] border border-dashed border-border-subtle bg-surface-secondary/50 p-8 text-center space-y-3">
            <div className="inline-flex h-11 w-11 items-center justify-center rounded-full border border-border-subtle bg-surface text-fg-muted">
              <FileText className="h-5 w-5" />
            </div>
            <div className="space-y-1">
              <h4 className="text-sm font-semibold text-fg-primary">
                AI Investigation Not Yet Generated
              </h4>
              <p className="text-xs text-fg-secondary max-w-md mx-auto">
                Generate an automated investigation brief grounded in empirical feature telemetry and organizational incident response playbooks.
              </p>
            </div>
            {isAnalyst && (
              <div className="pt-1">
                <Button
                  type="button"
                  variant="primary"
                  size="sm"
                  icon={Sparkles}
                  onClick={() => onGenerate(false)}
                >
                  Generate AI Investigation
                </Button>
              </div>
            )}
          </div>
        )}

        {!generating && brief && (
          <div className="space-y-6">
            <div className="space-y-5 rounded-[var(--radius-lg)] border border-border-subtle bg-surface-secondary p-5">
              {/* Executive Summary */}
              <div className="space-y-1.5">
                <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-accent">
                  <FileText className="h-3.5 w-3.5" />
                  <span>Executive Incident Summary</span>
                </div>
                <p className="text-sm text-fg-primary leading-relaxed">
                  {brief.incident_summary}
                </p>
              </div>

              {/* Actual Observed Telemetry Narrative */}
              <div className="space-y-2 pt-4 border-t border-border-subtle">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-fg-secondary">
                    <Activity className="h-3.5 w-3.5 text-accent" />
                    <span>Actual Observed Telemetry</span>
                  </div>
                  <span className="font-mono text-[11px] text-fg-muted tabular-nums">
                    {alerts.length} Linked Alert(s)
                  </span>
                </div>
                <p className="text-xs text-fg-secondary leading-relaxed whitespace-pre-wrap">
                  {brief.what_happened || brief.behavioral_story}
                </p>
                {brief.behavioral_story &&
                  brief.what_happened &&
                  brief.behavioral_story !== brief.what_happened && (
                    <p className="text-xs text-fg-muted leading-relaxed whitespace-pre-wrap pt-1">
                      {brief.behavioral_story}
                    </p>
                  )}
                {supportingConcerns.length > 0 && (
                  <ul className="space-y-1 pt-1 pl-4 list-disc font-sans text-xs text-fg-secondary leading-relaxed">
                    {supportingConcerns.map((item, idx) => (
                      <li key={idx}>{item}</li>
                    ))}
                  </ul>
                )}
              </div>

              {/* Statistical Feature Deviations */}
              <div className="space-y-2 pt-4 border-t border-border-subtle">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-fg-secondary">
                    Statistical Feature Deviations
                  </span>
                  <span className="font-mono text-[11px] text-fg-muted tabular-nums">
                    {keyIndicators.length} Evaluated Metric(s)
                  </span>
                </div>
                {keyIndicators.length > 0 ? (
                  <div className="space-y-1.5">
                    {keyIndicators.map((ind, idx) => (
                      <div
                        key={`${ind.feature}-${idx}`}
                        className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 rounded-[var(--radius-md)] border border-border-subtle bg-surface px-3 py-2 font-mono text-[11px]"
                      >
                        <div className="text-fg-secondary">
                          <span className="font-semibold text-accent">{ind.feature}</span>
                          <span> — {ind.interpretation}</span>
                        </div>
                        <span className="text-fg-muted whitespace-nowrap tabular-nums">
                          obs: {ind.observed_value} | mean: {ind.baseline_mean} | z: {ind.z_score}σ
                        </span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface p-2.5 font-mono text-[11px] text-fg-muted">
                    0 evaluated statistical feature deviations in linked alert telemetry.
                  </div>
                )}
              </div>

              {/* Model Anomaly Score & Isolation Forest Analysis */}
              {(brief.ml_detection_explanation || peakAlertScore !== null) && (
                <div className="space-y-2 pt-4 border-t border-border-subtle">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-fg-secondary">
                      <Layers className="h-3.5 w-3.5 text-accent" />
                      <span>Model Anomaly Score &amp; Isolation Forest Analysis</span>
                    </div>
                    <Badge variant="teal" mono size="sm">
                      {peakAlertScore !== null
                        ? `Peak Model Score: ${peakAlertScore.toFixed(1)}`
                        : 'No Linked Model Score'}
                    </Badge>
                  </div>
                  {brief.ml_detection_explanation && (
                    <p className="rounded-[var(--radius-md)] border border-border-subtle bg-surface p-3 font-sans text-xs sm:text-[13px] text-fg-secondary leading-relaxed">
                      {brief.ml_detection_explanation}
                    </p>
                  )}
                </div>
              )}

              {/* Risk Assessment & Confidence */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-4 border-t border-border-subtle">
                <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface p-3.5 space-y-2">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-fg-secondary">
                      <span>Investigation Confidence</span>
                      <div className="group relative cursor-pointer">
                        <HelpCircle className="h-3.5 w-3.5 text-fg-muted hover:text-accent transition-colors" />
                        <div
                          className="absolute bottom-full mb-1.5 left-1/2 -translate-x-1/2 hidden group-hover:block w-64 rounded-[var(--radius-md)] border border-border-strong bg-surface-elevated p-2.5 text-[11px] text-fg-secondary z-30 pointer-events-none"
                          style={{ boxShadow: 'var(--shadow-popover)' }}
                        >
                          Confidence reflects the completeness and consistency of available evidence, not likelihood of malicious intent.
                        </div>
                      </div>
                    </div>
                    {confidencePct !== null && (
                      <span className="font-mono text-xs font-bold text-accent tabular-nums">
                        {confidencePct}%
                      </span>
                    )}
                  </div>

                  {confidencePct !== null && (
                    <div className="h-2 w-full rounded-full bg-surface-secondary overflow-hidden border border-border-subtle">
                      <div
                        className="h-full rounded-full bg-accent transition-all"
                        style={{ width: `${confidencePct}%` }}
                      />
                    </div>
                  )}
                  <span className="text-[11px] text-fg-muted block">
                    Completeness of observed multi-vector telemetry
                  </span>
                </div>

                <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface p-3.5 space-y-2">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-fg-secondary block">
                    Applicable Risk Hypotheses
                  </span>
                  {brief.possible_risk_categories && brief.possible_risk_categories.length > 0 ? (
                    <div className="flex flex-wrap gap-1.5">
                      {brief.possible_risk_categories.map((item, idx) => {
                        const catName = typeof item === 'string' ? item : item.category;
                        return (
                          <Badge key={idx} variant="neutral" mono size="sm">
                            {catName?.replace(/_/g, ' ')}
                          </Badge>
                        );
                      })}
                    </div>
                  ) : (
                    <span className="text-[11px] text-fg-muted">
                      Standard behavioral anomaly classification
                    </span>
                  )}
                </div>
              </div>
            </div>

            {brief.retrieved_knowledge_summary && (
              <div className="rounded-[var(--radius-lg)] border border-[var(--accent-border)] bg-[var(--accent-tint)] p-4 space-y-2">
                <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-accent">
                  <Lightbulb className="h-4 w-4 shrink-0" />
                  <span>Procedural Playbook Guidance (Not Incident Evidence)</span>
                </div>
                <p className="text-xs text-fg-primary leading-relaxed">
                  {brief.retrieved_knowledge_summary}
                </p>
                <p className="text-[11px] text-fg-secondary italic">
                  Note: Retrieved RAG documents supply procedural SOC guidance only and do not serve as telemetry proof of user activity.
                </p>
              </div>
            )}

            <div className="space-y-3">
              <div className="flex items-center justify-between border-b border-border-subtle pb-2">
                <div className="flex items-center gap-2">
                  <BookOpen className="h-4 w-4 text-accent" />
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-fg-primary">
                    Procedural Reference Library ({knowledgeSources.length} Playbook Chunk
                    {knowledgeSources.length !== 1 ? 's' : ''})
                  </h4>
                </div>
                <span className="text-[11px] text-fg-muted">
                  Procedural Playbook Guidance (RAG)
                </span>
              </div>

              {knowledgeSources.length > 0 ? (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {knowledgeSources.map((ks, idx) => (
                    <KnowledgeSourceCard
                      key={ks.document_id || idx}
                      documentId={ks.document_id}
                      title={ks.title}
                      category={ks.category}
                      section={ks.section}
                      chunkIndex={ks.chunk_index}
                      similarityScore={ks.similarity_score}
                      content={ks.content}
                    />
                  ))}
                </div>
              ) : (
                <div className="rounded-[var(--radius-md)] border border-dashed border-border-subtle bg-surface-secondary/50 p-4 text-center text-xs text-fg-muted">
                  Investigation executed in evidence-only mode. No external playbook citations matched the query criteria.
                </div>
              )}
            </div>

            <InvestigationSteps
              steps={brief.recommended_investigation_steps || []}
              checklistItems={checklistItems}
              loading={checklistLoading}
              togglingStepIndex={togglingStepIndex}
              error={checklistError}
              onToggleStep={onToggleChecklistStep}
              isAnalyst={isAnalyst}
            />

            {analystQuestions.length > 0 && (
              <div className="rounded-[var(--radius-lg)] border border-border-subtle bg-surface-secondary p-4 space-y-2">
                <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-fg-secondary">
                  <HelpCircle className="h-3.5 w-3.5 text-accent" />
                  <span>Analyst Follow-Up Questions</span>
                </div>
                <ul className="space-y-1 pl-4 list-disc text-xs text-fg-secondary">
                  {analystQuestions.map((q, idx) => (
                    <li key={idx}>{q}</li>
                  ))}
                </ul>
              </div>
            )}

            <EvidenceGaps gaps={brief.evidence_gaps || []} />

            <InvestigationMetadata
              ragMetadata={ragMetadata}
              geminiModel={investigationData?.gemini_model}
              generatedAt={investigationData?.generated_at}
              evidenceHash={investigationData?.evidence_hash}
              status={status}
              isFallback={isFallback}
            />

            <div className="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary px-3.5 py-2.5 text-[11px] text-fg-muted">
              <Shield className="h-4 w-4 shrink-0 mt-0.5" />
              <p className="leading-relaxed">
                <strong className="font-sans font-semibold uppercase tracking-[0.04em] text-fg-secondary">
                  Advisory Notice:
                </strong>{' '}
                {brief.disclaimer ||
                  'AI-generated investigation assistance is advisory. Anomalous behavior does not by itself establish malicious intent. Analysts should verify findings using available evidence.'}
              </p>
            </div>
          </div>
        )}
      </CardBody>
    </Card>
  );
}
