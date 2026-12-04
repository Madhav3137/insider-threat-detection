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
  const supportingConcerns = Array.isArray(brief?.evidence_supporting_concern) ? brief.evidence_supporting_concern : [];
  const analystQuestions = Array.isArray(brief?.analyst_questions) ? brief.analyst_questions : [];
  const alertScores = alerts.map((a) => a.anomaly_score).filter((s) => typeof s === 'number');
  const peakAlertScore = alertScores.length > 0 ? Math.max(...alertScores) : null;

  // Confidence calculation & display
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
    <div className="bg-[#0d1322] border border-cyan-900/50 rounded-xl p-5 sm:p-6 shadow-2xl space-y-6 relative overflow-hidden">
      {/* Glow highlight */}
      <div className="absolute top-0 right-0 w-96 h-96 bg-cyan-500/5 rounded-full blur-3xl pointer-events-none" />

      {/* Header Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-4 relative">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Sparkles className="w-5 h-5 text-cyan-400" />
            <h3 className="text-sm font-mono font-bold text-slate-100 uppercase tracking-wider">
              AI-Assisted Case Investigation & Playbook Triage
            </h3>
          </div>
          <p className="text-xs text-slate-400 font-sans">
            Synthesizes empirical feature anomalies with SentinelAI security playbooks to guide analyst investigation.
          </p>
        </div>

        {/* Action Button & Status Pill */}
        <div className="flex items-center gap-2 self-start sm:self-center">
          {/* Status Badge */}
          {status === 'NOT_GENERATED' ? (
            <span className="px-2.5 py-1 rounded bg-slate-900 border border-slate-800 text-slate-400 font-mono text-[11px] font-semibold uppercase tracking-wider">
              Not Generated
            </span>
          ) : isFallback ? (
            <span className="px-2.5 py-1 rounded bg-amber-950/80 border border-amber-800 text-amber-300 font-mono text-[11px] font-bold uppercase tracking-wider">
              Deterministic Fallback
            </span>
          ) : (
            <span className="px-2.5 py-1 rounded bg-emerald-950/80 border border-emerald-800 text-emerald-300 font-mono text-[11px] font-bold uppercase tracking-wider flex items-center gap-1.5">
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>Grounded AI Brief</span>
            </span>
          )}

          {/* Generate / Regenerate Button with RBAC Protection */}
          {isAnalyst ? (
            <button
              type="button"
              onClick={() => onGenerate(!!brief)}
              disabled={generating || loading}
              className={`inline-flex items-center gap-2 px-3.5 py-1.5 rounded-lg text-xs font-mono font-semibold transition-all shadow-md focus:outline-none focus:ring-2 focus:ring-cyan-500 ${
                generating || loading
                  ? 'bg-slate-800 text-slate-500 cursor-not-allowed'
                  : 'bg-cyan-600 hover:bg-cyan-500 text-slate-950 shadow-cyan-900/30'
              }`}
            >
              <RefreshCw className={`w-3.5 h-3.5 ${generating ? 'animate-spin' : ''}`} />
              <span>
                {generating
                  ? 'Analyzing Case...'
                  : brief
                  ? 'Regenerate Investigation'
                  : 'Generate AI Investigation'}
              </span>
            </button>
          ) : (
            <span
              className="text-[11px] font-mono text-slate-500 bg-slate-900 px-2 py-1 rounded border border-slate-850"
              title="VIEWER role has read-only access. ANALYST or ADMIN role is required to generate investigations."
            >
              Read-Only Access (VIEWER)
            </span>
          )}
        </div>
      </div>

      {/* Error state */}
      {error && (
        <div className="p-4 bg-red-950/30 border border-red-900/60 rounded-lg text-xs text-red-300 font-mono flex items-start gap-2.5">
          <AlertCircle className="w-4 h-4 text-red-400 flex-shrink-0 mt-0.5" />
          <div className="space-y-1">
            <span className="font-bold">Investigation Generation Notice:</span>
            <p className="font-sans leading-relaxed text-slate-300">{error}</p>
          </div>
        </div>
      )}

      {/* Loading State */}
      {generating && (
        <div className="p-8 bg-slate-950/60 border border-cyan-900/30 rounded-xl text-center space-y-3">
          <div className="inline-flex p-3 rounded-full bg-cyan-950/80 border border-cyan-700/60 text-cyan-400 animate-pulse">
            <Sparkles className="w-6 h-6 animate-spin" />
          </div>
          <div className="space-y-1">
            <h4 className="text-sm font-mono font-bold text-slate-200 uppercase tracking-wider">
              Synthesizing Grounded Investigation Brief
            </h4>
            <p className="text-xs text-slate-400 font-sans max-w-md mx-auto">
              Correlating empirical 20-feature anomalies, querying knowledge base playbooks, and structuring SOC triage guidance...
            </p>
          </div>
        </div>
      )}

      {/* State: Not Generated */}
      {!generating && !brief && (
        <div className="p-8 bg-slate-950/40 border border-slate-800 rounded-xl text-center space-y-3">
          <div className="inline-flex p-3 rounded-full bg-slate-900 border border-slate-800 text-slate-400">
            <FileText className="w-6 h-6" />
          </div>
          <div className="space-y-1">
            <h4 className="text-sm font-mono font-semibold text-slate-200">
              AI Investigation Not Yet Generated
            </h4>
            <p className="text-xs text-slate-400 font-sans max-w-md mx-auto">
              Generate an automated investigation brief grounded in empirical feature telemetry and organizational incident response playbooks.
            </p>
          </div>
          {isAnalyst && (
            <div className="pt-2">
              <button
                type="button"
                onClick={() => onGenerate(false)}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-mono text-xs font-bold transition-all shadow-lg shadow-cyan-950/50"
              >
                <Sparkles className="w-4 h-4" />
                <span>Generate AI Investigation</span>
              </button>
            </div>
          )}
        </div>
      )}

      {/* State: Generated or Fallback Brief */}
      {!generating && brief && (
        <div className="space-y-6 animate-fade-in">
          {/* Executive & Behavioral Narrative */}
          <div className="space-y-4 bg-slate-950/60 border border-slate-850 rounded-xl p-5">
            {/* Incident Summary */}
            <div className="space-y-1.5">
              <span className="text-[10px] font-mono uppercase tracking-wider text-cyan-400 font-bold flex items-center gap-1.5">
                <FileText className="w-3.5 h-3.5" />
                <span>Executive Incident Summary</span>
              </span>
              <p className="text-xs text-slate-200 font-sans leading-relaxed">
                {brief.incident_summary}
              </p>
            </div>

            {/* Actual Observed Telemetry Narrative */}
            <div className="space-y-2 pt-3 border-t border-slate-850">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400 font-bold flex items-center gap-1.5">
                  <Activity className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Actual Observed Telemetry</span>
                </span>
                <span className="text-[10px] font-mono text-slate-500">
                  {alerts.length} Linked Alert(s)
                </span>
              </div>
              <p className="text-xs text-slate-300 font-sans leading-relaxed whitespace-pre-wrap">
                {brief.what_happened || brief.behavioral_story}
              </p>
              {brief.behavioral_story && brief.what_happened && brief.behavioral_story !== brief.what_happened && (
                <p className="text-xs text-slate-400 font-sans leading-relaxed whitespace-pre-wrap pt-1">
                  {brief.behavioral_story}
                </p>
              )}
              {supportingConcerns.length > 0 && (
                <ul className="space-y-1 pt-1 pl-4 list-disc text-[11px] font-mono text-slate-300">
                  {supportingConcerns.map((item, idx) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              )}
            </div>

            {/* Statistical Feature Deviations (Explicitly separated from Model Score and Playbook Guidance) */}
            <div className="space-y-2 pt-3 border-t border-slate-850">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400 font-bold">
                  Statistical Feature Deviations
                </span>
                <span className="text-[10px] font-mono text-slate-500">
                  {keyIndicators.length} Evaluated Metric(s)
                </span>
              </div>
              {keyIndicators.length > 0 ? (
                <div className="space-y-1.5">
                  {keyIndicators.map((ind, idx) => (
                    <div key={`${ind.feature}-${idx}`} className="p-2.5 rounded bg-slate-900/60 border border-slate-800 text-[11px] font-mono text-slate-300 flex flex-col sm:flex-row sm:items-center justify-between gap-1">
                      <div>
                        <span className="text-cyan-300 font-bold">{ind.feature}</span>
                        <span className="text-slate-400"> — {ind.interpretation}</span>
                      </div>
                      <span className="text-slate-400 whitespace-nowrap">
                        obs: {ind.observed_value} | mean: {ind.baseline_mean} | z: {ind.z_score}σ
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="p-2.5 rounded bg-slate-900/40 border border-slate-800 text-[11px] font-mono text-slate-500">
                  0 evaluated statistical feature deviations in linked alert telemetry.
                </div>
              )}
            </div>

            {/* Model Anomaly Score & Isolation Forest Analysis */}
            {(brief.ml_detection_explanation || peakAlertScore !== null) && (
              <div className="space-y-1.5 pt-3 border-t border-slate-850">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400 font-bold flex items-center gap-1.5">
                    <Layers className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Model Anomaly Score & Isolation Forest Analysis</span>
                  </span>
                  <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-[10px] font-mono text-cyan-300">
                    {peakAlertScore !== null ? `Peak Model Score: ${peakAlertScore.toFixed(1)}` : 'No Linked Model Score'}
                  </span>
                </div>
                {brief.ml_detection_explanation && (
                  <p className="text-xs text-slate-300 font-mono leading-relaxed bg-slate-900/60 p-3 rounded border border-slate-800">
                    {brief.ml_detection_explanation}
                  </p>
                )}
              </div>
            )}

            {/* Risk Assessment & Investigation Confidence Gauge */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-3 border-t border-slate-850">
              {/* Confidence Box with Tooltip */}
              <div className="bg-slate-900/70 p-3 rounded-lg border border-slate-800 space-y-1.5">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-1 text-[11px] font-mono text-slate-400 font-semibold uppercase">
                    <span>Investigation Confidence</span>
                    <div className="group relative cursor-pointer">
                      <HelpCircle className="w-3.5 h-3.5 text-slate-500 hover:text-cyan-400 transition-colors" />
                      <div className="absolute bottom-full mb-1.5 left-1/2 -translate-x-1/2 hidden group-hover:block w-64 p-2 bg-slate-950 border border-slate-800 rounded text-[10px] font-sans text-slate-300 z-30 shadow-xl pointer-events-none">
                        Confidence reflects the completeness and consistency of available evidence, not likelihood of malicious intent.
                      </div>
                    </div>
                  </div>
                  {confidencePct !== null && (
                    <span className="text-xs font-mono font-bold text-cyan-300">
                      {confidencePct}%
                    </span>
                  )}
                </div>

                {/* Progress bar */}
                {confidencePct !== null && (
                  <div className="w-full h-2 bg-slate-800 rounded-full overflow-hidden">
                    <div
                      className="h-full bg-gradient-to-r from-cyan-500 to-blue-500 rounded-full transition-all"
                      style={{ width: `${confidencePct}%` }}
                    />
                  </div>
                )}
                <span className="text-[10px] font-mono text-slate-500 block">
                  Completeness of observed multi-vector telemetry
                </span>
              </div>

              {/* Possible Risk Categories */}
              <div className="bg-slate-900/70 p-3 rounded-lg border border-slate-800 space-y-1.5">
                <span className="text-[11px] font-mono text-slate-400 font-semibold uppercase block">
                  Applicable Risk Hypotheses
                </span>
                {brief.possible_risk_categories && brief.possible_risk_categories.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {brief.possible_risk_categories.map((item, idx) => {
                      const catName = typeof item === 'string' ? item : item.category;
                      return (
                        <span
                          key={idx}
                          className="px-2 py-0.5 rounded bg-slate-850 border border-slate-750 text-cyan-300 font-mono text-[10px]"
                        >
                          {catName?.replace(/_/g, ' ')}
                        </span>
                      );
                    })}
                  </div>
                ) : (
                  <span className="text-[10px] font-mono text-slate-500">
                    Standard behavioral anomaly classification
                  </span>
                )}
              </div>
            </div>
          </div>

          {/* RAG Section: How Playbooks Inform This Investigation */}
          {brief.retrieved_knowledge_summary && (
            <div className="bg-cyan-950/20 border border-cyan-900/40 rounded-xl p-4 space-y-2">
              <div className="flex items-center gap-2 text-cyan-300 font-mono text-xs font-bold uppercase tracking-wider">
                <Lightbulb className="w-4 h-4 text-cyan-400" />
                <span>Procedural Playbook Guidance (Not Incident Evidence)</span>
              </div>
              <p className="text-xs text-slate-300 font-sans leading-relaxed">
                {brief.retrieved_knowledge_summary}
              </p>
              <div className="text-[10px] font-mono text-amber-300/80 italic">
                Note: Retrieved RAG documents supply procedural SOC guidance only and do not serve as telemetry proof of user activity.
              </div>
            </div>
          )}

          {/* Security Knowledge Used (RAG Citations) */}
          <div className="space-y-3">
            <div className="flex items-center justify-between border-b border-slate-800 pb-2">
              <div className="flex items-center gap-2">
                <BookOpen className="w-4 h-4 text-cyan-400" />
                <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-200">
                  Procedural Reference Library ({knowledgeSources.length} Playbook Chunk{knowledgeSources.length !== 1 ? 's' : ''})
                </h4>
              </div>
              <span className="text-[10px] font-mono text-slate-500">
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
              <div className="p-4 bg-slate-950/40 border border-slate-800 rounded-lg text-xs font-mono text-slate-500 text-center">
                Investigation executed in evidence-only mode. No external playbook citations matched the query criteria.
              </div>
            )}
          </div>

          {/* Recommended Investigation Steps Checklist (Procedural Guidance) */}
          <InvestigationSteps
            steps={brief.recommended_investigation_steps || []}
            checklistItems={checklistItems}
            loading={checklistLoading}
            togglingStepIndex={togglingStepIndex}
            error={checklistError}
            onToggleStep={onToggleChecklistStep}
            isAnalyst={isAnalyst}
          />

          {/* Targeted Analyst Questions */}
          {analystQuestions.length > 0 && (
            <div className="bg-slate-950/60 border border-slate-850 rounded-xl p-4 space-y-2">
              <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400 font-bold flex items-center gap-1.5">
                <HelpCircle className="w-3.5 h-3.5 text-cyan-400" />
                <span>Analyst Follow-Up Questions</span>
              </span>
              <ul className="space-y-1 pl-4 list-disc text-xs font-sans text-slate-300">
                {analystQuestions.map((q, idx) => (
                  <li key={idx}>{q}</li>
                ))}
              </ul>
            </div>
          )}

          {/* Evidence Gaps & Telemetry Limitations */}
          <EvidenceGaps gaps={brief.evidence_gaps || []} />

          {/* Investigation Technical Details & RAG Metadata (Collapsible) */}
          <InvestigationMetadata
            ragMetadata={ragMetadata}
            geminiModel={investigationData?.gemini_model}
            generatedAt={investigationData?.generated_at}
            evidenceHash={investigationData?.evidence_hash}
            status={status}
            isFallback={isFallback}
          />

          {/* Mandatory AI Advisory Disclaimer */}
          <div className="p-3 bg-slate-950/90 border border-slate-850 rounded-lg text-[11px] text-slate-400 font-sans flex items-start gap-2">
            <Shield className="w-4 h-4 text-slate-500 flex-shrink-0 mt-0.5" />
            <p className="leading-relaxed">
              <span className="font-bold font-mono text-slate-300 uppercase">Advisory Notice:</span>{' '}
              {brief.disclaimer ||
                'AI-generated investigation assistance is advisory. Anomalous behavior does not by itself establish malicious intent. Analysts should verify findings using available evidence.'}
            </p>
          </div>
        </div>
      )}
    </div>
  );
}
