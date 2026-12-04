import React from 'react';
import {
  Sparkles,
  ShieldAlert,
  FileText,
  ListChecks,
  AlertCircle,
  Tag,
  Cpu,
  RefreshCw,
} from 'lucide-react';

export default function AIIncidentBriefCard({
  brief,
  source = 'fallback',
  onGenerate,
  onRegenerate,
  generating = false,
  canGenerate = true,
  error = null,
}) {
  if (!brief) {
    return (
      <div className="p-6 rounded-xl border border-dashed border-purple-900/40 bg-purple-950/10 text-center space-y-3">
        <div className="w-12 h-12 mx-auto rounded-xl bg-purple-950/60 border border-purple-800/60 flex items-center justify-center text-purple-400 shadow-lg shadow-purple-900/20">
          <Sparkles className="w-6 h-6" />
        </div>
        <h3 className="text-sm font-semibold text-slate-200">
          AI Threat Reasoning & Incident Brief
        </h3>
        <p className="text-xs text-slate-400 max-w-md mx-auto leading-relaxed font-mono">
          Translate complex Isolation Forest multivariate deviations into an executive narrative with SOC investigation steps.
        </p>
        {error && (
          <div className="max-w-md mx-auto p-3 rounded-lg bg-red-950/40 border border-red-900/60 text-xs text-red-300 font-mono">
            {error}
          </div>
        )}
        {canGenerate ? (
          <button
            type="button"
            onClick={() => onGenerate?.()}
            disabled={generating}
            className="inline-flex items-center gap-2 px-4 py-2 bg-gradient-to-r from-purple-600 to-indigo-600 hover:from-purple-500 hover:to-indigo-500 text-white text-xs font-semibold rounded-lg shadow-lg shadow-purple-600/25 transition-all disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer"
          >
            {generating ? (
              <>
                <div className="w-3.5 h-3.5 border-2 border-white/20 border-t-white rounded-full animate-spin" />
                <span>Synthesizing Evidence...</span>
              </>
            ) : (
              <>
                <Sparkles className="w-4 h-4" />
                <span>Generate AI Incident Brief</span>
              </>
            )}
          </button>
        ) : (
          <div className="inline-block px-3 py-1.5 rounded bg-slate-900/80 border border-slate-800 text-xs font-mono text-slate-400">
            Analyst or Admin permissions required to generate AI briefs.
          </div>
        )}
      </div>
    );
  }

  // Source badges
  const sourceLabels = {
    gemini: { label: 'Gemini AI Analysis', bg: 'bg-purple-950/80 text-purple-300 border-purple-800' },
    fallback: { label: 'Local Fallback Engine', bg: 'bg-amber-950/80 text-amber-300 border-amber-800' },
    cached: { label: 'Cached Investigation Brief', bg: 'bg-cyan-950/80 text-cyan-300 border-cyan-800' },
  };
  const sourceConfig = sourceLabels[source] || sourceLabels.fallback;

  return (
    <div className="rounded-xl border border-purple-900/40 bg-gradient-to-b from-[#0e1222] to-[#0a0d18] p-5 lg:p-6 shadow-xl space-y-5">
      {/* Header with Source & Confidence */}
      <div className="flex flex-wrap items-center justify-between gap-2 pb-4 border-b border-slate-800/80">
        <div className="flex items-center gap-2.5">
          <div className="p-1.5 rounded-md bg-purple-950/80 border border-purple-800 text-purple-300">
            <Sparkles className="w-4 h-4" />
          </div>
          <div>
            <h3 className="text-sm font-bold text-slate-100 font-mono tracking-wide">
              AI Incident Brief
            </h3>
            <span className="text-[10px] text-slate-400 font-mono">
              AI-Generated Investigation Aid (Secondary Reasoning)
            </span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Source Tag */}
          <span
            className={`px-2.5 py-0.5 rounded text-[10px] font-mono font-semibold border ${sourceConfig.bg}`}
          >
            {sourceConfig.label}
          </span>

          {/* Confidence Tag */}
          <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-800 text-slate-300 border border-slate-700">
            Confidence: <span className="text-cyan-300 font-bold uppercase">{brief.confidence || 'Medium'}</span>
          </span>

          {canGenerate && (onRegenerate || onGenerate) && (
            <button
              type="button"
              onClick={() => (onRegenerate ? onRegenerate() : onGenerate?.(true))}
              disabled={generating}
              className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md bg-purple-950/70 hover:bg-purple-900/80 text-purple-200 border border-purple-700/70 text-[11px] font-mono font-semibold transition-colors disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer"
            >
              <RefreshCw className={`w-3 h-3 ${generating ? 'animate-spin' : ''}`} />
              <span>{generating ? 'Regenerating...' : 'Regenerate AI Brief'}</span>
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-red-950/40 border border-red-900/60 text-xs text-red-300 font-mono flex items-center gap-2">
          <AlertCircle className="w-4 h-4 text-red-400 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Incident Summary */}
      <div>
        <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5 font-mono">
          <FileText className="w-3.5 h-3.5 text-purple-400" />
          <span>Incident Summary</span>
        </div>
        <p className="text-xs text-slate-300 leading-relaxed bg-slate-900/60 p-3 rounded-lg border border-slate-800/80">
          {brief.incident_summary}
        </p>
      </div>

      {/* Risk Explanation */}
      <div>
        <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5 font-mono">
          <ShieldAlert className="w-3.5 h-3.5 text-red-400" />
          <span>Operational Risk Analysis</span>
        </div>
        <p className="text-xs text-slate-300 leading-relaxed bg-slate-900/60 p-3 rounded-lg border border-slate-800/80">
          {brief.risk_explanation}
        </p>
      </div>

      {/* Two Column Grid: Key Indicators & Categories */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Key Indicators */}
        <div className="bg-slate-900/60 p-3.5 rounded-lg border border-slate-800/80">
          <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-300 uppercase tracking-wider mb-2 font-mono">
            <AlertCircle className="w-3.5 h-3.5 text-amber-400" />
            <span>Key Behavioral Indicators</span>
          </div>
          <ul className="space-y-1.5 text-xs text-slate-300">
            {brief.key_indicators?.map((indicator, idx) => (
              <li key={idx} className="flex items-start gap-2">
                <span className="text-cyan-400 mt-0.5">•</span>
                <span className="font-mono text-[11px] leading-relaxed">{indicator}</span>
              </li>
            ))}
          </ul>
        </div>

        {/* Possible Risk Categories & Story */}
        <div className="bg-slate-900/60 p-3.5 rounded-lg border border-slate-800/80 flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-300 uppercase tracking-wider mb-2 font-mono">
              <Tag className="w-3.5 h-3.5 text-cyan-400" />
              <span>Risk Categories</span>
            </div>
            <div className="flex flex-wrap gap-1.5 mb-3">
              {brief.possible_risk_categories?.map((cat, idx) => (
                <span
                  key={idx}
                  className="px-2 py-0.5 rounded text-[10px] font-mono bg-purple-950/60 text-purple-300 border border-purple-800/60 uppercase"
                >
                  #{cat.replace(/_/g, ' ')}
                </span>
              ))}
            </div>
          </div>

          <div>
            <span className="text-[10px] text-slate-400 font-mono block mb-1">Behavioral Context:</span>
            <p className="text-[11px] text-slate-300 italic line-clamp-3">
              "{brief.behavioral_story}"
            </p>
          </div>
        </div>
      </div>

      {/* Recommended Investigation Steps */}
      <div>
        <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-300 uppercase tracking-wider mb-2 font-mono">
          <ListChecks className="w-3.5 h-3.5 text-emerald-400" />
          <span>Recommended SOC Investigation Steps</span>
        </div>
        <div className="bg-slate-900/60 p-3.5 rounded-lg border border-slate-800/80 space-y-2">
          {brief.recommended_investigation_steps?.map((step, idx) => (
            <div key={idx} className="flex items-start gap-2.5 text-xs text-slate-300">
              <span className="w-4 h-4 rounded-full bg-emerald-950 border border-emerald-700 text-emerald-300 text-[10px] flex items-center justify-center font-bold shrink-0 mt-0.5">
                {idx + 1}
              </span>
              <span className="leading-relaxed">{step}</span>
            </div>
          ))}
        </div>
      </div>

      {/* Mandatory Disclaimer */}
      <div className="p-3 rounded-lg bg-slate-950/60 border border-slate-800 text-[11px] text-slate-400 font-mono flex items-center gap-2">
        <Cpu className="w-4 h-4 text-slate-500 shrink-0" />
        <span>
          <strong className="text-slate-300">Advisory:</strong> {brief.disclaimer}
        </span>
      </div>
    </div>
  );
}
