import React, { useState } from 'react';
import { BookOpen, ChevronDown, ChevronUp, ExternalLink, ShieldAlert, Sparkles, Check } from 'lucide-react';
import { getRAGDocument } from '../../services/api';

const CATEGORY_COLORS = {
  removable_media: 'bg-orange-950/80 border-orange-700/60 text-orange-300',
  data_exfiltration: 'bg-red-950/80 border-red-700/60 text-red-300',
  email_security: 'bg-amber-950/80 border-amber-700/60 text-amber-300',
  account_compromise: 'bg-purple-950/80 border-purple-700/60 text-purple-300',
  incident_response: 'bg-blue-950/80 border-blue-700/60 text-blue-300',
  insider_threat: 'bg-rose-950/80 border-rose-700/60 text-rose-300',
  web_activity: 'bg-emerald-950/80 border-emerald-700/60 text-emerald-300',
  soc_playbooks: 'bg-cyan-950/80 border-cyan-700/60 text-cyan-300',
  policies: 'bg-slate-900 border-slate-700 text-slate-300',
  general: 'bg-slate-900 border-slate-700 text-slate-400',
};

export default function KnowledgeSourceCard({
  documentId,
  title,
  category = 'soc_playbooks',
  section,
  chunkIndex = 0,
  similarityScore,
  content,
}) {
  const [expanded, setExpanded] = useState(false);
  const [fetchedContent, setFetchedContent] = useState(content || null);
  const [loadingContent, setLoadingContent] = useState(false);
  const [fetchError, setFetchError] = useState(null);

  const categoryClass =
    CATEGORY_COLORS[category?.toLowerCase()] || CATEGORY_COLORS.soc_playbooks;

  const handleToggleExpand = async () => {
    if (!expanded && !fetchedContent && documentId) {
      try {
        setLoadingContent(true);
        setFetchError(null);
        const doc = await getRAGDocument(documentId);
        // If document has chunks, pick the relevant chunk or fallback to snippet
        if (doc && doc.chunks && doc.chunks[chunkIndex]) {
          setFetchedContent(doc.chunks[chunkIndex].text);
        } else if (doc && doc.extracted_text) {
          setFetchedContent(doc.extracted_text.slice(0, 1500) + '...');
        } else {
          setFetchedContent('No additional textual content available in knowledge repository.');
        }
      } catch (err) {
        setFetchError('Could not retrieve full document text from knowledge store.');
      } finally {
        setLoadingContent(false);
      }
    }
    setExpanded(!expanded);
  };

  const scorePct =
    similarityScore !== undefined && similarityScore !== null
      ? `${Math.round(similarityScore * 100)}%`
      : null;

  return (
    <div className="bg-[#0b101d] border border-cyan-900/40 hover:border-cyan-700/70 rounded-lg p-4 transition-all shadow-md group">
      {/* Epistemological Label */}
      <div className="flex items-center justify-between gap-2 pb-2 mb-2 border-b border-slate-800/80">
        <div className="flex items-center gap-1.5 text-[10px] font-mono text-cyan-400 uppercase tracking-wider font-semibold">
          <BookOpen className="w-3.5 h-3.5 text-cyan-400" />
          <span>Security Knowledge Used</span>
        </div>
        <span className="text-[10px] font-mono text-slate-400 italic bg-slate-900 px-2 py-0.5 rounded border border-slate-800">
          Procedural guidance, not evidence
        </span>
      </div>

      {/* Title & Category Bar */}
      <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2">
        <div className="space-y-1">
          <h4 className="text-sm font-semibold font-mono text-slate-100 group-hover:text-cyan-300 transition-colors">
            {title || 'Operational Playbook Reference'}
          </h4>
          {section && (
            <p className="text-xs text-slate-400 font-sans">
              <span className="text-slate-500 font-mono">Section:</span> {section}
            </p>
          )}
        </div>

        <div className="flex items-center gap-2 self-start">
          <span
            className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase tracking-wider border ${categoryClass}`}
          >
            {category?.replace(/_/g, ' ') || 'PLAYBOOK'}
          </span>

          {scorePct && (
            <span
              className="px-2 py-0.5 rounded text-[10px] font-mono font-semibold bg-cyan-950/80 border border-cyan-800 text-cyan-300"
              title="Semantic vector relevance score against observed behavioral deviations"
            >
              Match: {scorePct}
            </span>
          )}
        </div>
      </div>

      {/* Metadata Footnote */}
      <div className="flex items-center justify-between pt-3 mt-2 border-t border-slate-850 text-[11px] font-mono text-slate-500">
        <div className="flex items-center gap-3">
          <span>Doc ID: <span className="text-slate-400">{documentId || 'N/A'}</span></span>
          <span>Chunk #{chunkIndex}</span>
        </div>

        <button
          type="button"
          onClick={handleToggleExpand}
          className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-200 text-xs font-mono transition-colors focus:outline-none"
        >
          <span>{expanded ? 'Hide Knowledge' : 'View Knowledge'}</span>
          {expanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
        </button>
      </div>

      {/* Expandable Knowledge Guidance Content */}
      {expanded && (
        <div className="mt-3 pt-3 border-t border-slate-800 animate-fade-in space-y-2">
          <div className="text-[11px] font-mono text-slate-400 flex items-center justify-between">
            <span className="text-cyan-300 font-semibold uppercase">Standard Operating Procedure Content:</span>
            <span className="text-slate-500 text-[10px]">Source: SentinelAI Knowledge Store</span>
          </div>

          {loadingContent ? (
            <div className="p-3 bg-slate-950 rounded border border-slate-800 text-xs font-mono text-slate-400 animate-pulse">
              Retrieving playbook reference text...
            </div>
          ) : fetchError ? (
            <div className="p-3 bg-red-950/40 rounded border border-red-900/60 text-xs font-mono text-red-300">
              {fetchError}
            </div>
          ) : (
            <div className="p-3 bg-slate-950/80 rounded border border-slate-800 text-xs text-slate-300 font-mono leading-relaxed whitespace-pre-wrap max-h-60 overflow-y-auto">
              {fetchedContent || 'Playbook guidance retrieved from knowledge base.'}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
