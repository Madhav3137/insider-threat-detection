import React, { useState } from 'react';
import { BookOpen, ChevronDown, ChevronUp } from 'lucide-react';
import { getRAGDocument } from '../../services/api';
import { Badge } from '../ui/Badge';

const CATEGORY_VARIANTS = {
  removable_media: 'high',
  data_exfiltration: 'critical',
  email_security: 'medium',
  account_compromise: 'high',
  incident_response: 'info',
  insider_threat: 'critical',
  web_activity: 'low',
  soc_playbooks: 'teal',
  policies: 'neutral',
  general: 'neutral',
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

  const badgeVariant =
    CATEGORY_VARIANTS[category?.toLowerCase()] || CATEGORY_VARIANTS.soc_playbooks;

  const handleToggleExpand = async () => {
    if (!expanded && !fetchedContent && documentId) {
      try {
        setLoadingContent(true);
        setFetchError(null);
        const doc = await getRAGDocument(documentId);
        if (doc && doc.chunks && doc.chunks[chunkIndex]) {
          setFetchedContent(doc.chunks[chunkIndex].text);
        } else if (doc && doc.extracted_text) {
          setFetchedContent(doc.extracted_text.slice(0, 1500) + '...');
        } else {
          setFetchedContent('No additional textual content available in knowledge repository.');
        }
      } catch {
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
    <div className="rounded-[var(--radius-lg)] border border-border-subtle bg-surface-secondary p-4 hover:border-border-strong transition-colors group">
      <div className="flex flex-wrap items-center justify-between gap-2 pb-2 mb-2 border-b border-border-subtle">
        <div className="flex items-center gap-1.5 text-[10px] font-mono font-semibold uppercase tracking-wider text-accent">
          <BookOpen className="h-3.5 w-3.5" />
          <span>Security Knowledge Used</span>
        </div>
        <span className="rounded-[var(--radius-sm)] border border-border-subtle bg-surface px-2 py-0.5 text-[10px] text-fg-muted italic">
          Procedural guidance, not evidence
        </span>
      </div>

      <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2">
        <div className="space-y-1 min-w-0">
          <h4 className="text-sm font-semibold text-fg-primary group-hover:text-accent transition-colors">
            {title || 'Operational Playbook Reference'}
          </h4>
          {section && (
            <p className="text-xs text-fg-secondary">
              <span className="font-mono text-fg-muted">Section:</span> {section}
            </p>
          )}
        </div>

        <div className="flex items-center gap-1.5 self-start shrink-0">
          <Badge variant={badgeVariant} mono size="sm">
            {category?.replace(/_/g, ' ') || 'PLAYBOOK'}
          </Badge>

          {scorePct && (
            <Badge
              variant="teal"
              mono
              size="sm"
              title="Semantic vector relevance score against observed behavioral deviations"
            >
              Match: {scorePct}
            </Badge>
          )}
        </div>
      </div>

      <div className="flex items-center justify-between pt-3 mt-3 border-t border-border-subtle font-mono text-[11px] text-fg-muted">
        <div className="flex items-center gap-3">
          <span>
            Doc ID: <span className="text-fg-secondary">{documentId || 'N/A'}</span>
          </span>
          <span>Chunk #{chunkIndex}</span>
        </div>

        <button
          type="button"
          onClick={handleToggleExpand}
          className="inline-flex items-center gap-1 text-xs font-medium text-accent hover:underline focus:outline-none"
        >
          <span>{expanded ? 'Hide Knowledge' : 'View Knowledge'}</span>
          {expanded ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
        </button>
      </div>

      {expanded && (
        <div className="mt-3 pt-3 border-t border-border-subtle space-y-2">
          <div className="flex items-center justify-between text-[11px]">
            <span className="font-semibold uppercase text-accent">
              Standard Operating Procedure Content:
            </span>
            <span className="text-fg-muted text-[10px]">
              Source: SentinelAI Knowledge Store
            </span>
          </div>

          {loadingContent ? (
            <div className="rounded-[var(--radius-md)] border border-border-subtle bg-app p-3 font-mono text-xs text-fg-muted animate-pulse">
              Retrieving playbook reference text...
            </div>
          ) : fetchError ? (
            <div className="rounded-[var(--radius-md)] border border-[var(--status-critical-border)] bg-[var(--status-critical-bg)] p-3 font-mono text-xs text-[var(--status-critical)]">
              {fetchError}
            </div>
          ) : (
            <div className="rounded-[var(--radius-md)] border border-border-subtle bg-app p-3 font-mono text-xs text-fg-secondary leading-relaxed whitespace-pre-wrap max-h-60 overflow-y-auto">
              {fetchedContent || 'Playbook guidance retrieved from knowledge base.'}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
