import React, { useState } from 'react';
import { Cpu, ChevronDown, ChevronUp, CheckCircle, XCircle } from 'lucide-react';
import { Badge } from '../ui/Badge';

export default function InvestigationMetadata({
  ragMetadata,
  geminiModel,
  generatedAt,
  evidenceHash,
  status,
  isFallback,
}) {
  const [isOpen, setIsOpen] = useState(false);

  return (
    <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary px-3.5 py-2.5 text-xs">
      <button
        type="button"
        onClick={() => setIsOpen(!isOpen)}
        className="flex w-full items-center justify-between text-fg-secondary hover:text-fg-primary focus:outline-none transition-colors"
      >
        <div className="flex items-center gap-2">
          <Cpu className="h-3.5 w-3.5 text-accent" />
          <span className="text-[11px] font-semibold uppercase tracking-wider">
            Investigation Technical Details &amp; RAG Metadata
          </span>
        </div>

        <div className="flex items-center gap-2 font-mono text-[11px] text-fg-muted">
          <span>{ragMetadata?.enabled ? 'RAG Active' : 'Evidence-Only'}</span>
          {isOpen ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
        </div>
      </button>

      {isOpen && (
        <div className="mt-3 pt-3 border-t border-border-subtle space-y-3 text-[11px]">
          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3">
            <div>
              <span className="text-fg-muted block">AI Engine</span>
              <span className="font-mono font-semibold text-fg-primary">
                {geminiModel || 'Configured Model'}
              </span>
            </div>

            <div>
              <span className="text-fg-muted block">Execution Mode</span>
              <span
                className="font-mono font-semibold"
                style={{ color: isFallback ? 'var(--status-medium)' : 'var(--status-low)' }}
              >
                {isFallback ? 'DETERMINISTIC FALLBACK' : status || 'AI GENERATED'}
              </span>
            </div>

            <div>
              <span className="text-fg-muted block">Generated Timestamp</span>
              <span className="font-mono text-fg-secondary tabular-nums">
                {generatedAt ? new Date(generatedAt).toLocaleString() : 'N/A'}
              </span>
            </div>

            <div>
              <span className="text-fg-muted block">RAG Vector Index</span>
              <span className="flex items-center gap-1 mt-0.5">
                {ragMetadata?.knowledge_base_available ? (
                  <>
                    <CheckCircle className="h-3 w-3 text-[var(--status-low)]" />
                    <span className="font-medium text-[var(--status-low)]">Available</span>
                  </>
                ) : (
                  <>
                    <XCircle className="h-3 w-3 text-[var(--status-medium)]" />
                    <span className="font-medium text-[var(--status-medium)]">Offline / Empty</span>
                  </>
                )}
              </span>
            </div>

            <div>
              <span className="text-fg-muted block">Retrieved Playbook Chunks</span>
              <span className="font-mono font-semibold text-accent tabular-nums">
                {ragMetadata?.retrieved_chunks ?? 0} chunk(s)
              </span>
            </div>

            <div>
              <span className="text-fg-muted block">Retrieval Latency</span>
              <span className="font-mono text-fg-secondary tabular-nums">
                {ragMetadata?.latency_ms !== undefined ? `${ragMetadata.latency_ms} ms` : 'N/A'}
              </span>
            </div>
          </div>

          {ragMetadata?.query && (
            <div className="pt-2 border-t border-border-subtle">
              <span className="text-fg-muted block mb-1">
                Semantic Vector Query (Sanitized)
              </span>
              <div className="rounded-[var(--radius-sm)] border border-border-subtle bg-app p-2 font-mono text-[10px] text-fg-secondary break-words">
                &quot;{ragMetadata.query}&quot;
              </div>
            </div>
          )}

          {ragMetadata?.categories && ragMetadata.categories.length > 0 && (
            <div className="pt-1">
              <span className="text-fg-muted block mb-1.5">Active Target Categories</span>
              <div className="flex flex-wrap gap-1.5">
                {ragMetadata.categories.map((c) => (
                  <Badge key={c} variant="teal" mono size="sm">
                    {c}
                  </Badge>
                ))}
              </div>
            </div>
          )}

          {evidenceHash && (
            <div className="pt-1 font-mono text-[10px] text-fg-muted">
              Evidence Canonical Hash:{' '}
              <span className="text-fg-secondary">{evidenceHash}</span>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
