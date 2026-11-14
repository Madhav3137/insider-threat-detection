import React, { useState } from 'react';
import { Cpu, ChevronDown, ChevronUp, Database, Activity, CheckCircle, XCircle } from 'lucide-react';

export default function InvestigationMetadata({ ragMetadata, geminiModel, generatedAt, evidenceHash, status, isFallback }) {
  const [isOpen, setIsOpen] = useState(false);

  return (
    <div className="bg-[#090d18] border border-slate-800/80 rounded-lg p-3 text-xs font-mono">
      <button
        type="button"
        onClick={() => setIsOpen(!isOpen)}
        className="w-full flex items-center justify-between text-slate-400 hover:text-slate-200 focus:outline-none transition-colors"
      >
        <div className="flex items-center gap-2">
          <Cpu className="w-3.5 h-3.5 text-cyan-400" />
          <span className="font-semibold uppercase tracking-wider text-[11px]">
            Investigation Technical Details & RAG Metadata
          </span>
        </div>

        <div className="flex items-center gap-2 text-[11px] text-slate-500">
          <span>{ragMetadata?.enabled ? 'RAG Active' : 'Evidence-Only'}</span>
          {isOpen ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
        </div>
      </button>

      {isOpen && (
        <div className="mt-3 pt-3 border-t border-slate-800 space-y-2 text-slate-400 text-[11px]">
          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3">
            <div>
              <span className="text-slate-500 block">AI Engine:</span>
              <span className="text-slate-200 font-semibold">{geminiModel || 'gemini-2.5-flash'}</span>
            </div>

            <div>
              <span className="text-slate-500 block">Execution Mode:</span>
              <span className={isFallback ? 'text-amber-400 font-bold' : 'text-emerald-400 font-bold'}>
                {isFallback ? 'DETERMINISTIC FALLBACK' : (status || 'AI GENERATED')}
              </span>
            </div>

            <div>
              <span className="text-slate-500 block">Generated Timestamp:</span>
              <span className="text-slate-300">
                {generatedAt ? new Date(generatedAt).toLocaleString() : 'N/A'}
              </span>
            </div>

            <div>
              <span className="text-slate-500 block">RAG Vector Index:</span>
              <span className="flex items-center gap-1">
                {ragMetadata?.knowledge_base_available ? (
                  <>
                    <CheckCircle className="w-3 h-3 text-emerald-400" />
                    <span className="text-emerald-300">Available</span>
                  </>
                ) : (
                  <>
                    <XCircle className="w-3 h-3 text-amber-400" />
                    <span className="text-amber-300">Offline / Empty</span>
                  </>
                )}
              </span>
            </div>

            <div>
              <span className="text-slate-500 block">Retrieved Playbook Chunks:</span>
              <span className="text-cyan-300 font-bold">{ragMetadata?.retrieved_chunks ?? 0} chunk(s)</span>
            </div>

            <div>
              <span className="text-slate-500 block">Retrieval Latency:</span>
              <span className="text-slate-300">
                {ragMetadata?.latency_ms !== undefined ? `${ragMetadata.latency_ms} ms` : 'N/A'}
              </span>
            </div>
          </div>

          {ragMetadata?.query && (
            <div className="pt-2 border-t border-slate-850">
              <span className="text-slate-500 block mb-0.5">Semantic Vector Query (Sanitized):</span>
              <div className="bg-slate-950 p-2 rounded border border-slate-850 text-slate-300 text-[10px] break-words">
                "{ragMetadata.query}"
              </div>
            </div>
          )}

          {ragMetadata?.categories && ragMetadata.categories.length > 0 && (
            <div className="pt-1">
              <span className="text-slate-500 block mb-1">Active Target Categories:</span>
              <div className="flex flex-wrap gap-1">
                {ragMetadata.categories.map((c) => (
                  <span
                    key={c}
                    className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-cyan-300 text-[10px]"
                  >
                    {c}
                  </span>
                ))}
              </div>
            </div>
          )}

          {evidenceHash && (
            <div className="pt-1 text-[10px] text-slate-500">
              Evidence Canonical Hash: <span className="text-slate-400">{evidenceHash}</span>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
