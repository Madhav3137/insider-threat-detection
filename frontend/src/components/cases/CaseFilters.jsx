import React from 'react';
import { Search, RotateCcw, Filter } from 'lucide-react';

export default function CaseFilters({
  search,
  setSearch,
  status,
  setStatus,
  severity,
  setSeverity,
  priority,
  setPriority,
  source,
  setSource,
  onReset,
  onSearchSubmit,
}) {
  return (
    <div className="p-4 rounded-lg bg-slate-900/80 border border-slate-800 space-y-3">
      <div className="flex items-center justify-between gap-2 border-b border-slate-800/80 pb-2">
        <div className="flex items-center gap-2 text-xs font-mono font-bold text-slate-300 uppercase tracking-wider">
          <Filter className="w-3.5 h-3.5 text-cyan-400" />
          <span>Case Triage & Filters</span>
        </div>
        <button
          type="button"
          onClick={onReset}
          className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-mono font-medium rounded bg-slate-800 hover:bg-slate-700 text-slate-400 hover:text-slate-200 border border-slate-700 transition-colors"
        >
          <RotateCcw className="w-3 h-3" />
          <span>Reset Filters</span>
        </button>
      </div>

      <form onSubmit={onSearchSubmit} className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
        {/* Search Input */}
        <div className="relative">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search Case ID or Title..."
            className="w-full bg-slate-950/80 border border-slate-700/80 rounded-lg pl-9 pr-3 py-2 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 font-mono transition-colors"
          />
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
        </div>

        {/* Status Filter */}
        <div>
          <select
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            className="w-full bg-slate-950/80 border border-slate-700/80 rounded-lg px-3 py-2 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500 transition-colors"
          >
            <option value="">Status: ALL</option>
            <option value="OPEN">Status: OPEN</option>
            <option value="INVESTIGATING">Status: INVESTIGATING</option>
            <option value="RESOLVED">Status: RESOLVED</option>
            <option value="CLOSED">Status: CLOSED</option>
          </select>
        </div>

        {/* Severity Filter */}
        <div>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="w-full bg-slate-950/80 border border-slate-700/80 rounded-lg px-3 py-2 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500 transition-colors"
          >
            <option value="">Severity: ALL</option>
            <option value="CRITICAL">Severity: CRITICAL</option>
            <option value="HIGH">Severity: HIGH</option>
            <option value="MEDIUM">Severity: MEDIUM</option>
            <option value="LOW">Severity: LOW</option>
          </select>
        </div>

        {/* Priority Filter */}
        <div>
          <select
            value={priority}
            onChange={(e) => setPriority(e.target.value)}
            className="w-full bg-slate-950/80 border border-slate-700/80 rounded-lg px-3 py-2 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500 transition-colors"
          >
            <option value="">Priority: ALL</option>
            <option value="CRITICAL">Priority: CRITICAL</option>
            <option value="HIGH">Priority: HIGH</option>
            <option value="MEDIUM">Priority: MEDIUM</option>
            <option value="LOW">Priority: LOW</option>
          </select>
        </div>

        {/* Telemetry Source Filter */}
        <div>
          <select
            value={source}
            onChange={(e) => setSource(e.target.value)}
            className="w-full bg-slate-950/80 border border-slate-700/80 rounded-lg px-3 py-2 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500 transition-colors"
          >
            <option value="">Source: ALL</option>
            <option value="CERT">Source: REAL CERT DATA</option>
            <option value="MANUAL">Source: MANUAL / UNVERIFIED</option>
            <option value="SIMULATOR">Source: SIMULATED</option>
            <option value="MIXED">Source: MIXED</option>
          </select>
        </div>
      </form>
    </div>
  );
}
