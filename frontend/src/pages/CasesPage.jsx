import React, { useState, useEffect, useCallback } from 'react';
import {
  FolderKanban,
  Plus,
  RefreshCw,
  ChevronLeft,
  ChevronRight,
  Radio,
} from 'lucide-react';
import { getCases, getCaseStats } from '../services/api';
import { websocketService } from '../services/websocket';
import { useAuth } from '../context/useAuth';
import CaseStats from '../components/cases/CaseStats';
import CaseFilters from '../components/cases/CaseFilters';
import CaseTable from '../components/cases/CaseTable';
import CaseCreateModal from '../components/cases/CaseCreateModal';
import ErrorAlert from '../components/common/ErrorAlert';

export default function CasesPage() {
  const { isAnalyst } = useAuth();

  // Data state
  const [cases, setCases] = useState([]);
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [statsLoading, setStatsLoading] = useState(true);
  const [error, setError] = useState(null);
  const [liveToast, setLiveToast] = useState(null);

  // Filter state
  const [search, setSearch] = useState('');
  const [status, setStatus] = useState('');
  const [severity, setSeverity] = useState('');
  const [priority, setPriority] = useState('');
  const [source, setSource] = useState('');

  // Pagination state
  const [page, setPage] = useState(1);
  const [limit] = useState(15);
  const [total, setTotal] = useState(0);
  const [totalPages, setTotalPages] = useState(1);

  // Modal state
  const [showCreateModal, setShowCreateModal] = useState(false);

  // Fetch stats
  const fetchStats = useCallback(async () => {
    try {
      setStatsLoading(true);
      const data = await getCaseStats();
      setStats(data);
    } catch (err) {
      console.warn('Failed to load case statistics:', err);
    } finally {
      setStatsLoading(false);
    }
  }, []);

  // Fetch paginated cases
  const fetchCases = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);

      const params = {
        page,
        limit,
      };
      if (search.trim()) params.search = search.trim();
      if (status) params.status = status;
      if (severity) params.severity = severity;
      if (priority) params.priority = priority;
      if (source) params.source = source;

      const data = await getCases(params);
      const items = data.cases || data.items || [];
      setCases(items);
      setTotal(data.total || 0);
      setTotalPages(data.total_pages || data.pages || 1);
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Failed to load cases.');
    } finally {
      setLoading(false);
    }
  }, [page, limit, search, status, severity, priority, source]);

  // Initial load
  useEffect(() => {
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) fetchStats();
    });
    return () => {
      cancelled = true;
    };
  }, [fetchStats]);

  useEffect(() => {
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) fetchCases();
    });
    return () => {
      cancelled = true;
    };
  }, [fetchCases]);

  // Real-time WebSocket listener
  useEffect(() => {
    const unsub = websocketService.subscribe((msg) => {
      if (msg && msg.type && msg.type.startsWith('CASE_')) {
        // Refresh case stats and current page
        fetchStats();
        fetchCases();

        // Brief notification
        const actionLabel = msg.type.replace('CASE_', '').replace(/_/g, ' ');
        const caseId = msg.case?.case_id || msg.case_id || 'Incident';
        setLiveToast(`Live Update: ${caseId} — ${actionLabel}`);
        setTimeout(() => setLiveToast(null), 4000);
      }
    });

    return () => unsub();
  }, [fetchStats, fetchCases]);

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    setPage(1);
    fetchCases();
  };

  const handleResetFilters = () => {
    setSearch('');
    setStatus('');
    setSeverity('');
    setPriority('');
    setSource('');
    setPage(1);
  };

  const handleCaseCreated = (newCase) => {
    fetchStats();
    fetchCases();
    setLiveToast(`Successfully created incident ${newCase.case_id}.`);
    setTimeout(() => setLiveToast(null), 5000);
  };

  const hasFilters = Boolean(search || status || severity || priority || source);

  const startRange = total === 0 ? 0 : (page - 1) * limit + 1;
  const endRange = Math.min(page * limit, total);

  return (
    <div className="space-y-6 animate-fade-in">
      {/* Live Toast Banner */}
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

      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-xl sm:text-2xl font-black text-slate-100 font-mono tracking-tight flex items-center gap-2.5">
              <FolderKanban className="w-6 h-6 text-cyan-400" />
              <span>Cases & Incidents</span>
            </h1>
            <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-cyan-950/80 border border-cyan-800 text-cyan-300 font-bold">
              SOC WORKSPACE
            </span>
          </div>
          <p className="text-xs text-slate-400 font-mono mt-1">
            Investigate, track and resolve security incidents.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={() => {
              fetchStats();
              fetchCases();
            }}
            disabled={loading}
            className="p-2 rounded-lg bg-slate-900 hover:bg-slate-850 text-slate-400 hover:text-slate-200 border border-slate-800 transition-colors"
            title="Refresh cases and statistics"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          </button>

          {isAnalyst && (
            <button
              type="button"
              onClick={() => setShowCreateModal(true)}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-mono font-bold shadow-lg shadow-cyan-600/20 transition-all cursor-pointer"
            >
              <Plus className="w-4 h-4" />
              <span>Create Case</span>
            </button>
          )}
        </div>
      </div>

      {/* Error Alert */}
      {error && <ErrorAlert message={error} onDismiss={() => setError(null)} />}

      {/* Top KPI Cards */}
      <CaseStats stats={stats} loading={statsLoading} />

      {/* Filter Toolbar */}
      <CaseFilters
        search={search}
        setSearch={setSearch}
        status={status}
        setStatus={setStatus}
        severity={severity}
        setSeverity={setSeverity}
        priority={priority}
        setPriority={setPriority}
        source={source}
        setSource={setSource}
        onReset={handleResetFilters}
        onSearchSubmit={handleSearchSubmit}
      />

      {/* Case Table */}
      <CaseTable
        cases={cases}
        loading={loading}
        hasFilters={hasFilters}
        onResetFilters={handleResetFilters}
      />

      {/* Pagination Footer */}
      {total > 0 && (
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 p-4 rounded-lg bg-slate-900/60 border border-slate-800 text-xs font-mono">
          <div className="text-slate-400">
            Showing <span className="font-bold text-slate-200">{startRange}–{endRange}</span> of{' '}
            <span className="font-bold text-slate-200">{total}</span> cases
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={page <= 1 || loading}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 disabled:opacity-40 disabled:pointer-events-none border border-slate-700 transition-colors"
            >
              <ChevronLeft className="w-3.5 h-3.5" />
              <span>Previous</span>
            </button>

            <span className="px-3 py-1.5 rounded bg-slate-950 border border-slate-800 text-slate-300 font-bold">
              Page {page} of {totalPages}
            </span>

            <button
              type="button"
              disabled={page >= totalPages || loading}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 disabled:opacity-40 disabled:pointer-events-none border border-slate-700 transition-colors"
            >
              <span>Next</span>
              <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      )}

      {/* Create Case Modal */}
      <CaseCreateModal
        isOpen={showCreateModal}
        onClose={() => setShowCreateModal(false)}
        onSuccess={handleCaseCreated}
      />
    </div>
  );
}
