import React, { useState, useEffect, useCallback } from 'react';
import {
  Search,
  RefreshCw,
  ChevronLeft,
  ChevronRight,
} from 'lucide-react';
import { getAlerts } from '../services/api';
import AlertTable from '../components/alerts/AlertTable';
import ErrorAlert from '../components/common/ErrorAlert';
import EmptyState from '../components/common/EmptyState';
import { LoadingSkeleton } from '../components/common/LoadingSkeleton';

export default function AlertsPage() {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Filter and Pagination State
  const [userIdSearch, setUserIdSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [anomalyFilter, setAnomalyFilter] = useState('');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [appliedFilters, setAppliedFilters] = useState({
    userId: '',
    startDate: '',
    endDate: '',
  });
  const [page, setPage] = useState(1);
  const [limit, setLimit] = useState(20);
  const [total, setTotal] = useState(0);
  const [pages, setPages] = useState(1);

  const fetchAlerts = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);

      const params = {
        page,
        limit,
      };
      if (appliedFilters.userId) params.user_id = appliedFilters.userId;
      if (severity) params.severity = severity;
      if (status) params.status = status;
      if (anomalyFilter !== '') params.is_anomaly = anomalyFilter === 'true';
      if (appliedFilters.startDate) params.start_date = appliedFilters.startDate;
      if (appliedFilters.endDate) params.end_date = appliedFilters.endDate;

      const data = await getAlerts(params);
      setAlerts(data.items || []);
      setTotal(data.total || 0);
      setPages(data.pages || 1);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [page, limit, severity, status, anomalyFilter, appliedFilters]);

  useEffect(() => {
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) fetchAlerts();
    });
    return () => {
      cancelled = true;
    };
  }, [fetchAlerts]);

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    setPage(1);
    setAppliedFilters({
      userId: userIdSearch.trim(),
      startDate,
      endDate,
    });
  };

  const handleResetFilters = () => {
    setUserIdSearch('');
    setSeverity('');
    setStatus('');
    setAnomalyFilter('');
    setStartDate('');
    setEndDate('');
    setAppliedFilters({ userId: '', startDate: '', endDate: '' });
    setPage(1);
  };

  return (
    <div className="space-y-5">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl sm:text-2xl font-black text-slate-100 font-mono tracking-tight flex items-center gap-2">
            <span>Anomaly Alert Queue</span>
            <span className="text-xs px-2 py-0.5 rounded bg-cyan-950/80 border border-cyan-800 text-cyan-300 font-mono">
              {total} Total
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1 font-mono">
            Multivariate behavioral anomalies flagged by Primary Isolation Forest
          </p>
        </div>

        <button
          onClick={fetchAlerts}
          disabled={loading}
          className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-800/80 hover:bg-slate-700/80 text-slate-300 text-xs font-mono font-medium border border-slate-700 transition-colors cursor-pointer w-fit"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
          <span>Refresh Queue</span>
        </button>
      </div>

      {/* Filter & Search Bar */}
      <div className="p-4 rounded-xl border border-slate-800 bg-[#0d121f] shadow-md space-y-3">
        <form onSubmit={handleSearchSubmit} className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-7 gap-3">
          {/* User ID Search */}
          <div className="lg:col-span-2 relative">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
            <input
              type="text"
              placeholder="Search User ID (e.g. DLM0051)..."
              value={userIdSearch}
              onChange={(e) => setUserIdSearch(e.target.value)}
              className="w-full pl-9 pr-3 py-1.5 rounded-lg bg-slate-900 border border-slate-750 text-xs text-slate-200 placeholder-slate-500 font-mono focus:outline-none focus:border-cyan-500"
            />
          </div>

          {/* Severity Dropdown */}
          <div>
            <select
              value={severity}
              onChange={(e) => {
                setSeverity(e.target.value);
                setPage(1);
              }}
              className="w-full px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-750 text-xs text-slate-300 font-mono focus:outline-none focus:border-cyan-500"
            >
              <option value="">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>
          </div>

          {/* Status Dropdown */}
          <div>
            <select
              value={status}
              onChange={(e) => {
                setStatus(e.target.value);
                setPage(1);
              }}
              className="w-full px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-750 text-xs text-slate-300 font-mono focus:outline-none focus:border-cyan-500"
            >
              <option value="">All Statuses</option>
              <option value="OPEN">Open</option>
              <option value="INVESTIGATING">Investigating</option>
              <option value="RESOLVED">Resolved</option>
              <option value="FALSE_POSITIVE">False Positive</option>
            </select>
          </div>

          {/* Start Date */}
          <div>
            <input
              type="date"
              value={startDate}
              onChange={(e) => setStartDate(e.target.value)}
              placeholder="Start Date"
              className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-750 text-xs text-slate-300 font-mono focus:outline-none focus:border-cyan-500"
            />
          </div>

          {/* Classification Filter (Anomaly vs Informational Observation) */}
          <div>
            <select
              value={anomalyFilter}
              onChange={(e) => {
                setAnomalyFilter(e.target.value);
                setPage(1);
              }}
              className="w-full px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-750 text-xs text-slate-300 font-mono focus:outline-none focus:border-cyan-500"
            >
              <option value="">All Classifications</option>
              <option value="true">Model Anomalies Only</option>
              <option value="false">Informational Observations Only</option>
            </select>
          </div>

          {/* Search Button */}
          <div className="flex gap-2">
            <button
              type="submit"
              className="flex-1 px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold font-mono transition-colors cursor-pointer"
            >
              Filter
            </button>
            <button
              type="button"
              onClick={handleResetFilters}
              className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-400 text-xs font-mono transition-colors cursor-pointer"
              title="Reset Filters"
            >
              Reset
            </button>
          </div>
        </form>
      </div>

      {/* Error Display */}
      {error && (
        <ErrorAlert
          title="Failed to Load Alerts"
          message={error}
          onRetry={fetchAlerts}
        />
      )}

      {/* Alerts Table Container */}
      <div className="rounded-xl border border-slate-800 bg-[#0d121f] shadow-lg overflow-hidden">
        {loading ? (
          <div className="p-6">
            <LoadingSkeleton count={6} className="h-12" />
          </div>
        ) : alerts.length === 0 ? (
          <EmptyState
            title="No Matching Anomaly Alerts"
            description="Try expanding your filter parameters or resetting user search."
            action={
              <button
                onClick={handleResetFilters}
                className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs font-mono text-cyan-400 cursor-pointer"
              >
                Clear Filters
              </button>
            }
          />
        ) : (
          <AlertTable alerts={alerts} compact={false} />
        )}

        {/* Pagination Footer */}
        {total > 0 && (
          <div className="px-4 py-3 bg-slate-950/60 border-t border-slate-800/80 flex flex-col sm:flex-row items-center justify-between gap-3 text-xs font-mono text-slate-400">
            <div>
              Showing{' '}
              <span className="text-slate-200 font-bold">
                {Math.min(total, (page - 1) * limit + 1)}
              </span>{' '}
              to{' '}
              <span className="text-slate-200 font-bold">
                {Math.min(total, page * limit)}
              </span>{' '}
              of <span className="text-slate-200 font-bold">{total}</span> alerts
            </div>

            <div className="flex items-center gap-2">
              <span className="text-[11px] text-slate-500">Per page:</span>
              <select
                value={limit}
                onChange={(e) => {
                  setLimit(Number(e.target.value));
                  setPage(1);
                }}
                className="px-2 py-1 rounded bg-slate-900 border border-slate-750 text-slate-300 text-xs font-mono"
              >
                <option value={10}>10</option>
                <option value={20}>20</option>
                <option value={50}>50</option>
              </select>

              <div className="flex items-center gap-1 ml-2">
                <button
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  disabled={page <= 1 || loading}
                  className="p-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
                >
                  <ChevronLeft className="w-4 h-4" />
                </button>
                <span className="px-2 text-slate-300 font-semibold">
                  {page} / {pages}
                </span>
                <button
                  onClick={() => setPage((p) => Math.min(pages, p + 1))}
                  disabled={page >= pages || loading}
                  className="p-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
                >
                  <ChevronRight className="w-4 h-4" />
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
