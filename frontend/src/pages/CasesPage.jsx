import React, { useState, useEffect, useCallback } from 'react';
import { Plus, RefreshCw } from 'lucide-react';
import { getCases, getCaseStats } from '../services/api';
import { websocketService } from '../services/websocket';
import { useAuth } from '../context/useAuth';
import { PageHeader } from '../components/ui/PageHeader';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { Pagination } from '../components/ui/Pagination';
import { Toast } from '../components/ui/Toast';
import CaseStats from '../components/cases/CaseStats';
import CaseFilters from '../components/cases/CaseFilters';
import CaseTable from '../components/cases/CaseTable';
import CaseCreateModal from '../components/cases/CaseCreateModal';
import ErrorAlert from '../components/common/ErrorAlert';

export default function CasesPage() {
  const { isAnalyst } = useAuth();

  const [cases, setCases] = useState([]);
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [statsLoading, setStatsLoading] = useState(true);
  const [error, setError] = useState(null);
  const [liveToast, setLiveToast] = useState(null);

  const [search, setSearch] = useState('');
  const [status, setStatus] = useState('');
  const [severity, setSeverity] = useState('');
  const [priority, setPriority] = useState('');
  const [source, setSource] = useState('');

  const [page, setPage] = useState(1);
  const [limit] = useState(15);
  const [total, setTotal] = useState(0);
  const [totalPages, setTotalPages] = useState(1);

  const [showCreateModal, setShowCreateModal] = useState(false);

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

  const fetchCases = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);

      const params = { page, limit };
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

  useEffect(() => {
    const unsub = websocketService.subscribe((msg) => {
      if (msg && msg.type && msg.type.startsWith('CASE_')) {
        fetchStats();
        fetchCases();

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

  return (
    <div className="space-y-6">
      {liveToast && (
        <Toast
          floating
          variant="info"
          title="Case Stream Update"
          message={liveToast}
          onDismiss={() => setLiveToast(null)}
        />
      )}

      <PageHeader
        title="Cases & Incidents"
        subtitle="Investigate, track, assign, and resolve escalated insider threat cases"
        breadcrumbs={[{ label: 'Operations', to: '/' }, { label: 'Cases' }]}
        badge={
          <Badge variant="teal" mono size="sm">
            SOC WORKSPACE
          </Badge>
        }
        actions={
          <div className="flex items-center gap-2.5">
            <Button
              type="button"
              variant="secondary"
              size="md"
              icon={RefreshCw}
              loading={loading}
              onClick={() => {
                fetchStats();
                fetchCases();
              }}
              title="Refresh cases and statistics"
            >
              Refresh
            </Button>

            {isAnalyst && (
              <Button
                type="button"
                variant="primary"
                size="md"
                icon={Plus}
                onClick={() => setShowCreateModal(true)}
              >
                Create Case
              </Button>
            )}
          </div>
        }
      />

      {error && <ErrorAlert message={error} onDismiss={() => setError(null)} />}

      <CaseStats stats={stats} loading={statsLoading} />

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

      <CaseTable
        cases={cases}
        loading={loading}
        hasFilters={hasFilters}
        onResetFilters={handleResetFilters}
      />

      {total > 0 && (
        <Pagination
          page={page}
          totalPages={totalPages}
          totalItems={total}
          onPageChange={setPage}
        />
      )}

      <CaseCreateModal
        isOpen={showCreateModal}
        onClose={() => setShowCreateModal(false)}
        onSuccess={handleCaseCreated}
      />
    </div>
  );
}
