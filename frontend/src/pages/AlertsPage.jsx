import React, { useState, useEffect, useCallback } from 'react';
import { Filter, RotateCcw, Search, ShieldAlert, Calendar } from 'lucide-react';
import { getAlerts } from '../services/api';
import { PageHeader } from '../components/ui/PageHeader';
import { Card, CardBody } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Input, Select } from '../components/ui/Input';
import { Badge } from '../components/ui/Badge';
import { Pagination } from '../components/ui/Pagination';
import AlertTable from '../components/alerts/AlertTable';
import { LoadingSkeleton } from '../components/common/LoadingSkeleton';
import ErrorAlert from '../components/common/ErrorAlert';

export function AlertsPage() {
  const [alerts, setAlerts] = useState([]);
  const [total, setTotal] = useState(0);
  const [pages, setPages] = useState(1);
  const [page, setPage] = useState(1);
  const [limit, setLimit] = useState(20);

  // Draft filter inputs vs applied filters
  const [userIdSearch, setUserIdSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [startDate, setStartDate] = useState('');
  const [anomalyFilter, setAnomalyFilter] = useState('');
  const [appliedFilters, setAppliedFilters] = useState({
    user_id: '',
    severity: '',
    status: '',
    start_date: '',
    is_anomaly: '',
  });

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchAlerts = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = {
        page,
        limit,
        ...(appliedFilters.user_id ? { user_id: appliedFilters.user_id } : {}),
        ...(appliedFilters.severity ? { severity: appliedFilters.severity } : {}),
        ...(appliedFilters.status ? { status: appliedFilters.status } : {}),
        ...(appliedFilters.start_date ? { start_date: appliedFilters.start_date } : {}),
        ...(appliedFilters.is_anomaly !== ''
          ? { is_anomaly: appliedFilters.is_anomaly === 'true' }
          : {}),
      };
      const data = await getAlerts(params);
      setAlerts(data.items || []);
      setTotal(data.total || 0);
      setPages(data.pages || 1);
    } catch (err) {
      setError(err.message || 'Failed to load anomaly alerts.');
    } finally {
      setLoading(false);
    }
  }, [page, limit, appliedFilters]);

  useEffect(() => {
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) fetchAlerts();
    });
    return () => {
      cancelled = true;
    };
  }, [fetchAlerts]);

  const handleApplyFilters = (e) => {
    e.preventDefault();
    setPage(1);
    setAppliedFilters({
      user_id: userIdSearch.trim(),
      severity,
      status,
      start_date: startDate,
      is_anomaly: anomalyFilter,
    });
  };

  const handleResetFilters = () => {
    setUserIdSearch('');
    setSeverity('');
    setStatus('');
    setStartDate('');
    setAnomalyFilter('');
    setPage(1);
    setAppliedFilters({
      user_id: '',
      severity: '',
      status: '',
      start_date: '',
      is_anomaly: '',
    });
  };

  const hasActiveFilters =
    Boolean(appliedFilters.user_id) ||
    Boolean(appliedFilters.severity) ||
    Boolean(appliedFilters.status) ||
    Boolean(appliedFilters.start_date) ||
    appliedFilters.is_anomaly !== '';

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Alerts"
        subtitle="Triage behavioral anomaly detections and informational risk observations across monitored employees"
        breadcrumbs={[{ label: 'Operations', to: '/' }, { label: 'Alerts' }]}
        badge={
          <Badge variant="neutral" mono size="sm">
            <ShieldAlert className="h-3 w-3 text-accent" />
            {total.toLocaleString()} Records
          </Badge>
        }
        actions={
          <div className="flex items-center gap-2">
            <span className="text-xs text-fg-muted">Rows:</span>
            <Select
              aria-label="Rows per page"
              value={limit}
              onChange={(e) => {
                setLimit(Number(e.target.value));
                setPage(1);
              }}
              wrapperClassName="w-24"
            >
              <option value={10}>10</option>
              <option value={20}>20</option>
              <option value={50}>50</option>
            </Select>
          </div>
        }
      />

      <Card>
        <CardBody>
          <form
            onSubmit={handleApplyFilters}
            className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3 items-end"
          >
            <Input
              label="Employee ID"
              icon={Search}
              mono
              placeholder="e.g. ACM2278"
              value={userIdSearch}
              onChange={(e) => setUserIdSearch(e.target.value)}
            />

            <Select
              label="Severity"
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
            >
              <option value="">All Severities</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </Select>

            <Select
              label="Status"
              value={status}
              onChange={(e) => setStatus(e.target.value)}
            >
              <option value="">All Statuses</option>
              <option value="OPEN">OPEN</option>
              <option value="INVESTIGATING">INVESTIGATING</option>
              <option value="RESOLVED">RESOLVED</option>
              <option value="FALSE_POSITIVE">FALSE POSITIVE</option>
            </Select>

            <Select
              label="Detection Class"
              value={anomalyFilter}
              onChange={(e) => setAnomalyFilter(e.target.value)}
            >
              <option value="">All Detections</option>
              <option value="true">ML Anomalies Only</option>
              <option value="false">Observations Only</option>
            </Select>

            <Input
              label="From Date"
              type="date"
              icon={Calendar}
              value={startDate}
              onChange={(e) => setStartDate(e.target.value)}
            />

            <div className="flex items-center gap-2">
              <Button type="submit" variant="primary" size="md" icon={Filter} className="flex-1">
                Filter
              </Button>
              {hasActiveFilters && (
                <Button
                  type="button"
                  variant="ghost"
                  size="md"
                  icon={RotateCcw}
                  onClick={handleResetFilters}
                  title="Reset Filters"
                >
                  Reset
                </Button>
              )}
            </div>
          </form>
        </CardBody>
      </Card>

      {error && <ErrorAlert message={error} onRetry={fetchAlerts} />}

      {loading ? (
        <LoadingSkeleton count={8} />
      ) : (
        <div className="space-y-4">
          <AlertTable alerts={alerts} />
          <Pagination
            page={page}
            totalPages={pages}
            totalItems={total}
            onPageChange={setPage}
          />
        </div>
      )}
    </div>
  );
}

export default AlertsPage;
