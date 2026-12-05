import React, { useState, useEffect, useCallback } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Users as UsersIcon,
  UserCog,
  Search,
  Filter,
  SlidersHorizontal,
  RefreshCw,
  ArrowRight,
  ShieldCheck,
} from 'lucide-react';
import {
  getUserAnalyticsList,
  getUsers,
  updateUserRole,
  updateUserStatus,
} from '../services/api';
import { useAuth } from '../context/useAuth';
import { PageHeader } from '../components/ui/PageHeader';
import { Card, CardBody } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { Input, Select } from '../components/ui/Input';
import { Pagination } from '../components/ui/Pagination';
import { Toast } from '../components/ui/Toast';
import {
  TableContainer,
  Table,
  TableHead,
  TableHeaderCell,
  TableBody,
  TableRow,
  TableCell,
} from '../components/ui/Table';
import SeverityBadge from '../components/common/SeverityBadge';
import AnomalyScoreGauge from '../components/common/AnomalyScoreGauge';
import ErrorAlert from '../components/common/ErrorAlert';
import { LoadingSpinner } from '../components/common/LoadingSkeleton';

function RiskLevelBadge({ level }) {
  const normalized = (level || 'LOW').toUpperCase();
  const variant =
    normalized === 'CRITICAL'
      ? 'critical'
      : normalized === 'HIGH'
      ? 'high'
      : normalized === 'MEDIUM'
      ? 'medium'
      : 'low';
  return (
    <Badge variant={variant} mono size="sm" dot>
      {normalized}
    </Badge>
  );
}

function OriginBadge({ source }) {
  if (source === 'SIMULATED') {
    return (
      <Badge variant="info" mono size="sm">
        SIMULATED
      </Badge>
    );
  }
  return (
    <Badge variant="teal" mono size="sm">
      CERT
    </Badge>
  );
}

export default function UsersPage() {
  const { user: currentUser, isAdmin } = useAuth();
  const navigate = useNavigate();

  const [activeTab, setActiveTab] = useState('monitored');
  const [analyticsUsers, setAnalyticsUsers] = useState([]);
  const [totalAnalytics, setTotalAnalytics] = useState(0);
  const [systemUsers, setSystemUsers] = useState([]);

  const [searchTerm, setSearchTerm] = useState('');
  const [riskFilter, setRiskFilter] = useState('ALL');
  const [sourceFilter, setSourceFilter] = useState('CERT');
  const [sortBy, setSortBy] = useState('risk_score');
  const [sortOrder, setSortOrder] = useState('desc');
  const [page, setPage] = useState(1);
  const [pageSize] = useState(15);

  const [loading, setLoading] = useState(true);
  const [systemLoading, setSystemLoading] = useState(false);
  const [error, setError] = useState(null);
  const [actionError, setActionError] = useState(null);
  const [adminActionMsg, setAdminActionMsg] = useState(null);

  const fetchAnalytics = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);
      const params = {
        page,
        limit: pageSize,
        ...(searchTerm.trim() ? { search: searchTerm.trim() } : {}),
        ...(riskFilter !== 'ALL' ? { risk_level: riskFilter } : {}),
        source: sourceFilter,
        sort_by: sortBy,
        sort_order: sortOrder,
      };
      const res = await getUserAnalyticsList(params);
      setAnalyticsUsers(res.items || []);
      setTotalAnalytics(res.total || 0);
    } catch (err) {
      setError(err.message || 'Failed to load user behavioral analytics.');
    } finally {
      setLoading(false);
    }
  }, [page, pageSize, searchTerm, riskFilter, sourceFilter, sortBy, sortOrder]);

  const fetchSystemUsers = useCallback(async () => {
    if (!isAdmin) return;
    try {
      setSystemLoading(true);
      setActionError(null);
      const res = await getUsers({ limit: 100 });
      setSystemUsers(Array.isArray(res) ? res : res.items || []);
    } catch (err) {
      setActionError(`Failed to fetch system operators: ${err.message}`);
    } finally {
      setSystemLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) fetchAnalytics();
    });
    return () => {
      cancelled = true;
    };
  }, [fetchAnalytics]);

  useEffect(() => {
    if (!isAdmin) return undefined;
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) fetchSystemUsers();
    });
    return () => {
      cancelled = true;
    };
  }, [isAdmin, fetchSystemUsers]);

  const handleRoleChange = async (targetUserId, newRole) => {
    try {
      setActionError(null);
      await updateUserRole(targetUserId, newRole);
      setAdminActionMsg(`User role updated to ${newRole}.`);
      fetchSystemUsers();
      setTimeout(() => setAdminActionMsg(null), 3500);
    } catch (err) {
      setActionError(`Role update failed: ${err.message}`);
    }
  };

  const handleStatusToggle = async (targetUserId, currentStatus) => {
    try {
      setActionError(null);
      const nextStatus = !currentStatus;
      await updateUserStatus(targetUserId, nextStatus);
      setAdminActionMsg(`User account ${nextStatus ? 'activated' : 'deactivated'}.`);
      fetchSystemUsers();
      setTimeout(() => setAdminActionMsg(null), 3500);
    } catch (err) {
      setActionError(`Status change failed: ${err.message}`);
    }
  };

  const totalPages = Math.ceil(totalAnalytics / pageSize) || 1;

  return (
    <div className="space-y-6 pb-8">
      <PageHeader
        title="Identity & Access Directory"
        subtitle="Longitudinal workforce behavioral analytics, empirical baselines, and SOC operator RBAC governance"
        breadcrumbs={[{ label: 'Intelligence', to: '/' }, { label: 'Users & Risk' }]}
        actions={
          <div className="inline-flex items-center gap-1 rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-1">
            <button
              type="button"
              onClick={() => setActiveTab('monitored')}
              className={`inline-flex items-center gap-2 rounded-[var(--radius-sm)] px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                activeTab === 'monitored'
                  ? 'bg-surface text-fg-primary border border-border-subtle shadow-sm'
                  : 'text-fg-secondary hover:text-fg-primary'
              }`}
            >
              <UsersIcon className="h-3.5 w-3.5 text-accent" />
              <span>Workforce Analytics ({totalAnalytics})</span>
            </button>

            {isAdmin && (
              <button
                type="button"
                onClick={() => setActiveTab('system_users')}
                className={`inline-flex items-center gap-2 rounded-[var(--radius-sm)] px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                  activeTab === 'system_users'
                    ? 'bg-surface text-fg-primary border border-border-subtle shadow-sm'
                    : 'text-fg-secondary hover:text-fg-primary'
                }`}
              >
                <UserCog className="h-3.5 w-3.5 text-accent" />
                <span>Operator Accounts ({systemUsers.length})</span>
              </button>
            )}
          </div>
        }
      />

      {error && (
        <ErrorAlert
          title="Behavioral Analytics Error"
          message={error}
          onRetry={fetchAnalytics}
        />
      )}
      {actionError && <ErrorAlert title="Administration Error" message={actionError} />}

      {adminActionMsg && (
        <Toast
          variant="success"
          title="Access Updated"
          message={adminActionMsg}
          onDismiss={() => setAdminActionMsg(null)}
        />
      )}

      {/* TAB 1: WORKFORCE BEHAVIORAL ANALYTICS */}
      {activeTab === 'monitored' && (
        <div className="space-y-4">
          <Card>
            <CardBody>
              <div className="flex flex-col lg:flex-row items-stretch lg:items-center justify-between gap-3">
                <div className="flex-1 min-w-[220px]">
                  <Input
                    icon={Search}
                    mono
                    placeholder="Search Employee / User ID..."
                    value={searchTerm}
                    onChange={(e) => {
                      setSearchTerm(e.target.value);
                      setPage(1);
                    }}
                    aria-label="Search employee ID"
                  />
                </div>

                <div className="flex flex-wrap items-center gap-3">
                  <div className="inline-flex items-center gap-1 rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-1">
                    {['CERT', 'SIMULATED', 'ALL'].map((src) => (
                      <button
                        key={src}
                        type="button"
                        onClick={() => {
                          setSourceFilter(src);
                          setPage(1);
                        }}
                        className={`rounded-[var(--radius-sm)] px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                          sourceFilter === src
                            ? 'bg-surface text-accent border border-border-subtle'
                            : 'text-fg-secondary hover:text-fg-primary'
                        }`}
                      >
                        {src === 'CERT' ? 'Real CERT' : src === 'SIMULATED' ? 'Simulated' : 'All'}
                      </button>
                    ))}
                  </div>

                  <div className="flex items-center gap-2">
                    <Filter className="h-3.5 w-3.5 text-fg-muted shrink-0" />
                    <Select
                      aria-label="Filter by risk level"
                      value={riskFilter}
                      onChange={(e) => {
                        setRiskFilter(e.target.value);
                        setPage(1);
                      }}
                      wrapperClassName="w-40"
                    >
                      <option value="ALL">All Risk Tiers</option>
                      <option value="CRITICAL">Critical Risk</option>
                      <option value="HIGH">High Risk</option>
                      <option value="MEDIUM">Medium Risk</option>
                      <option value="LOW">Low Risk</option>
                    </Select>
                  </div>

                  <div className="flex items-center gap-2">
                    <SlidersHorizontal className="h-3.5 w-3.5 text-fg-muted shrink-0" />
                    <Select
                      aria-label="Sort workforce users"
                      value={`${sortBy}:${sortOrder}`}
                      onChange={(e) => {
                        const [sb, so] = e.target.value.split(':');
                        setSortBy(sb);
                        setSortOrder(so);
                        setPage(1);
                      }}
                      wrapperClassName="w-52"
                    >
                      <option value="risk_score:desc">Risk Score (Highest)</option>
                      <option value="risk_score:asc">Risk Score (Lowest)</option>
                      <option value="peak_anomaly_score:desc">Peak Anomaly Score</option>
                      <option value="total_alerts:desc">Total Alert Incidents</option>
                      <option value="last_active_date:desc">Recently Active</option>
                      <option value="user_id:asc">User ID (A-Z)</option>
                    </Select>
                  </div>

                  <Button
                    type="button"
                    variant="secondary"
                    size="md"
                    icon={RefreshCw}
                    loading={loading}
                    onClick={fetchAnalytics}
                    title="Refresh Analytics Table"
                  >
                    Refresh
                  </Button>
                </div>
              </div>
            </CardBody>
          </Card>

          {loading && !analyticsUsers.length ? (
            <Card>
              <CardBody className="py-12">
                <LoadingSpinner
                  text="Computing workforce risk rankings & baseline deviations..."
                  size="md"
                />
              </CardBody>
            </Card>
          ) : (
            <div className="space-y-4">
              <TableContainer>
                <Table>
                  <TableHead>
                    <tr>
                      <TableHeaderCell>User Identifier</TableHeaderCell>
                      <TableHeaderCell>Origin Source</TableHeaderCell>
                      <TableHeaderCell>Behavioral Risk Index</TableHeaderCell>
                      <TableHeaderCell>Peak ML Score</TableHeaderCell>
                      <TableHeaderCell>Highest Severity</TableHeaderCell>
                      <TableHeaderCell>Alert Incidents</TableHeaderCell>
                      <TableHeaderCell>Top Deviation Drivers</TableHeaderCell>
                      <TableHeaderCell>Last Activity</TableHeaderCell>
                      <TableHeaderCell align="right">Investigation</TableHeaderCell>
                    </tr>
                  </TableHead>
                  <TableBody>
                    {analyticsUsers.map((u) => (
                      <TableRow
                        key={u.user_id}
                        interactive
                        onClick={() => navigate(`/users/${u.user_id}`)}
                        className="group"
                      >
                        <TableCell mono className="font-semibold text-fg-primary whitespace-nowrap">
                          <span className="text-accent mr-1">#</span>
                          <span className="group-hover:text-accent transition-colors">
                            {u.user_id}
                          </span>
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <OriginBadge source={u.source || (u.is_simulated ? 'SIMULATED' : 'CERT')} />
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-xs font-bold text-fg-primary tabular-nums w-10">
                              {u.risk_score.toFixed(1)}
                            </span>
                            <RiskLevelBadge level={u.risk_level} />
                          </div>
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <AnomalyScoreGauge score={u.peak_anomaly_score ?? 0} size="sm" />
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <SeverityBadge
                            severity={
                              u.highest_severity ||
                              (u.critical_alerts > 0
                                ? 'CRITICAL'
                                : u.high_alerts > 0
                                ? 'HIGH'
                                : 'LOW')
                            }
                          />
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <Badge variant="neutral" mono size="sm">
                            {u.total_alerts} event{u.total_alerts === 1 ? '' : 's'}
                          </Badge>
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap gap-1 max-w-xs">
                            {u.top_features && u.top_features.length > 0 ? (
                              u.top_features.slice(0, 2).map((tf) => (
                                <Badge key={tf} variant="teal" mono size="sm">
                                  {tf}
                                </Badge>
                              ))
                            ) : (
                              <span className="text-xs text-fg-muted">—</span>
                            )}
                          </div>
                        </TableCell>
                        <TableCell mono className="text-xs text-fg-secondary whitespace-nowrap tabular-nums">
                          {u.last_active_date || u.last_activity_date || 'N/A'}
                        </TableCell>
                        <TableCell
                          align="right"
                          className="whitespace-nowrap"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <Link
                            to={`/users/${u.user_id}`}
                            className="inline-flex items-center gap-1 rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary px-2.5 py-1 text-xs font-medium text-fg-primary hover:border-border-strong hover:bg-surface-elevated transition-colors"
                          >
                            <span>Profile</span>
                            <ArrowRight className="h-3 w-3 text-fg-muted" />
                          </Link>
                        </TableCell>
                      </TableRow>
                    ))}

                    {analyticsUsers.length === 0 && !loading && (
                      <TableRow>
                        <TableCell colSpan={9} className="py-10 text-center text-xs text-fg-muted">
                          No workforce personnel match the specified filters.
                        </TableCell>
                      </TableRow>
                    )}
                  </TableBody>
                </Table>
              </TableContainer>

              {totalPages > 1 && (
                <Pagination
                  page={page}
                  totalPages={totalPages}
                  totalItems={totalAnalytics}
                  onPageChange={setPage}
                />
              )}
            </div>
          )}
        </div>
      )}

      {/* TAB 2: SYSTEM OPERATORS (RBAC ADMIN) */}
      {isAdmin && activeTab === 'system_users' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="flex items-center gap-2 text-sm font-semibold text-fg-primary">
                <ShieldCheck className="h-4 w-4 text-accent" />
                <span>SOC Operator Governance &amp; RBAC</span>
              </h2>
              <p className="text-xs text-fg-secondary mt-0.5">
                Assign administrative and triage privileges across the SentinelAI platform.
              </p>
            </div>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              icon={RefreshCw}
              loading={systemLoading}
              onClick={fetchSystemUsers}
            >
              Refresh
            </Button>
          </div>

          <TableContainer>
            <Table>
              <TableHead>
                <tr>
                  <TableHeaderCell>Operator Name</TableHeaderCell>
                  <TableHeaderCell>Workstation Email</TableHeaderCell>
                  <TableHeaderCell>User ID</TableHeaderCell>
                  <TableHeaderCell>Security Role</TableHeaderCell>
                  <TableHeaderCell>Status</TableHeaderCell>
                  <TableHeaderCell>Provisioned</TableHeaderCell>
                  <TableHeaderCell align="right">Access Controls</TableHeaderCell>
                </tr>
              </TableHead>
              <TableBody>
                {systemUsers.map((u) => {
                  const isSelf =
                    u.user_id === currentUser?.user_id || u.email === currentUser?.email;
                  return (
                    <TableRow key={u.user_id}>
                      <TableCell className="font-semibold text-fg-primary whitespace-nowrap">
                        <div className="flex items-center gap-2">
                          <span>{u.name}</span>
                          {isSelf && (
                            <Badge variant="teal" size="sm">
                              You
                            </Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell mono className="text-xs text-fg-secondary">
                        {u.email}
                      </TableCell>
                      <TableCell mono className="text-xs text-fg-muted">
                        {u.user_id}
                      </TableCell>
                      <TableCell>
                        <Select
                          aria-label={`Role for ${u.name}`}
                          value={u.role}
                          disabled={isSelf}
                          onChange={(e) => handleRoleChange(u.user_id, e.target.value)}
                          wrapperClassName="w-32"
                        >
                          <option value="ADMIN">ADMIN</option>
                          <option value="ANALYST">ANALYST</option>
                          <option value="VIEWER">VIEWER</option>
                        </Select>
                      </TableCell>
                      <TableCell>
                        <Badge variant={u.is_active ? 'success' : 'error'} mono size="sm" dot>
                          {u.is_active ? 'ACTIVE' : 'DEACTIVATED'}
                        </Badge>
                      </TableCell>
                      <TableCell mono className="text-xs text-fg-secondary tabular-nums">
                        {u.created_at ? new Date(u.created_at).toLocaleDateString() : 'N/A'}
                      </TableCell>
                      <TableCell align="right">
                        <Button
                          type="button"
                          variant={u.is_active ? 'danger' : 'outline'}
                          size="xs"
                          disabled={isSelf}
                          onClick={() => handleStatusToggle(u.user_id, u.is_active)}
                        >
                          {u.is_active ? 'Deactivate' : 'Activate'}
                        </Button>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </TableContainer>
        </div>
      )}
    </div>
  );
}
