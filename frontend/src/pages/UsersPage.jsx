import React, { useState, useEffect, useCallback } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Search,
  ArrowRight,
  ShieldCheck,
  UserCog,
  Users as UsersIcon,
  CheckCircle2,
  RefreshCw,
  Filter,
  SlidersHorizontal,
  Zap,
  FileSpreadsheet,
} from 'lucide-react';
import {
  getUserAnalyticsList,
  getUsers,
  updateUserRole,
  updateUserStatus,
} from '../services/api';
import { useAuth } from '../context/useAuth';
import SeverityBadge from '../components/common/SeverityBadge';
import AnomalyScoreGauge from '../components/common/AnomalyScoreGauge';
import ErrorAlert from '../components/common/ErrorAlert';
import { LoadingSpinner } from '../components/common/LoadingSkeleton';

function RiskLevelBadge({ level }) {
  const styles = {
    CRITICAL: 'bg-rose-950/80 text-rose-300 border-rose-700/60',
    HIGH: 'bg-amber-950/80 text-amber-300 border-amber-700/60',
    MEDIUM: 'bg-yellow-950/80 text-yellow-300 border-yellow-700/60',
    LOW: 'bg-emerald-950/80 text-emerald-300 border-emerald-700/60',
  };
  const activeStyle = styles[level] || styles.LOW;

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-mono font-bold border ${activeStyle}`}
    >
      <span className="w-1.5 h-1.5 rounded-full bg-current" />
      {level}
    </span>
  );
}

function SourceBadge({ source }) {
  if (source === 'SIMULATED') {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-purple-950/70 text-purple-300 border border-purple-800">
        <Zap className="w-2.5 h-2.5 text-purple-400" />
        SIMULATED
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-cyan-950/70 text-cyan-300 border border-cyan-800">
      <FileSpreadsheet className="w-2.5 h-2.5 text-cyan-400" />
      CERT
    </span>
  );
}

export default function UsersPage() {
  const navigate = useNavigate();
  const { isAdmin, user: currentUser } = useAuth();

  // Tab: 'monitored' (CERT employees) or 'system_users' (RBAC administration)
  const [activeTab, setActiveTab] = useState(isAdmin ? 'monitored' : 'monitored');

  // Monitored Employees Analytics State
  const [analyticsUsers, setAnalyticsUsers] = useState([]);
  const [totalAnalytics, setTotalAnalytics] = useState(0);
  const [page, setPage] = useState(1);
  const [pageSize] = useState(25);
  const [searchTerm, setSearchTerm] = useState('');
  const [riskFilter, setRiskFilter] = useState('ALL');
  const [sourceFilter, setSourceFilter] = useState('CERT'); // Default CERT as required
  const [sortBy, setSortBy] = useState('risk_score');
  const [sortOrder, setSortOrder] = useState('desc');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // System Users State (Admin only)
  const [systemUsers, setSystemUsers] = useState([]);
  const [systemLoading, setSystemLoading] = useState(false);
  const [adminActionMsg, setAdminActionMsg] = useState(null);
  const [actionError, setActionError] = useState(null);

  const fetchAnalytics = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);
      const params = {
        page,
        limit: pageSize,
        search: searchTerm.trim() || undefined,
        risk_level: riskFilter !== 'ALL' ? riskFilter : undefined,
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
      setSystemUsers(res.items || []);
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
    <div className="space-y-6 pb-12">
      {/* Page Header & Tabs */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl sm:text-2xl font-black text-slate-100 font-mono tracking-tight flex items-center gap-2">
            <span>Identity & Access Directory</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1 font-mono">
            Longitudinal workforce behavioral analytics, empirical baselines, and SOC access governance
          </p>
        </div>

        {/* Navigation Tabs */}
        <div className="flex items-center gap-2 p-1 bg-slate-900 border border-slate-800 rounded-xl">
          <button
            onClick={() => setActiveTab('monitored')}
            className={`flex items-center gap-2 px-3.5 py-1.5 rounded-lg text-xs font-mono font-medium transition-colors ${
              activeTab === 'monitored'
                ? 'bg-cyan-600/30 text-cyan-300 border border-cyan-500/40 shadow-sm'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <UsersIcon className="w-3.5 h-3.5" />
            <span>Workforce Behavioral Analytics ({totalAnalytics})</span>
          </button>

          {isAdmin && (
            <button
              onClick={() => setActiveTab('system_users')}
              className={`flex items-center gap-2 px-3.5 py-1.5 rounded-lg text-xs font-mono font-medium transition-colors ${
                activeTab === 'system_users'
                  ? 'bg-purple-600/30 text-purple-300 border border-purple-500/40 shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <UserCog className="w-3.5 h-3.5" />
              <span>Operator Accounts ({systemUsers.length})</span>
            </button>
          )}
        </div>
      </div>

      {error && <ErrorAlert title="Behavioral Analytics Error" message={error} onRetry={fetchAnalytics} />}
      {actionError && <ErrorAlert title="Administration Error" message={actionError} />}

      {adminActionMsg && (
        <div className="p-3 bg-emerald-500/10 border border-emerald-500/30 rounded-xl flex items-center gap-2 text-xs font-mono text-emerald-400">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{adminActionMsg}</span>
        </div>
      )}

      {/* TAB 1: WORKFORCE BEHAVIORAL ANALYTICS */}
      {activeTab === 'monitored' && (
        <div className="space-y-4">
          {/* Controls Bar */}
          <div className="p-4 rounded-2xl border border-slate-800 bg-[#0d121f] shadow-lg flex flex-col lg:flex-row items-stretch lg:items-center justify-between gap-4">
            {/* Search */}
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
              <input
                type="text"
                placeholder="Search Employee / User ID..."
                value={searchTerm}
                onChange={(e) => {
                  setSearchTerm(e.target.value);
                  setPage(1);
                }}
                className="w-full pl-9 pr-3 py-2 rounded-xl bg-slate-900 border border-slate-800 text-xs text-slate-200 placeholder-slate-500 font-mono focus:outline-none focus:border-cyan-500"
              />
            </div>

            {/* Filter Group */}
            <div className="flex flex-wrap items-center gap-3">
              {/* Source Filter */}
              <div className="flex items-center gap-1.5 p-1 bg-slate-900 border border-slate-800 rounded-xl">
                {['CERT', 'SIMULATED', 'ALL'].map((src) => (
                  <button
                    key={src}
                    onClick={() => {
                      setSourceFilter(src);
                      setPage(1);
                    }}
                    className={`px-3 py-1 rounded-lg text-xs font-mono font-medium transition-colors ${
                      sourceFilter === src
                        ? 'bg-cyan-600/30 text-cyan-300 border border-cyan-500/40 shadow-sm'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {src === 'CERT' ? 'Real CERT' : src === 'SIMULATED' ? 'Simulated' : 'All'}
                  </button>
                ))}
              </div>

              {/* Risk Level Filter */}
              <div className="flex items-center gap-2">
                <Filter className="w-3.5 h-3.5 text-slate-500" />
                <select
                  value={riskFilter}
                  onChange={(e) => {
                    setRiskFilter(e.target.value);
                    setPage(1);
                  }}
                  className="px-3 py-1.5 rounded-xl bg-slate-900 border border-slate-800 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
                >
                  <option value="ALL">All Risk Tiers</option>
                  <option value="CRITICAL">Critical Risk</option>
                  <option value="HIGH">High Risk</option>
                  <option value="MEDIUM">Medium Risk</option>
                  <option value="LOW">Low Risk</option>
                </select>
              </div>

              {/* Sort By Filter */}
              <div className="flex items-center gap-2">
                <SlidersHorizontal className="w-3.5 h-3.5 text-slate-500" />
                <select
                  value={`${sortBy}:${sortOrder}`}
                  onChange={(e) => {
                    const [sb, so] = e.target.value.split(':');
                    setSortBy(sb);
                    setSortOrder(so);
                    setPage(1);
                  }}
                  className="px-3 py-1.5 rounded-xl bg-slate-900 border border-slate-800 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
                >
                  <option value="risk_score:desc">Risk Score (Highest)</option>
                  <option value="risk_score:asc">Risk Score (Lowest)</option>
                  <option value="peak_anomaly_score:desc">Peak Anomaly Score</option>
                  <option value="total_alerts:desc">Total Alert Incidents</option>
                  <option value="last_active_date:desc">Recently Active</option>
                  <option value="user_id:asc">User ID (A-Z)</option>
                </select>
              </div>

              <button
                onClick={fetchAnalytics}
                className="p-2 bg-slate-900 hover:bg-slate-800 border border-slate-800 rounded-xl text-slate-400 hover:text-cyan-400 transition-colors"
                title="Refresh Analytics Table"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
              </button>
            </div>
          </div>

          {/* Table View */}
          <div className="rounded-2xl border border-slate-800 bg-[#0d121f] shadow-lg overflow-hidden">
            {loading && !analyticsUsers.length ? (
              <div className="py-12">
                <LoadingSpinner text="Computing workforce risk rankings & baseline deviations..." size="md" />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead className="bg-slate-900 text-slate-400 uppercase tracking-wider text-[11px] border-b border-slate-800">
                    <tr>
                      <th className="py-3.5 px-4">User Identifier</th>
                      <th className="py-3.5 px-4">Origin Source</th>
                      <th className="py-3.5 px-4">Behavioral Risk Index</th>
                      <th className="py-3.5 px-4">Peak ML Score</th>
                      <th className="py-3.5 px-4">Highest Severity</th>
                      <th className="py-3.5 px-4">Alert Incidents</th>
                      <th className="py-3.5 px-4">Top Deviation Drivers</th>
                      <th className="py-3.5 px-4">Last Activity</th>
                      <th className="py-3.5 px-4 text-right">Investigation</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-850">
                    {analyticsUsers.map((u) => (
                      <tr
                        key={u.user_id}
                        onClick={() => navigate(`/users/${u.user_id}`)}
                        className="hover:bg-slate-850/60 transition-colors cursor-pointer group"
                      >
                        <td className="py-3 px-4 font-bold text-slate-100">
                          <div className="flex items-center gap-1.5">
                            <span className="text-cyan-400">#</span>
                            <span className="group-hover:text-cyan-300 transition-colors">{u.user_id}</span>
                          </div>
                        </td>
                        <td className="py-3 px-4">
                          <SourceBadge source={u.source || (u.is_simulated ? 'SIMULATED' : 'CERT')} />
                        </td>
                        <td className="py-3 px-4">
                          <div className="flex items-center gap-2">
                            <span className="font-black text-slate-100 text-xs w-9">
                              {u.risk_score.toFixed(1)}
                            </span>
                            <RiskLevelBadge level={u.risk_level} />
                          </div>
                        </td>
                        <td className="py-3 px-4">
                          <AnomalyScoreGauge score={u.peak_anomaly_score ?? 0} size="sm" />
                        </td>
                        <td className="py-3 px-4">
                          <SeverityBadge
                            severity={
                              u.highest_severity ||
                              (u.critical_alerts > 0 ? 'CRITICAL' : u.high_alerts > 0 ? 'HIGH' : 'LOW')
                            }
                          />
                        </td>
                        <td className="py-3 px-4">
                          <span className="px-2 py-0.5 rounded bg-slate-800 font-bold text-slate-200">
                            {u.total_alerts} event{u.total_alerts === 1 ? '' : 's'}
                          </span>
                        </td>
                        <td className="py-3 px-4">
                          <div className="flex flex-wrap gap-1 max-w-xs">
                            {u.top_features && u.top_features.length > 0 ? (
                              u.top_features.slice(0, 2).map((tf) => (
                                <span
                                  key={tf}
                                  className="px-1.5 py-0.5 bg-slate-800/90 text-cyan-300 border border-slate-700/80 rounded text-[10px]"
                                >
                                  {tf}
                                </span>
                              ))
                            ) : (
                              <span className="text-slate-500 text-[10px]">—</span>
                            )}
                          </div>
                        </td>
                        <td className="py-3 px-4 text-slate-400">
                          {u.last_active_date || u.last_activity_date || 'N/A'}
                        </td>
                        <td className="py-3 px-4 text-right" onClick={(e) => e.stopPropagation()}>
                          <Link
                            to={`/users/${u.user_id}`}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-cyan-950 text-slate-300 hover:text-cyan-300 border border-slate-700 hover:border-cyan-800 text-xs font-semibold transition-colors"
                          >
                            <span>Profile</span>
                            <ArrowRight className="w-3 h-3" />
                          </Link>
                        </td>
                      </tr>
                    ))}

                    {analyticsUsers.length === 0 && !loading && (
                      <tr>
                        <td colSpan={9} className="py-8 text-center text-slate-500 font-mono">
                          No workforce personnel match the specified filters.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            )}

            {/* Pagination */}
            {totalPages > 1 && (
              <div className="p-4 border-t border-slate-800 bg-slate-900/60 flex items-center justify-between text-xs font-mono text-slate-400">
                <span>
                  Showing page {page} of {totalPages} ({totalAnalytics} total personnel)
                </span>
                <div className="flex items-center gap-2">
                  <button
                    disabled={page <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    className="px-3 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
                  >
                    Previous
                  </button>
                  <button
                    disabled={page >= totalPages}
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    className="px-3 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
                  >
                    Next
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 2: SYSTEM OPERATORS (RBAC ADMIN) */}
      {isAdmin && activeTab === 'system_users' && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-bold text-slate-100 font-mono flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-purple-400" />
                <span>SOC Operator Governance & RBAC</span>
              </h2>
              <p className="text-xs text-slate-400 font-mono mt-0.5">
                Assign administrative and triage privileges across the SentinelAI platform.
              </p>
            </div>
            <button
              onClick={fetchSystemUsers}
              disabled={systemLoading}
              className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-900 hover:bg-slate-800 border border-slate-800 rounded-lg text-xs font-mono text-slate-300 transition-colors"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${systemLoading ? 'animate-spin text-purple-400' : ''}`} />
              <span>Refresh</span>
            </button>
          </div>

          <div className="rounded-2xl border border-slate-800 bg-[#0d121f] shadow-lg overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead className="bg-slate-900 text-slate-400 uppercase tracking-wider text-[11px] border-b border-slate-800">
                  <tr>
                    <th className="py-3.5 px-4">Operator Name</th>
                    <th className="py-3.5 px-4">Workstation Email</th>
                    <th className="py-3.5 px-4">User ID</th>
                    <th className="py-3.5 px-4">Security Role</th>
                    <th className="py-3.5 px-4">Status</th>
                    <th className="py-3.5 px-4">Provisioned</th>
                    <th className="py-3.5 px-4 text-right">Access Controls</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-850">
                  {systemUsers.map((u) => {
                    const isSelf = u.user_id === currentUser?.user_id || u.email === currentUser?.email;
                    return (
                      <tr key={u.user_id} className="hover:bg-slate-850/60 transition-colors">
                        <td className="py-3 px-4 font-bold text-slate-100">
                          <div className="flex items-center gap-2">
                            <span>{u.name}</span>
                            {isSelf && (
                              <span className="text-[10px] bg-cyan-500/10 text-cyan-400 px-1.5 py-0.5 rounded border border-cyan-500/20">
                                You
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="py-3 px-4 text-slate-300 font-mono">{u.email}</td>
                        <td className="py-3 px-4 text-slate-400 font-mono text-[11px]">{u.user_id}</td>
                        <td className="py-3 px-4">
                          <select
                            value={u.role}
                            disabled={isSelf}
                            onChange={(e) => handleRoleChange(u.user_id, e.target.value)}
                            className={`px-2.5 py-1 rounded text-xs font-mono font-semibold border focus:outline-none cursor-pointer disabled:opacity-60 disabled:cursor-not-allowed ${
                              u.role === 'ADMIN'
                                ? 'bg-purple-950/80 text-purple-300 border-purple-800'
                                : u.role === 'ANALYST'
                                ? 'bg-cyan-950/80 text-cyan-300 border-cyan-800'
                                : 'bg-slate-850 text-slate-300 border-slate-700'
                            }`}
                          >
                            <option value="ADMIN">ADMIN</option>
                            <option value="ANALYST">ANALYST</option>
                            <option value="VIEWER">VIEWER</option>
                          </select>
                        </td>
                        <td className="py-3 px-4">
                          <span
                            className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] font-semibold ${
                              u.is_active
                                ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'
                                : 'bg-rose-500/10 text-rose-400 border border-rose-500/20'
                            }`}
                          >
                            <span className={`w-1.5 h-1.5 rounded-full ${u.is_active ? 'bg-emerald-400' : 'bg-rose-400'}`} />
                            {u.is_active ? 'ACTIVE' : 'DEACTIVATED'}
                          </span>
                        </td>
                        <td className="py-3 px-4 text-slate-400 font-mono text-[11px]">
                          {u.created_at ? new Date(u.created_at).toLocaleDateString() : 'N/A'}
                        </td>
                        <td className="py-3 px-4 text-right">
                          <button
                            disabled={isSelf}
                            onClick={() => handleStatusToggle(u.user_id, u.is_active)}
                            className={`px-2.5 py-1 rounded text-xs font-mono border transition-colors disabled:opacity-30 disabled:cursor-not-allowed ${
                              u.is_active
                                ? 'bg-rose-950/40 text-rose-300 border-rose-800 hover:bg-rose-900/60'
                                : 'bg-emerald-950/40 text-emerald-300 border-emerald-800 hover:bg-emerald-900/60'
                            }`}
                          >
                            {u.is_active ? 'Deactivate' : 'Activate'}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
