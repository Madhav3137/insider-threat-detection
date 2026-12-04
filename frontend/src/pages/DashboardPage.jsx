import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import {
  ShieldAlert,
  AlertOctagon,
  Clock,
  XCircle,
  RefreshCw,
  ArrowRight,
  FolderKanban,
} from 'lucide-react';
import { getAlertStats, getAlerts, getCaseStats } from '../services/api';
import { websocketService, ConnectionState } from '../services/websocket';
import StatCard from '../components/dashboard/StatCard';
import AlertTrendChart from '../components/dashboard/AlertTrendChart';
import SeverityDonutChart from '../components/dashboard/SeverityDonutChart';
import AlertTable from '../components/alerts/AlertTable';
import LiveAlertToast from '../components/dashboard/LiveAlertToast';
import LiveActivityFeed from '../components/dashboard/LiveActivityFeed';
import ErrorAlert from '../components/common/ErrorAlert';
import { LoadingSkeleton } from '../components/common/LoadingSkeleton';

export default function DashboardPage() {
  const [stats, setStats] = useState(null);
  const [caseStats, setCaseStats] = useState(null);
  const [topAlerts, setTopAlerts] = useState([]);
  const [liveEvents, setLiveEvents] = useState([]);
  const [activeToast, setActiveToast] = useState(null);
  const [connectionStatus, setConnectionStatus] = useState(ConnectionState.DISCONNECTED);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const loadDashboardData = async () => {
    try {
      setLoading(true);
      setError(null);
      const [statsData, alertsData, casesData] = await Promise.all([
        getAlertStats(),
        getAlerts({ limit: 6 }),
        getCaseStats().catch(() => null),
      ]);
      setStats(statsData);
      setTopAlerts(alertsData.items || []);
      setCaseStats(casesData);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  // 1. Initial REST data load
  useEffect(() => {
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) loadDashboardData();
    });
    return () => {
      cancelled = true;
    };
  }, []);

  // 2. Real-Time WebSocket integration
  useEffect(() => {
    // Monitor connection status
    const unsubStatus = websocketService.onStatusChange((newStatus) => {
      setConnectionStatus(newStatus);
    });

    // Handle incoming real-time events
    const unsubMessages = websocketService.subscribe((msg) => {
      if (!msg) return;

      if (msg.type === 'NEW_ALERT' && msg.alert) {
        const newAlert = msg.alert;

        // A. Trigger Live Alert Toast
        setActiveToast(newAlert);

        // B. Prepend to Live Activity Feed (max 30)
        setLiveEvents((prev) => [newAlert, ...prev.slice(0, 29)]);

        // C. Prepend to Top Alerts Table (max 10)
        setTopAlerts((prev) => {
          const exists = prev.some((a) => a.alert_id === newAlert.alert_id);
          if (exists) return prev;
          return [newAlert, ...prev.slice(0, 9)];
        });

        // D. Increment Live Counters WITHOUT page reload
        setStats((prev) => {
          if (!prev) return prev;
          const severity = (newAlert.severity || '').toUpperCase();
          const isHighOrCrit = severity === 'CRITICAL' || severity === 'HIGH';
          const isSim = Boolean(newAlert.is_simulated || newAlert.source === 'SIMULATOR');
          const isConfirmedAnomaly =
            newAlert.is_anomaly !== false && newAlert.alert_type !== 'INFORMATIONAL_OBSERVATION';

          return {
            ...prev,
            total_alerts: (prev.total_alerts || 0) + 1,
            open_alerts: (prev.open_alerts || 0) + 1,
            high_severity: isHighOrCrit ? (prev.high_severity || 0) + 1 : prev.high_severity || 0,
            medium_severity: severity === 'MEDIUM' ? (prev.medium_severity || 0) + 1 : prev.medium_severity || 0,
            low_severity: severity === 'LOW' ? (prev.low_severity || 0) + 1 : prev.low_severity || 0,
            simulated_alerts: isSim ? (prev.simulated_alerts || 0) + 1 : prev.simulated_alerts || 0,
            cert_anomalies:
              !isSim && isConfirmedAnomaly
                ? ((prev.cert_anomalies ?? prev.cert_alerts ?? 0) + 1)
                : prev.cert_anomalies || 0,
            cert_critical_alerts: (!isSim && severity === 'CRITICAL') ? (prev.cert_critical_alerts || 0) + 1 : prev.cert_critical_alerts || 0,
            cert_high_alerts: (!isSim && severity === 'HIGH') ? (prev.cert_high_alerts || 0) + 1 : prev.cert_high_alerts || 0,
          };
        });
      } else if (msg.type === 'ALERT_STATUS_UPDATED') {
        const { alert_id, new_status } = msg;
        setTopAlerts((prev) =>
          prev.map((a) => (a.alert_id === alert_id ? { ...a, status: new_status } : a))
        );
      }
    });

    // Connect WebSocket using stored auth token
    const token = localStorage.getItem('sentinel_token');
    if (token) {
      websocketService.connect(token);
    }

    return () => {
      unsubStatus();
      unsubMessages();
    };
  }, []);

  return (
    <div className="space-y-6">
      {/* Live Alert Toast popup */}
      <LiveAlertToast
        alert={activeToast}
        onDismiss={() => setActiveToast(null)}
      />

      {/* Page Header with Real-Time Indicator */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-3">
            <h1 className="text-xl sm:text-2xl font-black text-slate-100 font-mono tracking-tight">
              Threat Operations Center
            </h1>

            {/* Connection Status Badge */}
            {connectionStatus === ConnectionState.CONNECTED ? (
              <span className="inline-flex items-center gap-1.5 text-xs font-mono font-bold text-emerald-300 bg-emerald-950/80 border border-emerald-700/80 px-2.5 py-0.5 rounded-full shadow-sm">
                <span className="relative flex h-2 w-2">
                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
                  <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500" />
                </span>
                <span>● LIVE</span>
              </span>
            ) : connectionStatus === ConnectionState.RECONNECTING || connectionStatus === ConnectionState.CONNECTING ? (
              <span className="inline-flex items-center gap-1.5 text-xs font-mono text-amber-300 bg-amber-950/80 border border-amber-700/80 px-2.5 py-0.5 rounded-full">
                <span className="w-2 h-2 rounded-full bg-amber-400 animate-pulse" />
                <span>◌ RECONNECTING</span>
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 text-xs font-mono text-slate-400 bg-slate-900 border border-slate-700 px-2.5 py-0.5 rounded-full">
                <span className="w-2 h-2 rounded-full bg-slate-500" />
                <span>○ DISCONNECTED</span>
              </span>
            )}
          </div>
          <p className="text-xs text-slate-400 mt-1 font-mono">
            Unsupervised Isolation Forest outlier detection across enterprise user-days
          </p>
        </div>

        <button
          onClick={loadDashboardData}
          disabled={loading}
          className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-800/80 hover:bg-slate-700/80 text-slate-300 text-xs font-mono font-medium border border-slate-700 transition-colors cursor-pointer w-fit"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
          <span>Refresh Data</span>
        </button>
      </div>

      {/* Error Alert if request failed */}
      {error && (
        <ErrorAlert
          title="Telemetry Ingestion Error"
          message={error}
          onRetry={loadDashboardData}
        />
      )}

      {/* KPI Stat Cards */}
      {loading && !stats ? (
        <LoadingSkeleton count={5} className="h-24" />
      ) : (
        <>
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3 sm:gap-4">
            <StatCard
              title="Total Anomalies"
              value={stats?.total_alerts}
              subtitle="Flagged user-days"
              icon={ShieldAlert}
              variant="default"
            />
            <StatCard
              title="Open Alerts"
              value={stats?.open_alerts}
              subtitle="Pending triage"
              icon={AlertOctagon}
              variant="critical"
            />
            <StatCard
              title="Investigating"
              value={stats?.investigating_alerts}
              subtitle="Under active review"
              icon={Clock}
              variant="investigating"
            />
            <StatCard
              title="High / Critical"
              value={stats?.high_severity}
              subtitle="Score >= 75.0"
              icon={ShieldAlert}
              variant="high"
            />
            <StatCard
              title="False Positives"
              value={stats?.false_positives}
              subtitle="Dismissed signals"
              icon={XCircle}
              variant="default"
            />
          </div>

          {/* Telemetry Source & Incident Case Segmentation Banner */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {/* Real CERT Telemetry Metrics */}
            <div className="p-4 rounded-xl bg-gradient-to-r from-blue-950/40 to-slate-900/60 border border-blue-900/50 flex items-center justify-between">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className="w-2 h-2 rounded-full bg-blue-400" />
                  <span className="text-xs font-bold font-mono text-blue-200 uppercase tracking-wider">
                    Real CERT Telemetry
                  </span>
                </div>
                <div className="flex items-center gap-4 text-xs font-mono text-slate-300 pt-1">
                  <span>Anomalies: <strong className="text-blue-300 font-bold">{stats?.cert_anomalies ?? stats?.cert_alerts ?? 0}</strong></span>
                  <span>High: <strong className="text-amber-400 font-bold">{stats?.cert_high_alerts ?? 0}</strong></span>
                  <span>Critical: <strong className="text-red-400 font-bold">{stats?.cert_critical_alerts ?? 0}</strong></span>
                </div>
              </div>
              <Link
                to="/ingestion"
                className="px-2.5 py-1 rounded bg-blue-900/50 hover:bg-blue-800/50 border border-blue-700/60 text-blue-300 text-[11px] font-mono font-semibold transition-all shrink-0"
              >
                Ingestion →
              </Link>
            </div>

            {/* Simulation Telemetry Metrics */}
            <div className="p-4 rounded-xl bg-gradient-to-r from-purple-950/40 to-slate-900/60 border border-purple-900/50 flex items-center justify-between">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className="w-2 h-2 rounded-full bg-purple-400" />
                  <span className="text-xs font-bold font-mono text-purple-200 uppercase tracking-wider">
                    Simulation Telemetry
                  </span>
                </div>
                <div className="flex items-center gap-4 text-xs font-mono text-slate-300 pt-1">
                  <span>Synthetic: <strong className="text-purple-300 font-bold">{stats?.simulated_alerts ?? 0}</strong></span>
                  <span className="text-slate-400">Demo Telemetry</span>
                </div>
              </div>
              <Link
                to="/simulator"
                className="px-2.5 py-1 rounded bg-purple-900/50 hover:bg-purple-800/50 border border-purple-700/60 text-purple-300 text-[11px] font-mono font-semibold transition-all shrink-0"
              >
                Simulator →
              </Link>
            </div>

            {/* SOC Incident Cases Metrics */}
            <div className="p-4 rounded-xl bg-gradient-to-r from-cyan-950/40 to-slate-900/60 border border-cyan-900/50 flex items-center justify-between">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <FolderKanban className="w-3.5 h-3.5 text-cyan-400" />
                  <span className="text-xs font-bold font-mono text-cyan-200 uppercase tracking-wider">
                    Incident Cases
                  </span>
                </div>
                <div className="flex items-center gap-4 text-xs font-mono text-slate-300 pt-1">
                  <span>Active: <strong className="text-cyan-300 font-bold">{(caseStats?.open_cases || 0) + (caseStats?.investigating_cases || 0)}</strong></span>
                  <span>Critical: <strong className="text-rose-400 font-bold">{caseStats?.critical_cases || 0}</strong></span>
                  <span>Total: <strong className="text-slate-200 font-bold">{caseStats?.total_cases || 0}</strong></span>
                </div>
              </div>
              <Link
                to="/cases"
                className="px-2.5 py-1 rounded bg-cyan-900/50 hover:bg-cyan-800/50 border border-cyan-700/60 text-cyan-300 text-[11px] font-mono font-semibold transition-all shrink-0"
              >
                Cases →
              </Link>
            </div>
          </div>
        </>
      )}

      {/* Charts Grid: Timeline & Severity */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Anomaly Trend Chart (2 cols) */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#0d121f] shadow-lg">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-bold text-slate-100 font-mono uppercase tracking-wide">
                Anomaly Frequency Timeline
              </h2>
              <p className="text-[11px] text-slate-400 font-mono mt-0.5">
                Daily anomalous observation counts in evaluation interval
              </p>
            </div>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-400 border border-slate-700">
              Chronological
            </span>
          </div>
          <AlertTrendChart data={stats?.alerts_by_date || []} />
        </div>

        {/* Severity Donut Distribution (1 col) */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0d121f] shadow-lg">
          <div className="mb-4">
            <h2 className="text-sm font-bold text-slate-100 font-mono uppercase tracking-wide">
              Risk Tier Distribution
            </h2>
            <p className="text-[11px] text-slate-400 font-mono mt-0.5">
              Severity breakdown based on tree depth isolation
            </p>
          </div>
          <SeverityDonutChart stats={stats} />
        </div>
      </div>

      {/* Real-Time Live Activity Feed */}
      <LiveActivityFeed events={liveEvents} />

      {/* Top Anomalies Table */}
      <div className="p-5 rounded-xl border border-slate-800 bg-[#0d121f] shadow-lg space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-bold text-slate-100 font-mono uppercase tracking-wide">
              Priority Threat Queue
            </h2>
            <p className="text-[11px] text-slate-400 font-mono mt-0.5">
              Highest-scoring behavioral outliers requiring analyst triage
            </p>
          </div>
          <Link
            to="/alerts"
            className="inline-flex items-center gap-1.5 text-xs font-mono text-cyan-400 hover:text-cyan-300 font-semibold transition-colors"
          >
            <span>View All ({stats?.total_alerts || 0})</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        </div>

        <div className="rounded-lg border border-slate-800 overflow-hidden bg-slate-950/40">
          <AlertTable alerts={topAlerts} compact={true} />
        </div>
      </div>
    </div>
  );
}
