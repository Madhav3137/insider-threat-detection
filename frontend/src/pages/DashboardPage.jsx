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
  Database,
  Activity,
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
import { PageHeader } from '../components/ui/PageHeader';
import { Card, CardHeader, CardBody } from '../components/ui/Card';
import { Badge } from '../components/ui/Badge';
import { Button } from '../components/ui/Button';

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

  useEffect(() => {
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) loadDashboardData();
    });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    const unsubStatus = websocketService.onStatusChange((newStatus) => {
      setConnectionStatus(newStatus);
    });

    const unsubMessages = websocketService.subscribe((msg) => {
      if (!msg) return;

      if (msg.type === 'NEW_ALERT' && msg.alert) {
        const newAlert = msg.alert;
        setActiveToast(newAlert);
        setLiveEvents((prev) => [newAlert, ...prev.slice(0, 29)]);

        setTopAlerts((prev) => {
          const exists = prev.some((a) => a.alert_id === newAlert.alert_id);
          if (exists) return prev;
          return [newAlert, ...prev.slice(0, 9)];
        });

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

    const token = localStorage.getItem('sentinel_token');
    if (token) {
      websocketService.connect(token);
    }

    return () => {
      unsubStatus();
      unsubMessages();
    };
  }, []);

  const connectionBadge =
    connectionStatus === ConnectionState.CONNECTED ? (
      <Badge variant="success" size="sm" dot mono>
        LIVE
      </Badge>
    ) : connectionStatus === ConnectionState.RECONNECTING ||
      connectionStatus === ConnectionState.CONNECTING ? (
      <Badge variant="warning" size="sm" dot mono>
        RECONNECTING
      </Badge>
    ) : (
      <Badge variant="neutral" size="sm" dot mono>
        DISCONNECTED
      </Badge>
    );

  return (
    <div className="space-y-6">
      <LiveAlertToast alert={activeToast} onDismiss={() => setActiveToast(null)} />

      <PageHeader
        title="Threat Operations Center"
        subtitle="Unsupervised Isolation Forest outlier detection across enterprise user-days"
        badge={connectionBadge}
        actions={
          <Button
            variant="secondary"
            size="sm"
            icon={RefreshCw}
            loading={loading}
            onClick={loadDashboardData}
          >
            Refresh Data
          </Button>
        }
      />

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
              title="Total Alerts"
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

          {/* Telemetry Source & Case Summary Strip */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <Card padding="sm" className="min-w-0 flex flex-wrap items-center justify-between gap-3">
              <div className="space-y-1.5 min-w-0">
                <div className="flex items-center gap-2 text-xs font-semibold text-fg-primary">
                  <Database className="w-3.5 h-3.5 text-accent shrink-0" aria-hidden="true" />
                  <span>Real CERT Telemetry</span>
                </div>
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs font-mono tabular-nums text-fg-secondary">
                  <span>
                    Anomalies:{' '}
                    <strong className="text-fg-primary">
                      {stats?.cert_anomalies ?? stats?.cert_alerts ?? 0}
                    </strong>
                  </span>
                  <span>
                    High:{' '}
                    <strong className="text-[var(--status-high)]">
                      {stats?.cert_high_alerts ?? 0}
                    </strong>
                  </span>
                  <span>
                    Critical:{' '}
                    <strong className="text-[var(--status-critical)]">
                      {stats?.cert_critical_alerts ?? 0}
                    </strong>
                  </span>
                </div>
              </div>
              <Link
                to="/ingestion"
                className="inline-flex items-center gap-1 h-7 px-2.5 rounded-[var(--radius-sm)] bg-surface-secondary hover:bg-surface-elevated border border-border-subtle text-xs font-medium text-accent shrink-0 transition-colors"
              >
                <span>Ingestion</span>
                <ArrowRight className="w-3 h-3" aria-hidden="true" />
              </Link>
            </Card>

            <Card padding="sm" className="min-w-0 flex flex-wrap items-center justify-between gap-3">
              <div className="space-y-1.5 min-w-0">
                <div className="flex items-center gap-2 text-xs font-semibold text-fg-primary">
                  <Activity className="w-3.5 h-3.5 text-[var(--status-info)] shrink-0" aria-hidden="true" />
                  <span>Simulation Telemetry</span>
                </div>
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs font-mono tabular-nums text-fg-secondary">
                  <span>
                    Synthetic: <strong className="text-fg-primary">{stats?.simulated_alerts ?? 0}</strong>
                  </span>
                  <span className="text-fg-muted font-sans">Demo scenarios</span>
                </div>
              </div>
              <Link
                to="/simulator"
                className="inline-flex items-center gap-1 h-7 px-2.5 rounded-[var(--radius-sm)] bg-surface-secondary hover:bg-surface-elevated border border-border-subtle text-xs font-medium text-accent shrink-0 transition-colors"
              >
                <span>Simulator</span>
                <ArrowRight className="w-3 h-3" aria-hidden="true" />
              </Link>
            </Card>

            <Card padding="sm" className="min-w-0 flex flex-wrap items-center justify-between gap-3">
              <div className="space-y-1.5 min-w-0">
                <div className="flex items-center gap-2 text-xs font-semibold text-fg-primary">
                  <FolderKanban className="w-3.5 h-3.5 text-accent shrink-0" aria-hidden="true" />
                  <span>Incident Cases</span>
                </div>
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs font-mono tabular-nums text-fg-secondary">
                  <span>
                    Active:{' '}
                    <strong className="text-accent">
                      {(caseStats?.open_cases || 0) + (caseStats?.investigating_cases || 0)}
                    </strong>
                  </span>
                  <span>
                    Critical:{' '}
                    <strong className="text-[var(--status-critical)]">
                      {caseStats?.critical_cases || 0}
                    </strong>
                  </span>
                  <span>
                    Total: <strong className="text-fg-primary">{caseStats?.total_cases || 0}</strong>
                  </span>
                </div>
              </div>
              <Link
                to="/cases"
                className="inline-flex items-center gap-1 h-7 px-2.5 rounded-[var(--radius-sm)] bg-surface-secondary hover:bg-surface-elevated border border-border-subtle text-xs font-medium text-accent shrink-0 transition-colors"
              >
                <span>Cases</span>
                <ArrowRight className="w-3 h-3" aria-hidden="true" />
              </Link>
            </Card>
          </div>
        </>
      )}

      {/* Charts Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <Card className="lg:col-span-2 min-w-0">
          <CardHeader
            title="Anomaly Frequency Timeline"
            subtitle="Daily anomalous observation counts in evaluation interval"
            actions={
              <Badge variant="neutral" size="sm" mono>
                Chronological
              </Badge>
            }
          />
          <CardBody>
            <AlertTrendChart data={stats?.alerts_by_date || []} />
          </CardBody>
        </Card>

        <Card className="min-w-0">
          <CardHeader
            title="Risk Tier Distribution"
            subtitle="Severity breakdown based on tree isolation"
          />
          <CardBody>
            <SeverityDonutChart stats={stats} />
          </CardBody>
        </Card>
      </div>

      {/* Live Threat Stream */}
      <LiveActivityFeed events={liveEvents} />

      {/* Priority Threat Queue */}
      <Card className="min-w-0">
        <CardHeader
          title="Priority Threat Queue"
          subtitle="Highest-scoring behavioral outliers requiring analyst triage"
          actions={
            <Link
              to="/alerts"
              className="inline-flex items-center gap-1.5 text-xs font-medium text-accent hover:text-accent-hover transition-colors"
            >
              <span>View All ({stats?.total_alerts || 0})</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </Link>
          }
        />
        <CardBody className="p-0">
          <AlertTable alerts={topAlerts} compact={true} />
        </CardBody>
      </Card>
    </div>
  );
}
