import React, { useState, useEffect, useCallback } from 'react';
import { useParams, Link } from 'react-router-dom';
import {
  ArrowLeft,
  Activity,
  ShieldAlert,
  AlertTriangle,
  TrendingUp,
  Clock,
  Sliders,
  RefreshCw,
  ExternalLink,
  Info,
  FileSpreadsheet,
  Zap,
  FolderKanban,
} from 'lucide-react';
import {
  ResponsiveContainer,
  ComposedChart,
  Area,
  Line,
  Legend,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from 'recharts';
import {
  getUserProfile,
  getUserBaseline,
  getUserAlerts,
  getUserTimeline,
  getUserRiskTrend,
  getUserFeatureDeviations,
  getCases,
} from '../services/api';
import { websocketService } from '../services/websocket';
import { useTheme } from '../context/useTheme';
import { PageHeader } from '../components/ui/PageHeader';
import { Card, CardHeader, CardBody } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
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
import StatusBadge from '../components/common/StatusBadge';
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
      {normalized} RISK
    </Badge>
  );
}

function ProfileSourceBadge({ source }) {
  if (source === 'SIMULATED') {
    return (
      <Badge variant="info" mono size="sm">
        <Zap className="h-3 w-3" />
        SIMULATED TEST
      </Badge>
    );
  }
  return (
    <Badge variant="teal" mono size="sm">
      <FileSpreadsheet className="h-3 w-3" />
      CERT WORKFORCE
    </Badge>
  );
}

function TrendTooltip({ active, payload, label }) {
  if (!active || !payload || !payload.length) return null;
  const d = payload[0].payload;
  const hasAnomaly = d.anomaly_score != null;
  return (
    <div
      className="rounded-[var(--radius-md)] border border-border-strong bg-surface-elevated p-3 text-xs font-sans space-y-1"
      style={{ boxShadow: 'var(--shadow-popover)' }}
    >
      <div className="flex items-center justify-between gap-3 mb-1">
        <span className="font-mono font-semibold text-fg-primary">{label}</span>
        <span
          className={`text-[10px] font-medium px-1.5 py-0.5 rounded-[var(--radius-sm)] border ${
            hasAnomaly
              ? 'bg-[var(--status-medium-bg)] text-[var(--status-medium)] border-[var(--status-medium-border)]'
              : 'bg-[var(--status-neutral-bg)] text-[var(--status-neutral)] border-[var(--status-neutral-border)]'
          }`}
        >
          {hasAnomaly ? `Flagged (${d.alert_count ?? 1})` : 'No Flagged Anomaly'}
        </span>
      </div>
      <p className="text-[var(--status-medium)] font-medium">
        ML Anomaly Score:{' '}
        <span className="font-mono font-semibold text-fg-primary tabular-nums">
          {hasAnomaly ? Number(d.anomaly_score).toFixed(2) : 'None (No alert)'}
        </span>
      </p>
      <p className="text-accent font-medium">
        Behavioral Risk Score:{' '}
        <span className="font-mono font-semibold text-fg-primary tabular-nums">
          {d.risk_score != null ? Number(d.risk_score).toFixed(1) : '0.0'}
        </span>
      </p>
    </div>
  );
}

export default function UserProfilePage() {
  const { userId } = useParams();
  const { isDark } = useTheme();

  const [summary, setSummary] = useState(null);
  const [baselineData, setBaselineData] = useState(null);
  const [deviations, setDeviations] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [timeline, setTimeline] = useState([]);
  const [riskTrend, setRiskTrend] = useState([]);
  const [trendDays, setTrendDays] = useState(30);
  const [userCases, setUserCases] = useState([]);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [refreshing, setRefreshing] = useState(false);
  const [liveBanner, setLiveBanner] = useState(null);

  const fetchUserData = useCallback(async () => {
    try {
      setError(null);
      const [
        summaryRes,
        baselineRes,
        devRes,
        alertsRes,
        timelineRes,
        trendRes,
        casesRes,
      ] = await Promise.all([
        getUserProfile(userId),
        getUserBaseline(userId).catch(() => null),
        getUserFeatureDeviations(userId).catch(() => ({ deviations: [] })),
        getUserAlerts(userId, { limit: 50 }).catch(() => ({ items: [] })),
        getUserTimeline(userId, { limit: 50 }).catch(() => ({ events: [] })),
        getUserRiskTrend(userId, trendDays).catch(() => ({ trend: [] })),
        getCases({ affected_user_id: userId, limit: 10 }).catch(() => ({ items: [] })),
      ]);

      setSummary(summaryRes);
      setBaselineData(baselineRes);
      setDeviations(devRes.deviations || []);
      setAlerts(alertsRes.items || []);
      setTimeline(timelineRes.events || []);
      setRiskTrend(trendRes.trend || []);
      setUserCases(casesRes.items || []);
    } catch (err) {
      setError(err.message || 'Failed to load user profile intelligence.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [userId, trendDays]);

  useEffect(() => {
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) {
        setLoading(true);
        fetchUserData();
      }
    });
    return () => {
      cancelled = true;
    };
  }, [fetchUserData]);

  useEffect(() => {
    const unsub = websocketService.subscribe((msg) => {
      if (!msg || !msg.type) return;
      const targetId = msg.user_id || msg.alert?.user_id;
      if ((msg.type === 'NEW_ALERT' || msg.type === 'ALERT_UPDATE') && targetId === userId) {
        setLiveBanner(`Live telemetry received (${msg.type}) — refreshing profile...`);
        fetchUserData();
        setTimeout(() => setLiveBanner(null), 5000);
      }
    });
    return () => unsub();
  }, [userId, fetchUserData]);

  const handleRefresh = () => {
    setRefreshing(true);
    fetchUserData();
  };

  if (loading) {
    return <LoadingSpinner text={`Synthesizing behavioral profile for ${userId}...`} size="lg" />;
  }

  if (error && !summary) {
    return (
      <div className="space-y-4">
        <Link
          to="/users"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-accent hover:underline"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          <span>Back to Workforce Directory</span>
        </Link>
        <ErrorAlert title="User Intelligence Not Available" message={error} onRetry={fetchUserData} />
      </div>
    );
  }

  const rawBreakdown = summary?.risk_score_breakdown || summary?.risk_components || {};
  const breakdown = {
    severity_component: rawBreakdown.severity ?? rawBreakdown.severity_component ?? 0,
    recent_anomaly_component: rawBreakdown.recency ?? rawBreakdown.recent_anomaly_component ?? 0,
    frequency_component: rawBreakdown.frequency ?? rawBreakdown.frequency_component ?? 0,
    deviation_component: rawBreakdown.deviation ?? rawBreakdown.deviation_component ?? 0,
  };

  const peakAnomaly = summary?.peak_anomaly_score ?? 0;
  const userSource = summary?.source || (summary?.is_simulated ? 'SIMULATED' : 'CERT');
  const firstSeen = summary?.first_seen_date || summary?.first_observed || 'N/A';
  const lastActive = summary?.last_active_date || summary?.last_activity || 'N/A';
  const baselineList = baselineData?.baselines || baselineData?.features || [];

  const accentStroke = isDark ? '#20B8A6' : '#087F75';
  const anomalyStroke = isDark ? '#F59E0B' : '#B45309';
  const gridStroke = isDark ? '#263642' : '#DCE5EA';
  const tickColor = isDark ? '#9AAAB5' : '#536671';

  return (
    <div className="space-y-6 pb-8">
      <PageHeader
        title={`Profile: ${summary?.user_id || userId}`}
        subtitle="Workforce behavioral baselines, anomaly deviations, and historical telemetry"
        breadcrumbs={[
          { label: 'Intelligence', to: '/' },
          { label: 'Users & Risk', to: '/users' },
          { label: summary?.user_id || userId },
        ]}
        badge={
          <div className="flex flex-wrap items-center gap-2">
            <ProfileSourceBadge source={userSource} />
            <RiskLevelBadge level={summary?.risk_level || 'LOW'} />
          </div>
        }
        actions={
          <div className="flex items-center gap-2">
            <Link
              to="/users"
              className="inline-flex items-center gap-1.5 rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary px-3 py-1.5 text-xs font-medium text-fg-primary hover:bg-surface-elevated transition-colors"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              Directory
            </Link>
            <Button
              type="button"
              variant="secondary"
              size="md"
              icon={RefreshCw}
              loading={refreshing}
              onClick={handleRefresh}
            >
              Refresh Analytics
            </Button>
          </div>
        }
      />

      {liveBanner && (
        <Toast
          variant="info"
          title="Telemetry Stream"
          message={liveBanner}
          onDismiss={() => setLiveBanner(null)}
        />
      )}

      {/* Risk Score Overview & Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <Card className="flex flex-col justify-between">
          <CardHeader
            title="Composite Risk Index"
            icon={ShieldAlert}
            actions={<RiskLevelBadge level={summary?.risk_level || 'LOW'} />}
          />
          <CardBody className="flex flex-1 flex-col justify-between space-y-5">
            <div>
              <div className="flex items-baseline gap-2.5">
                <span className="font-sans text-4xl font-semibold tracking-[-0.035em] leading-none text-fg-primary tabular-nums">
                  {summary?.risk_score !== undefined
                    ? Number(summary.risk_score).toFixed(1)
                    : '0.0'}
                </span>
                <span className="font-mono text-sm text-fg-muted">/ 100.0</span>
              </div>

              <div className="mt-4 h-2 w-full rounded-full bg-surface-secondary overflow-hidden border border-border-subtle">
                <div
                  className="h-full rounded-full transition-all duration-500"
                  style={{
                    width: `${Math.min(100, Math.max(2, summary?.risk_score || 0))}%`,
                    backgroundColor:
                      summary?.risk_level === 'CRITICAL'
                        ? 'var(--status-critical)'
                        : summary?.risk_level === 'HIGH'
                        ? 'var(--status-high)'
                        : summary?.risk_level === 'MEDIUM'
                        ? 'var(--status-medium)'
                        : 'var(--status-low)',
                  }}
                />
              </div>

              <dl className="mt-5 pt-4 border-t border-border-subtle space-y-2.5 text-xs">
                <div className="flex items-center justify-between">
                  <dt className="text-fg-secondary">Peak ML Anomaly Score</dt>
                  <dd className="font-mono font-semibold text-fg-primary tabular-nums">
                    {Number(peakAnomaly).toFixed(2)}
                  </dd>
                </div>
                <div className="flex items-center justify-between">
                  <dt className="text-fg-secondary">Total Flagged Incidents</dt>
                  <dd className="font-mono font-semibold text-fg-primary tabular-nums">
                    {summary?.total_alerts ?? 0}
                  </dd>
                </div>
                <div className="flex items-center justify-between">
                  <dt className="text-fg-secondary">Observation Window</dt>
                  <dd className="font-mono font-semibold text-fg-primary tabular-nums">
                    {firstSeen} → {lastActive}
                  </dd>
                </div>
              </dl>
            </div>

            <div className="flex items-start gap-2 rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3 text-[11px] text-fg-secondary">
              <Info className="h-4 w-4 text-accent shrink-0 mt-0.5" />
              <p className="leading-relaxed">
                <strong className="text-fg-primary">Triage Notice:</strong> This metric is a statistical behavioral risk index computed from unsupervised Isolation Forest anomalies and deviation magnitudes.
              </p>
            </div>
          </CardBody>
        </Card>

        <Card className="lg:col-span-2 flex flex-col justify-between">
          <CardHeader
            title="Risk Score Factor Attribution"
            subtitle="Transparent 4-component breakdown based on peak severity, recency, persistence, and feature deviation magnitude"
            icon={Sliders}
          />
          <CardBody className="flex flex-1 flex-col justify-between space-y-5">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-4">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-fg-secondary">Peak Severity</span>
                  <span className="font-mono font-bold text-[var(--status-critical)] tabular-nums">
                    +{breakdown.severity_component.toFixed(1)} / 35
                  </span>
                </div>
                <div className="mt-2 h-1.5 w-full rounded-full bg-surface overflow-hidden">
                  <div
                    className="h-full rounded-full"
                    style={{
                      width: `${(breakdown.severity_component / 35) * 100}%`,
                      backgroundColor: 'var(--status-critical)',
                    }}
                  />
                </div>
                <p className="mt-2 text-[11px] text-fg-muted">
                  Highest threat tier observed (
                  {summary?.highest_severity ||
                    (summary?.critical_alerts > 0
                      ? 'CRITICAL'
                      : summary?.high_alerts > 0
                      ? 'HIGH'
                      : 'LOW')}
                  ).
                </p>
              </div>

              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-4">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-fg-secondary">Recent ML Score</span>
                  <span className="font-mono font-bold text-[var(--status-medium)] tabular-nums">
                    +{breakdown.recent_anomaly_component.toFixed(1)} / 25
                  </span>
                </div>
                <div className="mt-2 h-1.5 w-full rounded-full bg-surface overflow-hidden">
                  <div
                    className="h-full rounded-full"
                    style={{
                      width: `${(breakdown.recent_anomaly_component / 25) * 100}%`,
                      backgroundColor: 'var(--status-medium)',
                    }}
                  />
                </div>
                <p className="mt-2 text-[11px] text-fg-muted">
                  Magnitude of the most recent Isolation Forest anomaly.
                </p>
              </div>

              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-4">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-fg-secondary">Frequency &amp; Persistence</span>
                  <span className="font-mono font-bold text-[var(--status-info)] tabular-nums">
                    +{breakdown.frequency_component.toFixed(1)} / 25
                  </span>
                </div>
                <div className="mt-2 h-1.5 w-full rounded-full bg-surface overflow-hidden">
                  <div
                    className="h-full rounded-full"
                    style={{
                      width: `${(breakdown.frequency_component / 25) * 100}%`,
                      backgroundColor: 'var(--status-info)',
                    }}
                  />
                </div>
                <p className="mt-2 text-[11px] text-fg-muted">
                  Chronological recurrence of threshold breaches ({summary?.total_alerts || 0} incidents).
                </p>
              </div>

              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-4">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-fg-secondary">Deviation Magnitude</span>
                  <span className="font-mono font-bold text-accent tabular-nums">
                    +{breakdown.deviation_component.toFixed(1)} / 15
                  </span>
                </div>
                <div className="mt-2 h-1.5 w-full rounded-full bg-surface overflow-hidden">
                  <div
                    className="h-full rounded-full bg-accent"
                    style={{ width: `${(breakdown.deviation_component / 15) * 100}%` }}
                  />
                </div>
                <p className="mt-2 text-[11px] text-fg-muted">
                  Peak statistical departure (z-score) above workforce baseline norm.
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 pt-3 border-t border-border-subtle text-xs">
              <span className="text-fg-secondary mr-1">Top Behavioral Deviation Indicators:</span>
              {summary?.top_features && summary.top_features.length > 0 ? (
                summary.top_features.map((feat) => (
                  <Badge key={feat} variant="teal" mono size="sm">
                    {feat}
                  </Badge>
                ))
              ) : summary?.top_behavioral_indicators &&
                summary.top_behavioral_indicators.length > 0 ? (
                summary.top_behavioral_indicators.map((ind, idx) => (
                  <Badge key={ind.indicator || idx} variant="teal" mono size="sm">
                    {ind.indicator} {ind.deviation ? `(${ind.deviation})` : ''}
                  </Badge>
                ))
              ) : (
                <span className="text-fg-muted">No anomalous feature spikes detected.</span>
              )}
            </div>
          </CardBody>
        </Card>
      </div>

      {/* Longitudinal Telemetry Trend */}
      <Card>
        <CardHeader
          title="Longitudinal Telemetry Trend & Risk Trajectory"
          subtitle="Daily behavioral risk trajectory alongside flagged ML anomaly scores (non-alert days remain null)"
          icon={TrendingUp}
          actions={
            <div className="inline-flex items-center gap-1 rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-1">
              {[7, 30, 90, 180].map((days) => (
                <button
                  key={days}
                  type="button"
                  onClick={() => setTrendDays(days)}
                  className={`rounded-[var(--radius-sm)] px-2.5 py-1 font-mono text-xs font-medium transition-colors cursor-pointer ${
                    trendDays === days
                      ? 'bg-surface text-accent border border-border-subtle'
                      : 'text-fg-secondary hover:text-fg-primary'
                  }`}
                >
                  {days}d
                </button>
              ))}
            </div>
          }
        />
        <CardBody>
          {riskTrend.length > 0 ? (
            <div className="h-72 w-full min-w-0">
              <ResponsiveContainer width="100%" height="100%">
                <ComposedChart data={riskTrend} margin={{ top: 10, right: 16, left: -12, bottom: 4 }}>
                  <defs>
                    <linearGradient id="userRiskGradient" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor={accentStroke} stopOpacity={0.28} />
                      <stop offset="95%" stopColor={accentStroke} stopOpacity={0.0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke={gridStroke} vertical={false} />
                  <XAxis
                    dataKey="date"
                    stroke={gridStroke}
                    minTickGap={32}
                    tick={{ fill: tickColor, fontSize: 10, fontFamily: 'var(--font-geist-mono)' }}
                    tickLine={false}
                  />
                  <YAxis
                    stroke={gridStroke}
                    domain={[0, 100]}
                    tick={{ fill: tickColor, fontSize: 10, fontFamily: 'var(--font-geist-mono)' }}
                    tickLine={false}
                  />
                  <Tooltip content={<TrendTooltip />} />
                  <Legend
                    verticalAlign="bottom"
                    iconSize={10}
                    wrapperStyle={{ fontSize: '12px', paddingTop: '6px' }}
                    formatter={(value) => (
                      <span className="text-xs font-sans font-medium text-fg-secondary">
                        {value}
                      </span>
                    )}
                  />
                  <Area
                    type="monotone"
                    dataKey="risk_score"
                    name="Behavioral Risk Score"
                    stroke={accentStroke}
                    strokeWidth={1.75}
                    fillOpacity={1}
                    fill="url(#userRiskGradient)"
                    dot={false}
                    activeDot={{ r: 4 }}
                  />
                  <Line
                    type="monotone"
                    dataKey="anomaly_score"
                    name="ML Anomaly Score (Flagged)"
                    stroke={anomalyStroke}
                    strokeWidth={2}
                    connectNulls={false}
                    dot={{ r: 3.5, fill: anomalyStroke, strokeWidth: 1.5 }}
                    activeDot={{ r: 5.5 }}
                  />
                </ComposedChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex h-48 items-center justify-center rounded-[var(--radius-md)] border border-dashed border-border-subtle text-xs text-fg-muted">
              No historical trend records found in the specified window.
            </div>
          )}
        </CardBody>
      </Card>

      {/* Top Feature Deviations & 20-Feature Baseline Table */}
      <Card>
        <CardHeader
          title="Top Behavioral Deviations vs. Baseline Norms"
          subtitle="Features exhibiting highest z-score deviation from empirical organizational baselines"
          icon={Activity}
        />
        <CardBody className="space-y-6">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
            {deviations.slice(0, 6).map((item) => {
              const z = item.z_score;
              const isHigh = z >= 3.0;
              const isMedium = z >= 2.0;
              return (
                <div
                  key={item.feature}
                  className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-4 space-y-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className="font-mono text-xs font-semibold text-fg-primary truncate"
                      title={item.feature}
                    >
                      {item.feature}
                    </span>
                    <Badge
                      variant={isHigh ? 'critical' : isMedium ? 'medium' : 'teal'}
                      mono
                      size="sm"
                    >
                      z = {z.toFixed(2)}σ
                    </Badge>
                  </div>

                  <div className="flex items-baseline justify-between font-mono text-xs pt-1">
                    <span className="text-fg-secondary">Current Value:</span>
                    <span className="font-bold text-fg-primary tabular-nums">
                      {item.current_value.toFixed(1)}
                    </span>
                  </div>

                  <div className="flex items-baseline justify-between font-mono text-xs">
                    <span className="text-fg-muted">Baseline Mean:</span>
                    <span className="text-fg-secondary tabular-nums">
                      {item.baseline_mean.toFixed(2)} ± {item.baseline_std.toFixed(2)}
                    </span>
                  </div>

                  <p
                    className="text-[11px] text-fg-muted truncate pt-1 border-t border-border-subtle"
                    title={
                      item.interpretation ||
                      `${item.direction || 'NORMAL'} (${item.signal || 'LOW'})`
                    }
                  >
                    {item.interpretation ||
                      `${(item.direction || 'NORMAL').replace(/_/g, ' ')} • ${
                        item.signal || 'LOW'
                      } SIGNAL`}
                  </p>
                </div>
              );
            })}
          </div>

          <div className="space-y-3 pt-4 border-t border-border-subtle">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-fg-secondary">
              Comprehensive 20 Production Feature Telemetry Matrix
            </h3>
            <TableContainer>
              <Table>
                <TableHead>
                  <tr>
                    <TableHeaderCell>Feature Vector</TableHeaderCell>
                    <TableHeaderCell align="right">Current Value</TableHeaderCell>
                    <TableHeaderCell align="right">Baseline Mean (μ)</TableHeaderCell>
                    <TableHeaderCell align="right">Baseline Std (σ)</TableHeaderCell>
                    <TableHeaderCell align="right">Deviation (z)</TableHeaderCell>
                    <TableHeaderCell>Interpretation</TableHeaderCell>
                  </tr>
                </TableHead>
                <TableBody>
                  {baselineList && baselineList.length > 0 ? (
                    baselineList.map((feat) => {
                      const dev = deviations.find((d) => d.feature === feat.feature);
                      const z = dev ? dev.z_score : 0.0;
                      const zVariant = z >= 3.0 ? 'critical' : z >= 2.0 ? 'medium' : 'neutral';
                      const meanVal = feat.mean ?? feat.baseline_mean ?? 0;
                      const stdVal = feat.std ?? feat.baseline_std ?? 0;
                      const interp = feat.change_description ?? feat.description ?? '';

                      return (
                        <TableRow key={feat.feature}>
                          <TableCell mono className="font-semibold text-fg-primary">
                            {feat.feature}
                          </TableCell>
                          <TableCell align="right" mono className="font-bold text-fg-primary tabular-nums">
                            {feat.current_value !== null && feat.current_value !== undefined
                              ? Number(feat.current_value).toFixed(2)
                              : '0.00'}
                          </TableCell>
                          <TableCell align="right" mono className="text-fg-secondary tabular-nums">
                            {Number(meanVal).toFixed(2)}
                          </TableCell>
                          <TableCell align="right" mono className="text-fg-muted tabular-nums">
                            {Number(stdVal).toFixed(2)}
                          </TableCell>
                          <TableCell align="right">
                            <Badge variant={zVariant} mono size="sm">
                              {z > 0 ? `+${z.toFixed(2)}` : z.toFixed(2)}
                            </Badge>
                          </TableCell>
                          <TableCell className="text-xs text-fg-secondary">{interp}</TableCell>
                        </TableRow>
                      );
                    })
                  ) : (
                    <TableRow>
                      <TableCell colSpan={6} className="py-6 text-center text-xs text-fg-muted">
                        No baseline metrics recorded for this entity.
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
            </TableContainer>
          </div>
        </CardBody>
      </Card>

      {/* Active Incident Cases for User */}
      {userCases && userCases.length > 0 && (
        <Card>
          <CardHeader
            title={`Active Incident Investigations (${userCases.length})`}
            icon={FolderKanban}
            actions={
              <Link
                to={`/cases?search=${userId}`}
                className="text-xs font-medium text-accent hover:underline"
              >
                Filter in Cases Queue →
              </Link>
            }
          />
          <CardBody>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
              {userCases.map((c) => (
                <Link
                  key={c.case_id}
                  to={`/cases/${c.case_id}`}
                  className="block rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5 hover:border-[var(--accent-border)] transition-colors group"
                >
                  <div className="flex items-center justify-between mb-2">
                    <span className="font-mono text-xs font-semibold text-accent group-hover:underline">
                      {c.case_id}
                    </span>
                    <StatusBadge status={c.status} />
                  </div>
                  <div className="text-xs font-semibold text-fg-primary truncate mb-2">
                    {c.title}
                  </div>
                  <div className="flex items-center justify-between text-[11px] text-fg-secondary">
                    <SeverityBadge severity={c.severity} />
                    <span className="font-mono">
                      {c.alerts_count ?? c.related_alert_ids?.length ?? c.alert_ids?.length ?? 0}{' '}
                      Alerts
                    </span>
                  </div>
                </Link>
              ))}
            </div>
          </CardBody>
        </Card>
      )}

      {/* Historical Alerts & Chronological Timeline */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Card>
          <CardHeader
            title={`Security Alerts (${alerts.length})`}
            subtitle="Flagged anomaly events attributed to this identity"
            icon={AlertTriangle}
          />
          <CardBody className="p-0">
            <div className="max-h-96 overflow-y-auto">
              <TableContainer className="border-0 rounded-none">
                <Table>
                  <TableHead>
                    <tr>
                      <TableHeaderCell>Date</TableHeaderCell>
                      <TableHeaderCell>Score</TableHeaderCell>
                      <TableHeaderCell>Severity</TableHeaderCell>
                      <TableHeaderCell>Status</TableHeaderCell>
                      <TableHeaderCell align="right">Action</TableHeaderCell>
                    </tr>
                  </TableHead>
                  <TableBody>
                    {alerts.map((a) => (
                      <TableRow key={a.alert_id}>
                        <TableCell mono className="text-xs text-fg-primary tabular-nums">
                          {a.date}
                        </TableCell>
                        <TableCell>
                          <AnomalyScoreGauge score={a.anomaly_score} size="sm" />
                        </TableCell>
                        <TableCell>
                          <SeverityBadge severity={a.severity} />
                        </TableCell>
                        <TableCell>
                          <StatusBadge status={a.status} />
                        </TableCell>
                        <TableCell align="right">
                          <Link
                            to={`/alerts/${a.alert_id}`}
                            className="inline-flex items-center gap-1 text-xs font-medium text-accent hover:underline"
                          >
                            <span>Triage</span>
                            <ExternalLink className="h-3 w-3" />
                          </Link>
                        </TableCell>
                      </TableRow>
                    ))}
                    {alerts.length === 0 && (
                      <TableRow>
                        <TableCell colSpan={5} className="py-6 text-center text-xs text-fg-muted">
                          No security alerts on record for this user.
                        </TableCell>
                      </TableRow>
                    )}
                  </TableBody>
                </Table>
              </TableContainer>
            </div>
          </CardBody>
        </Card>

        <Card>
          <CardHeader
            title="Chronological Security Timeline"
            subtitle="Sequential activity milestones and threshold breach history"
            icon={Clock}
          />
          <CardBody>
            <div className="relative pl-6 space-y-4 max-h-96 overflow-y-auto pr-2 border-l border-border-subtle">
              {timeline.map((item, idx) => {
                const eventAlertId = item.alert_id || item.details?.alert_id;
                const eventTime = item.timestamp || item.date;
                const eventText = item.description || item.summary;
                const isAlertEvent =
                  item.event_type === 'ALERT' || item.event_type === 'ANOMALY_ALERT';

                return (
                  <div key={item.event_id || idx} className="relative">
                    <div
                      className="absolute -left-[31px] top-2 h-2.5 w-2.5 rounded-full border-2 border-surface"
                      style={{
                        backgroundColor: isAlertEvent
                          ? 'var(--status-critical)'
                          : item.event_type === 'STATUS_CHANGE'
                          ? 'var(--status-info)'
                          : 'var(--accent)',
                      }}
                    />

                    <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                        <span className="font-mono font-semibold text-fg-primary flex items-center gap-1.5">
                          <span>{eventTime}</span>
                          <span className="text-[10px] text-fg-muted">[{item.event_type}]</span>
                        </span>
                        {item.severity && <SeverityBadge severity={item.severity} />}
                      </div>

                      <p className="mt-1.5 text-xs text-fg-secondary">{eventText}</p>

                      {eventAlertId && (
                        <div className="mt-2 text-right">
                          <Link
                            to={`/alerts/${eventAlertId}`}
                            className="inline-flex items-center gap-1 font-mono text-[11px] font-medium text-accent hover:underline"
                          >
                            <span>View Alert Dossier</span>
                            <ExternalLink className="h-3 w-3" />
                          </Link>
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}

              {timeline.length === 0 && (
                <div className="py-6 text-center text-xs text-fg-muted">
                  No timeline events recorded.
                </div>
              )}
            </div>
          </CardBody>
        </Card>
      </div>
    </div>
  );
}
