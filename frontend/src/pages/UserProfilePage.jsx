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
  Radio,
  FileSpreadsheet,
  Zap,
  FolderKanban,
} from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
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
import SeverityBadge from '../components/common/SeverityBadge';
import StatusBadge from '../components/common/StatusBadge';
import AnomalyScoreGauge from '../components/common/AnomalyScoreGauge';
import ErrorAlert from '../components/common/ErrorAlert';
import { LoadingSpinner } from '../components/common/LoadingSkeleton';

function RiskLevelBadge({ level }) {
  const styles = {
    CRITICAL: 'bg-rose-950/80 text-rose-300 border-rose-700/60 shadow-rose-950/50',
    HIGH: 'bg-amber-950/80 text-amber-300 border-amber-700/60 shadow-amber-950/50',
    MEDIUM: 'bg-yellow-950/80 text-yellow-300 border-yellow-700/60 shadow-yellow-950/50',
    LOW: 'bg-emerald-950/80 text-emerald-300 border-emerald-700/60 shadow-emerald-950/50',
  };
  const activeStyle = styles[level] || styles.LOW;

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-mono font-bold border shadow-sm ${activeStyle}`}
    >
      <span className="w-2 h-2 rounded-full bg-current animate-pulse" />
      {level} RISK
    </span>
  );
}

function SourceBadge({ source }) {
  if (source === 'SIMULATED') {
    return (
      <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-mono font-bold bg-purple-950/80 text-purple-300 border border-purple-700/60">
        <Zap className="w-3 h-3 text-purple-400" />
        SIMULATED TEST
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-mono font-bold bg-cyan-950/80 text-cyan-300 border border-cyan-700/60">
      <FileSpreadsheet className="w-3 h-3 text-cyan-400" />
      CERT WORKFORCE
    </span>
  );
}

export default function UserProfilePage() {
  const { userId } = useParams();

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

  // WebSocket Live Alert updates listener (authenticated via shared websocketService)
  useEffect(() => {
    const token = localStorage.getItem('sentinel_token');
    if (token) {
      websocketService.connect(token);
    }

    const unsub = websocketService.subscribe((message) => {
      if (!message) return;
      const targetUserId = message.alert?.user_id || message.data?.user_id;
      if (
        (message.type === 'NEW_ALERT' || message.type === 'ALERT_UPDATE') &&
        targetUserId === userId
      ) {
        setLiveBanner(`New live security telemetry received for user ${userId}. Refreshing metrics...`);
        fetchUserData();
        setTimeout(() => setLiveBanner(null), 6000);
      }
    });

    return () => {
      unsub();
    };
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
          className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-cyan-400 font-mono transition-colors"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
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

  const peakAnomaly = summary?.peak_anomaly_score ?? summary?.latest_anomaly_score ?? 0;
  const userSource = summary?.source || (summary?.is_simulated ? 'SIMULATED' : 'CERT');
  const firstSeen = summary?.first_seen_date || summary?.first_observed || 'N/A';
  const lastActive = summary?.last_active_date || summary?.last_activity || 'N/A';
  const baselineList = baselineData?.baselines || baselineData?.features || [];

  return (
    <div className="space-y-6 pb-12">
      {/* Top Breadcrumb & Actions */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <Link
            to="/users"
            className="p-2 rounded-lg bg-slate-900 hover:bg-slate-850 border border-slate-800 text-slate-400 hover:text-slate-200 transition-colors"
            title="Return to Directory"
          >
            <ArrowLeft className="w-4 h-4" />
          </Link>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-xl sm:text-2xl font-black text-slate-100 font-mono tracking-tight flex items-center gap-2">
                <span>Profile: {summary?.user_id || userId}</span>
              </h1>
              <SourceBadge source={userSource} />
              <RiskLevelBadge level={summary?.risk_level || 'LOW'} />
            </div>
            <p className="text-xs text-slate-400 font-mono mt-1">
              Workforce behavioral baselines, anomaly deviations, and historical telemetry
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={handleRefresh}
            disabled={refreshing}
            className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-850 text-slate-300 text-xs font-mono border border-slate-800 transition-colors cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin text-cyan-400' : ''}`} />
            <span>Refresh Analytics</span>
          </button>
        </div>
      </div>

      {/* Live Alert Banner */}
      {liveBanner && (
        <div className="p-3 bg-cyan-950/60 border border-cyan-500/40 rounded-xl flex items-center gap-3 text-xs font-mono text-cyan-300 animate-pulse">
          <Radio className="w-4 h-4 text-cyan-400 shrink-0" />
          <span>{liveBanner}</span>
        </div>
      )}

      {/* SECTION A: RISK SCORE OVERVIEW & BREAKDOWN */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Main Risk Score Card */}
        <div className="lg:col-span-1 rounded-2xl border border-slate-800 bg-[#0d121f] p-6 shadow-xl flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono font-bold text-slate-400 uppercase tracking-wider flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-rose-400" />
                Composite Risk Index
              </span>
              <RiskLevelBadge level={summary?.risk_level || 'LOW'} />
            </div>

            <div className="mt-6 flex items-baseline gap-3">
              <span className="text-5xl font-black font-mono text-slate-100">
                {summary?.risk_score !== undefined ? Number(summary.risk_score).toFixed(1) : '0.0'}
              </span>
              <span className="text-slate-500 font-mono text-sm">/ 100.0</span>
            </div>

            <div className="mt-4 w-full bg-slate-800 h-2.5 rounded-full overflow-hidden">
              <div
                className={`h-full rounded-full transition-all duration-500 ${
                  summary?.risk_level === 'CRITICAL'
                    ? 'bg-rose-500'
                    : summary?.risk_level === 'HIGH'
                    ? 'bg-amber-500'
                    : summary?.risk_level === 'MEDIUM'
                    ? 'bg-yellow-500'
                    : 'bg-emerald-500'
                }`}
                style={{ width: `${Math.min(100, Math.max(2, summary?.risk_score || 0))}%` }}
              />
            </div>

            <div className="mt-6 pt-5 border-t border-slate-800/80 space-y-2.5 text-xs font-mono">
              <div className="flex items-center justify-between text-slate-400">
                <span>Peak ML Anomaly Score:</span>
                <span className="font-bold text-slate-200">
                  {Number(peakAnomaly).toFixed(2)}
                </span>
              </div>
              <div className="flex items-center justify-between text-slate-400">
                <span>Total Flagged Incidents:</span>
                <span className="font-bold text-slate-200">{summary?.total_alerts ?? 0}</span>
              </div>
              <div className="flex items-center justify-between text-slate-400">
                <span>Observation Window:</span>
                <span className="font-bold text-slate-200">
                  {firstSeen} → {lastActive}
                </span>
              </div>
            </div>
          </div>

          <div className="mt-6 p-3 rounded-xl bg-slate-900/80 border border-slate-800 text-[11px] font-mono text-slate-400 flex items-start gap-2">
            <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
            <p>
              <strong className="text-slate-200">Triage Notice:</strong> This metric is a statistical behavioral risk index computed from unsupervised Isolation Forest anomalies and deviation magnitudes. It represents prioritized risk for triage, not legal certainty.
            </p>
          </div>
        </div>

        {/* 4-Component Factor Breakdown */}
        <div className="lg:col-span-2 rounded-2xl border border-slate-800 bg-[#0d121f] p-6 shadow-xl flex flex-col justify-between">
          <div>
            <h2 className="text-xs font-mono font-bold text-slate-400 uppercase tracking-wider flex items-center gap-2">
              <Sliders className="w-4 h-4 text-cyan-400" />
              Risk Score Factor Attribution
            </h2>
            <p className="text-xs text-slate-400 font-mono mt-1">
              Transparent 4-component calculation breakdown based on peak severity, recency, persistence, and feature deviation magnitude.
            </p>

            <div className="mt-6 grid grid-cols-1 sm:grid-cols-2 gap-4">
              {/* Factor 1 */}
              <div className="p-4 rounded-xl bg-slate-900/90 border border-slate-800">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono text-slate-400">Peak Severity</span>
                  <span className="text-xs font-mono font-bold text-rose-400">
                    +{breakdown.severity_component.toFixed(1)} / 35
                  </span>
                </div>
                <div className="mt-2 w-full bg-slate-800 h-1.5 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-rose-500 rounded-full"
                    style={{ width: `${(breakdown.severity_component / 35) * 100}%` }}
                  />
                </div>
                <p className="text-[11px] font-mono text-slate-500 mt-2">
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

              {/* Factor 2 */}
              <div className="p-4 rounded-xl bg-slate-900/90 border border-slate-800">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono text-slate-400">Recent ML Score</span>
                  <span className="text-xs font-mono font-bold text-amber-400">
                    +{breakdown.recent_anomaly_component.toFixed(1)} / 25
                  </span>
                </div>
                <div className="mt-2 w-full bg-slate-800 h-1.5 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-amber-500 rounded-full"
                    style={{ width: `${(breakdown.recent_anomaly_component / 25) * 100}%` }}
                  />
                </div>
                <p className="text-[11px] font-mono text-slate-500 mt-2">
                  Magnitude of the most recent Isolation Forest anomaly.
                </p>
              </div>

              {/* Factor 3 */}
              <div className="p-4 rounded-xl bg-slate-900/90 border border-slate-800">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono text-slate-400">Frequency & Persistence</span>
                  <span className="text-xs font-mono font-bold text-purple-400">
                    +{breakdown.frequency_component.toFixed(1)} / 25
                  </span>
                </div>
                <div className="mt-2 w-full bg-slate-800 h-1.5 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-purple-500 rounded-full"
                    style={{ width: `${(breakdown.frequency_component / 25) * 100}%` }}
                  />
                </div>
                <p className="text-[11px] font-mono text-slate-500 mt-2">
                  Chronological recurrence of security threshold breaches ({summary?.total_alerts || 0} incidents).
                </p>
              </div>

              {/* Factor 4 */}
              <div className="p-4 rounded-xl bg-slate-900/90 border border-slate-800">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono text-slate-400">Deviation Magnitude</span>
                  <span className="text-xs font-mono font-bold text-cyan-400">
                    +{breakdown.deviation_component.toFixed(1)} / 15
                  </span>
                </div>
                <div className="mt-2 w-full bg-slate-800 h-1.5 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-cyan-500 rounded-full"
                    style={{ width: `${(breakdown.deviation_component / 15) * 100}%` }}
                  />
                </div>
                <p className="text-[11px] font-mono text-slate-500 mt-2">
                  Peak statistical departure (z-score) above workforce baseline norm.
                </p>
              </div>
            </div>
          </div>

          <div className="mt-6 flex flex-wrap items-center gap-3 pt-4 border-t border-slate-800/80 text-xs font-mono">
            <span className="text-slate-400">Top Behavioral Deviation Indicators:</span>
            {summary?.top_features && summary.top_features.length > 0 ? (
              summary.top_features.map((feat) => (
                <span
                  key={feat}
                  className="px-2.5 py-1 rounded bg-slate-800/90 text-cyan-300 border border-slate-700 text-[11px] font-mono"
                >
                  {feat}
                </span>
              ))
            ) : summary?.top_behavioral_indicators && summary.top_behavioral_indicators.length > 0 ? (
              summary.top_behavioral_indicators.map((ind, idx) => (
                <span
                  key={ind.indicator || idx}
                  className="px-2.5 py-1 rounded bg-slate-800/90 text-cyan-300 border border-slate-700 text-[11px] font-mono"
                >
                  {ind.indicator} {ind.deviation ? `(${ind.deviation})` : ''}
                </span>
              ))
            ) : (
              <span className="text-slate-500">No anomalous feature spikes detected.</span>
            )}
          </div>
        </div>
      </div>

      {/* SECTION B: LONGITUDINAL RISK & ANOMALY TREND */}
      <div className="rounded-2xl border border-slate-800 bg-[#0d121f] p-6 shadow-xl space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-bold text-slate-100 font-mono flex items-center gap-2">
              <TrendingUp className="w-4 h-4 text-cyan-400" />
              <span>Longitudinal Telemetry Trend & Risk Trajectory</span>
            </h2>
            <p className="text-xs text-slate-400 font-mono mt-0.5">
              Chronological anomaly score fluctuations across daily feature vectors.
            </p>
          </div>

          {/* Timeframe Selector */}
          <div className="flex items-center gap-1.5 p-1 bg-slate-900 border border-slate-800 rounded-xl">
            {[7, 30, 90, 180].map((days) => (
              <button
                key={days}
                onClick={() => setTrendDays(days)}
                className={`px-3 py-1 rounded-lg text-xs font-mono font-medium transition-colors ${
                  trendDays === days
                    ? 'bg-cyan-600/30 text-cyan-300 border border-cyan-500/40 shadow-sm'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {days}d
              </button>
            ))}
          </div>
        </div>

        {riskTrend.length > 0 ? (
          <div className="w-full h-72 pt-4">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={riskTrend} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="userRiskGradient" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#06b6d4" stopOpacity={0.0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                <XAxis
                  dataKey="date"
                  stroke="#64748b"
                  tick={{ fill: '#64748b', fontSize: 10, fontFamily: 'monospace' }}
                  tickLine={false}
                />
                <YAxis
                  stroke="#64748b"
                  domain={[0, 100]}
                  tick={{ fill: '#64748b', fontSize: 10, fontFamily: 'monospace' }}
                  tickLine={false}
                />
                <Tooltip
                  content={({ active, payload, label }) => {
                    if (active && payload && payload.length) {
                      const d = payload[0].payload;
                      return (
                        <div className="bg-slate-900 border border-slate-700 p-2.5 rounded-lg shadow-xl text-xs font-mono">
                          <p className="text-slate-400 font-semibold mb-1">Date: {label}</p>
                          <p className="text-cyan-400 font-bold">
                            Anomaly Score:{' '}
                            <span className="text-slate-100">
                              {d.anomaly_score != null ? Number(d.anomaly_score).toFixed(2) : 'No alert'}
                            </span>
                          </p>
                          <p className="text-amber-400">
                            Risk Index:{' '}
                            <span className="text-slate-100">
                              {d.risk_score != null ? Number(d.risk_score).toFixed(1) : '0.0'}
                            </span>
                          </p>
                          <p className="text-slate-400">
                            Daily Alerts: <span className="text-slate-100">{d.alert_count ?? 0}</span>
                          </p>
                        </div>
                      );
                    }
                    return null;
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="anomaly_score"
                  connectNulls
                  stroke="#06b6d4"
                  strokeWidth={2}
                  fillOpacity={1}
                  fill="url(#userRiskGradient)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <div className="h-48 flex items-center justify-center text-xs text-slate-500 font-mono">
            No historical trend records found in the specified window.
          </div>
        )}
      </div>

      {/* SECTION C & D: TOP FEATURE DEVIATIONS & BASELINE COMPARISON */}
      <div className="rounded-2xl border border-slate-800 bg-[#0d121f] p-6 shadow-xl space-y-6">
        <div>
          <h2 className="text-sm font-bold text-slate-100 font-mono flex items-center gap-2">
            <Activity className="w-4 h-4 text-purple-400" />
            <span>Top Behavioral Deviations vs. Baseline Norms</span>
          </h2>
          <p className="text-xs text-slate-400 font-mono mt-0.5">
            Features exhibiting highest z-score deviation from empirical organizational baselines.
          </p>
        </div>

        {/* Top Deviations Highlights Grid */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {deviations.slice(0, 6).map((item) => {
            const z = item.z_score;
            const isHigh = z >= 3.0;
            const isMedium = z >= 2.0;
            return (
              <div
                key={item.feature}
                className={`p-4 rounded-xl border transition-all ${
                  isHigh
                    ? 'bg-rose-950/20 border-rose-800/60'
                    : isMedium
                    ? 'bg-amber-950/20 border-amber-800/60'
                    : 'bg-slate-900/60 border-slate-800'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono font-bold text-slate-200 truncate" title={item.feature}>
                    {item.feature}
                  </span>
                  <span
                    className={`text-xs font-mono font-bold px-2 py-0.5 rounded ${
                      isHigh
                        ? 'bg-rose-500/20 text-rose-300'
                        : isMedium
                        ? 'bg-amber-500/20 text-amber-300'
                        : 'bg-cyan-500/20 text-cyan-300'
                    }`}
                  >
                    z = {z.toFixed(2)}σ
                  </span>
                </div>

                <div className="mt-3 flex items-baseline justify-between text-xs font-mono">
                  <span className="text-slate-400">Current Value:</span>
                  <span className="font-bold text-slate-100">{item.current_value.toFixed(1)}</span>
                </div>

                <div className="mt-1 flex items-baseline justify-between text-xs font-mono">
                  <span className="text-slate-500">Baseline Mean:</span>
                  <span className="text-slate-400">{item.baseline_mean.toFixed(2)} ± {item.baseline_std.toFixed(2)}</span>
                </div>

                <p
                  className="mt-2 text-[11px] font-mono text-slate-500 line-clamp-1"
                  title={item.interpretation || `${item.direction || 'NORMAL'} (${item.signal || 'LOW'})`}
                >
                  {item.interpretation ||
                    `${(item.direction || 'NORMAL').replace(/_/g, ' ')} • ${item.signal || 'LOW'} SIGNAL`}
                </p>
              </div>
            );
          })}
        </div>

        {/* Comprehensive 20-Feature Baseline Table */}
        <div className="mt-6 pt-4 border-t border-slate-800">
          <h3 className="text-xs font-mono font-bold text-slate-400 uppercase tracking-wider mb-3">
            Comprehensive 20 Production Feature Telemetry Matrix
          </h3>
          <div className="rounded-xl border border-slate-800 overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-900 text-slate-400 uppercase text-[11px] border-b border-slate-800">
                <tr>
                  <th className="py-2.5 px-4">Feature Vector</th>
                  <th className="py-2.5 px-4">Current Value</th>
                  <th className="py-2.5 px-4">Baseline Mean (μ)</th>
                  <th className="py-2.5 px-4">Baseline Std (σ)</th>
                  <th className="py-2.5 px-4">Deviation (z)</th>
                  <th className="py-2.5 px-4">Interpretation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-850">
                {baselineList && baselineList.length > 0 ? (
                  baselineList.map((feat) => {
                    const dev = deviations.find((d) => d.feature === feat.feature);
                    const z = dev ? dev.z_score : 0.0;
                    const isHigh = z >= 3.0;
                    const isMedium = z >= 2.0;
                    const meanVal = feat.mean ?? feat.baseline_mean ?? 0;
                    const stdVal = feat.std ?? feat.baseline_std ?? 0;
                    const interp = feat.change_description ?? feat.description ?? '';

                    return (
                      <tr key={feat.feature} className="hover:bg-slate-850/40 transition-colors">
                        <td className="py-2.5 px-4 font-bold text-slate-200">
                          {feat.feature}
                        </td>
                        <td className="py-2.5 px-4 font-bold text-slate-100">
                          {feat.current_value !== null && feat.current_value !== undefined
                            ? Number(feat.current_value).toFixed(2)
                            : '0.00'}
                        </td>
                        <td className="py-2.5 px-4 text-slate-400">
                          {Number(meanVal).toFixed(2)}
                        </td>
                        <td className="py-2.5 px-4 text-slate-500">
                          {Number(stdVal).toFixed(2)}
                        </td>
                        <td className="py-2.5 px-4">
                          <span
                            className={`px-1.5 py-0.5 rounded text-[11px] font-bold ${
                              isHigh
                                ? 'bg-rose-500/20 text-rose-300'
                                : isMedium
                                ? 'bg-amber-500/20 text-amber-300'
                                : 'text-slate-400'
                            }`}
                          >
                            {z > 0 ? `+${z.toFixed(2)}` : z.toFixed(2)}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 text-slate-400 text-[11px]">
                          {interp}
                        </td>
                      </tr>
                    );
                  })
                ) : (
                  <tr>
                    <td colSpan={6} className="py-4 text-center text-slate-500 font-mono">
                      No baseline metrics recorded for this entity.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Active Incident Cases for User */}
      {userCases && userCases.length > 0 && (
        <div className="rounded-2xl border border-slate-800 bg-[#0d121f] p-6 shadow-xl space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <FolderKanban className="w-4 h-4 text-cyan-400" />
              <h2 className="text-sm font-bold text-slate-100 font-mono">
                Active Incident Investigations ({userCases.length})
              </h2>
            </div>
            <Link
              to={`/cases?search=${userId}`}
              className="text-xs font-mono text-cyan-400 hover:text-cyan-300 transition-colors"
            >
              Filter in Cases Queue &rarr;
            </Link>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {userCases.map((c) => (
              <Link
                key={c.case_id}
                to={`/cases/${c.case_id}`}
                className="p-3.5 rounded-xl bg-slate-900/70 border border-slate-800 hover:border-cyan-700/60 transition-colors block group"
              >
                <div className="flex items-center justify-between mb-2">
                  <span className="text-xs font-mono font-bold text-cyan-400 group-hover:text-cyan-300">
                    {c.case_id}
                  </span>
                  <StatusBadge status={c.status} />
                </div>
                <div className="text-xs font-semibold text-slate-200 truncate mb-2">
                  {c.title}
                </div>
                <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                  <SeverityBadge severity={c.severity} />
                  <span>{c.alerts_count ?? c.related_alert_ids?.length ?? c.alert_ids?.length ?? 0} Alerts</span>
                </div>
              </Link>
            ))}
          </div>
        </div>
      )}

      {/* SECTION E & F: RELATED INCIDENTS & HISTORICAL ALERTS */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Incident Alerts Table */}
        <div className="rounded-2xl border border-slate-800 bg-[#0d121f] p-6 shadow-xl space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-bold text-slate-100 font-mono flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-400" />
                <span>Security Alerts ({alerts.length})</span>
              </h2>
              <p className="text-xs text-slate-400 font-mono mt-0.5">
                Flagged anomaly events attributed to this identity.
              </p>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 overflow-hidden">
            <div className="overflow-x-auto max-h-96">
              <table className="w-full text-left text-xs font-mono">
                <thead className="bg-slate-900 sticky top-0 text-slate-400 uppercase text-[11px] border-b border-slate-800">
                  <tr>
                    <th className="py-2.5 px-3">Date</th>
                    <th className="py-2.5 px-3">Score</th>
                    <th className="py-2.5 px-3">Severity</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 px-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-850">
                  {alerts.map((a) => (
                    <tr key={a.alert_id} className="hover:bg-slate-850/50 transition-colors">
                      <td className="py-2.5 px-3 text-slate-300 font-mono">{a.date}</td>
                      <td className="py-2.5 px-3">
                        <AnomalyScoreGauge score={a.anomaly_score} size="sm" />
                      </td>
                      <td className="py-2.5 px-3">
                        <SeverityBadge severity={a.severity} />
                      </td>
                      <td className="py-2.5 px-3">
                        <StatusBadge status={a.status} />
                      </td>
                      <td className="py-2.5 px-3 text-right">
                        <Link
                          to={`/alerts/${a.alert_id}`}
                          className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300 hover:underline"
                        >
                          <span>Triage</span>
                          <ExternalLink className="w-3 h-3" />
                        </Link>
                      </td>
                    </tr>
                  ))}
                  {alerts.length === 0 && (
                    <tr>
                      <td colSpan={5} className="py-6 text-center text-slate-500 font-mono">
                        No security alerts on record for this user.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        {/* SECTION G: CHRONOLOGICAL SECURITY TIMELINE */}
        <div className="rounded-2xl border border-slate-800 bg-[#0d121f] p-6 shadow-xl space-y-4">
          <div>
            <h2 className="text-sm font-bold text-slate-100 font-mono flex items-center gap-2">
              <Clock className="w-4 h-4 text-cyan-400" />
              <span>Chronological Security Timeline</span>
            </h2>
            <p className="text-xs text-slate-400 font-mono mt-0.5">
              Sequential activity milestones and threshold breach history.
            </p>
          </div>

          <div className="relative pl-6 space-y-4 max-h-96 overflow-y-auto pr-2 border-l border-slate-800">
            {timeline.map((item, idx) => {
              const eventAlertId = item.alert_id || item.details?.alert_id;
              const eventTime = item.timestamp || item.date;
              const eventText = item.description || item.summary;
              const isAlertEvent = item.event_type === 'ALERT' || item.event_type === 'ANOMALY_ALERT';

              return (
                <div key={item.event_id || idx} className="relative group">
                  {/* Node dot */}
                  <div
                    className={`absolute -left-[31px] top-1.5 w-3 h-3 rounded-full border-2 border-slate-900 ${
                      isAlertEvent
                        ? 'bg-rose-500 ring-2 ring-rose-500/20'
                        : item.event_type === 'STATUS_CHANGE'
                        ? 'bg-purple-500 ring-2 ring-purple-500/20'
                        : 'bg-cyan-500 ring-2 ring-cyan-500/20'
                    }`}
                  />

                  <div className="p-3 rounded-xl bg-slate-900/70 border border-slate-800 hover:border-slate-700 transition-colors">
                    <div className="flex items-center justify-between text-xs font-mono">
                      <span className="font-bold text-slate-200 flex items-center gap-1.5">
                        <span>{eventTime}</span>
                        <span className="text-[10px] text-slate-500">[{item.event_type}]</span>
                      </span>
                      {item.severity && <SeverityBadge severity={item.severity} />}
                    </div>

                    <p className="text-xs font-mono text-slate-300 mt-1.5">
                      {eventText}
                    </p>

                    {eventAlertId && (
                      <div className="mt-2 text-right">
                        <Link
                          to={`/alerts/${eventAlertId}`}
                          className="text-[11px] font-mono text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1"
                        >
                          <span>View Alert Dossier</span>
                          <ExternalLink className="w-3 h-3" />
                        </Link>
                      </div>
                    )}
                  </div>
                </div>
              );
            })}

            {timeline.length === 0 && (
              <div className="py-6 text-center text-slate-500 font-mono text-xs">
                No timeline events recorded.
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
