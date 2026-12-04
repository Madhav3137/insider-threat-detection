import React, { useState, useEffect } from 'react';
import { RefreshCw } from 'lucide-react';
import { getAlertStats } from '../services/api';
import AlertTrendChart from '../components/dashboard/AlertTrendChart';
import SeverityDonutChart from '../components/dashboard/SeverityDonutChart';
import ErrorAlert from '../components/common/ErrorAlert';
import { LoadingSpinner } from '../components/common/LoadingSkeleton';

export default function AnalyticsPage() {
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchStats = async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await getAlertStats();
      setStats(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) fetchStats();
    });
    return () => {
      cancelled = true;
    };
  }, []);

  if (loading) {
    return <LoadingSpinner text="Computing behavioral analytics & timeline series..." size="lg" />;
  }

  if (error) {
    return <ErrorAlert title="Analytics Load Error" message={error} onRetry={fetchStats} />;
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl sm:text-2xl font-black text-slate-100 font-mono tracking-tight flex items-center gap-2">
            <span>Threat Intelligence & Analytics</span>
            <span className="text-xs px-2 py-0.5 rounded bg-purple-950/80 border border-purple-800 text-purple-300 font-mono">
              Aggregations
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1 font-mono">
            Longitudinal anomaly patterns and risk cluster breakdowns
          </p>
        </div>

        <button
          onClick={fetchStats}
          className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-mono border border-slate-700 transition-colors cursor-pointer"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Refresh</span>
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#0d121f] shadow-lg">
          <h2 className="text-sm font-bold text-slate-100 font-mono uppercase tracking-wide mb-1">
            Temporal Threat Spike Distribution
          </h2>
          <p className="text-[11px] text-slate-400 font-mono mb-4">
            Daily frequency of multivariate outliers identified in evaluation split
          </p>
          <AlertTrendChart data={stats?.alerts_by_date || []} />
        </div>

        <div className="p-5 rounded-xl border border-slate-800 bg-[#0d121f] shadow-lg">
          <h2 className="text-sm font-bold text-slate-100 font-mono uppercase tracking-wide mb-1">
            Threat Severity Partition
          </h2>
          <p className="text-[11px] text-slate-400 font-mono mb-4">
            Proportion of alerts requiring immediate Tier 2 escalation
          </p>
          <SeverityDonutChart stats={stats} />
        </div>
      </div>
    </div>
  );
}
