import React from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  Legend,
  CartesianGrid,
} from 'recharts';

function CustomTooltip({ active, payload, label }) {
  if (active && payload && payload.length) {
    const observed = payload.find((p) => p.dataKey === 'observed')?.value;
    const baseline = payload.find((p) => p.dataKey === 'baseline')?.value;
    const zScore = payload[0]?.payload?.zScore;

    return (
      <div className="bg-slate-900 border border-slate-700 p-2.5 rounded-lg shadow-xl text-xs font-mono">
        <p className="text-cyan-400 font-bold mb-1">{label}</p>
        <div className="space-y-0.5">
          <p className="text-slate-300">
            Observed Value: <span className="font-bold text-white">{observed}</span>
          </p>
          <p className="text-slate-400">
            Baseline Mean: <span className="font-bold text-slate-300">{baseline}</span>
          </p>
          {zScore !== undefined && (
            <p className="text-orange-400 font-semibold mt-1">
              Statistical Deviation: +{Number(zScore).toFixed(2)}σ
            </p>
          )}
        </div>
      </div>
    );
  }
  return null;
}

export default function DeviationBarChart({ deviations = [] }) {
  if (!deviations || deviations.length === 0) {
    return (
      <div className="h-60 flex items-center justify-center text-xs text-slate-500 font-mono">
        No behavioral deviations available for visualization.
      </div>
    );
  }

  // Format data for horizontal comparison
  const chartData = deviations.slice(0, 6).map((d) => ({
    featureName: d.feature.replace(/_/g, ' '),
    observed: Number(d.value) || 0,
    baseline: Number(d.baseline_mean) || 0,
    zScore: Number(d.z_score) || 0,
  }));

  return (
    <div className="w-full h-64">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart
          data={chartData}
          layout="vertical"
          margin={{ top: 5, right: 30, left: 60, bottom: 5 }}
        >
          <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" horizontal={false} />
          <XAxis
            type="number"
            stroke="#64748b"
            tick={{ fill: '#64748b', fontSize: 10, fontFamily: 'monospace' }}
            tickLine={false}
          />
          <YAxis
            type="category"
            dataKey="featureName"
            stroke="#94a3b8"
            tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
            tickLine={false}
            width={120}
          />
          <Tooltip content={<CustomTooltip />} />
          <Legend
            verticalAlign="top"
            height={30}
            formatter={(value) => (
              <span className="text-xs font-mono text-slate-400">{value}</span>
            )}
          />
          <Bar
            dataKey="observed"
            fill="#06b6d4"
            name="Observed Daily Count"
            radius={[0, 4, 4, 0]}
          />
          <Bar
            dataKey="baseline"
            fill="#475569"
            name="Population Baseline Mean"
            radius={[0, 4, 4, 0]}
          />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
