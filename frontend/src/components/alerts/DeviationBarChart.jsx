import React from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';
import { useTheme } from '../../context/useTheme';

function ChartTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  const item = payload[0]?.payload;
  const zScore = item?.zScore ?? 0;

  return (
    <div
      className="rounded-[var(--radius-md)] border border-border-strong bg-surface-elevated px-3 py-2 text-xs"
      style={{ boxShadow: 'var(--shadow-popover)' }}
    >
      <p className="font-semibold text-fg-primary mb-1">{label}</p>
      <div className="space-y-0.5 tabular-nums">
        {payload.map((entry) => (
          <div key={entry.dataKey} className="flex items-center justify-between gap-4">
            <span className="flex items-center gap-1.5 text-fg-secondary">
              <span
                className="inline-block h-2 w-2 rounded-full"
                style={{ backgroundColor: entry.color }}
              />
              {entry.name}
            </span>
            <span className="font-mono font-medium text-fg-primary">
              {Number(entry.value ?? 0).toFixed(2)}
            </span>
          </div>
        ))}
        <div className="flex items-center justify-between gap-4 pt-1 mt-1 border-t border-border-subtle">
          <span className="text-fg-muted">Z-Score</span>
          <span
            className="font-mono font-semibold"
            style={{
              color:
                Math.abs(zScore) >= 3
                  ? 'var(--status-critical)'
                  : Math.abs(zScore) >= 2
                  ? 'var(--status-high)'
                  : 'var(--status-info)',
            }}
          >
            {zScore >= 0 ? `+${zScore.toFixed(2)}` : zScore.toFixed(2)}σ
          </span>
        </div>
      </div>
    </div>
  );
}

export function DeviationBarChart({ deviations = [] }) {
  const { isDark } = useTheme();

  if (!deviations || !deviations.length) {
    return (
      <div className="flex h-64 items-center justify-center rounded-[var(--radius-md)] border border-dashed border-border-subtle text-xs text-fg-muted">
        No feature deviation telemetry available for this alert.
      </div>
    );
  }

  const chartData = deviations.slice(0, 6).map((d) => ({
    feature: (d.feature || d.feature_name || 'metric')
      .replace(/_/g, ' ')
      .replace(/\b\w/g, (c) => c.toUpperCase()),
    observed: Number((d.value ?? d.observed_value ?? 0).toFixed(2)),
    baseline: Number((d.baseline_mean ?? 0).toFixed(2)),
    zScore: Number((d.z_score ?? 0).toFixed(2)),
  }));

  const gridStroke = isDark ? '#263642' : '#DCE5EA';
  const tickColor = isDark ? '#9AAAB5' : '#536671';
  const observedFill = isDark ? '#20B8A6' : '#087F75';
  const baselineFill = isDark ? '#4F6270' : '#94A3B8';

  return (
    <div className="h-64 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart
          data={chartData}
          layout="vertical"
          margin={{ top: 6, right: 20, left: 10, bottom: 6 }}
          barCategoryGap="24%"
        >
          <CartesianGrid strokeDasharray="3 3" stroke={gridStroke} horizontal={false} />
          <XAxis
            type="number"
            tick={{ fill: tickColor, fontSize: 11, fontFamily: 'var(--font-geist-mono)' }}
            axisLine={{ stroke: gridStroke }}
            tickLine={false}
          />
          <YAxis
            dataKey="feature"
            type="category"
            width={136}
            tick={{ fill: tickColor, fontSize: 11, fontFamily: 'var(--font-geist-sans)' }}
            axisLine={{ stroke: gridStroke }}
            tickLine={false}
          />
          <Tooltip
            content={<ChartTooltip />}
            cursor={{ fill: isDark ? 'rgba(255,255,255,0.03)' : 'rgba(15,23,42,0.04)' }}
          />
          <Legend
            wrapperStyle={{
              fontSize: 11,
              color: tickColor,
              paddingTop: 6,
              fontFamily: 'var(--font-geist-sans)',
            }}
            iconType="square"
            iconSize={8}
          />
          <Bar
            dataKey="observed"
            name="Observed Value"
            fill={observedFill}
            radius={[0, 4, 4, 0]}
            maxBarSize={14}
          />
          <Bar
            dataKey="baseline"
            name="Population Mean"
            fill={baselineFill}
            radius={[0, 4, 4, 0]}
            maxBarSize={14}
          />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export default DeviationBarChart;
