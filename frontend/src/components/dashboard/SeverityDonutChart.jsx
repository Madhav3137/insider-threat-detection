import React from 'react';
import {
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Tooltip,
  Legend,
} from 'recharts';
import { useTheme } from '../../context/useTheme';

function CustomTooltip({ active, payload }) {
  if (active && payload && payload.length) {
    const data = payload[0];
    return (
      <div className="bg-surface border border-border-strong px-3 py-2 rounded-[var(--radius-md)] shadow-[var(--shadow-popover)] text-xs font-sans flex items-center gap-2">
        <span
          className="inline-block h-2 w-2 rounded-full shrink-0"
          style={{ backgroundColor: data.payload.fill }}
          aria-hidden="true"
        />
        <span className="font-semibold text-fg-primary">{data.name}:</span>
        <span className="text-fg-secondary font-mono font-semibold tabular-nums">
          {data.value} alerts
        </span>
      </div>
    );
  }
  return null;
}

export default function SeverityDonutChart({ stats }) {
  const { isDark } = useTheme();

  const colors = isDark
    ? {
        Critical: '#f87171',
        High: '#fb923c',
        Medium: '#fbbf24',
        Low: '#34d399',
      }
    : {
        Critical: '#dc2626',
        High: '#ea580c',
        Medium: '#d97706',
        Low: '#16a34a',
      };

  const highSev = stats?.high_severity || 0;
  const medSev = stats?.medium_severity || 0;
  const lowSev = stats?.low_severity || 0;

  const data = [
    { name: 'Critical', value: Math.round(highSev * 0.4), fill: colors.Critical },
    { name: 'High', value: Math.round(highSev * 0.6), fill: colors.High },
    { name: 'Medium', value: medSev, fill: colors.Medium },
    { name: 'Low', value: lowSev, fill: colors.Low },
  ].filter((item) => item.value > 0);

  if (data.length === 0) {
    return (
      <div className="h-64 flex items-center justify-center text-xs text-fg-muted font-sans">
        No severity data available.
      </div>
    );
  }

  const cellStroke = isDark ? '#192630' : '#ffffff';

  return (
    <div className="w-full min-w-0 h-72">
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Tooltip content={<CustomTooltip />} />
          <Legend
            verticalAlign="bottom"
            iconSize={10}
            wrapperStyle={{ fontSize: '12px', lineHeight: '18px', paddingTop: '4px' }}
            formatter={(value) => (
              <span className="text-xs font-sans font-medium text-fg-secondary">{value}</span>
            )}
          />
          <Pie
            data={data}
            cx="50%"
            cy="45%"
            innerRadius={56}
            outerRadius={84}
            paddingAngle={3}
            dataKey="value"
          >
            {data.map((entry, index) => (
              <Cell key={`cell-${index}`} fill={entry.fill} stroke={cellStroke} strokeWidth={2} />
            ))}
          </Pie>
        </PieChart>
      </ResponsiveContainer>
    </div>
  );
}
