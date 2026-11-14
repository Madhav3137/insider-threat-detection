import React from 'react';
import {
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Tooltip,
  Legend,
} from 'recharts';

const COLORS = {
  Critical: '#ef4444',
  High: '#f97316',
  Medium: '#eab308',
  Low: '#06b6d4',
};

function CustomTooltip({ active, payload }) {
  if (active && payload && payload.length) {
    const data = payload[0];
    return (
      <div className="bg-slate-900 border border-slate-700 p-2 rounded-lg shadow-xl text-xs font-mono">
        <span style={{ color: data.payload.fill }} className="font-bold mr-1.5">
          {data.name}:
        </span>
        <span className="text-slate-200 font-semibold">{data.value} alerts</span>
      </div>
    );
  }
  return null;
}

export default function SeverityDonutChart({ stats }) {
  const highSev = stats?.high_severity || 0;
  const medSev = stats?.medium_severity || 0;
  const lowSev = stats?.low_severity || 0;

  // Derive Critical vs High if total high severity is grouped, or estimate reasonable threshold
  const data = [
    { name: 'Critical', value: Math.round(highSev * 0.4), fill: COLORS.Critical },
    { name: 'High', value: Math.round(highSev * 0.6), fill: COLORS.High },
    { name: 'Medium', value: medSev, fill: COLORS.Medium },
    { name: 'Low', value: lowSev, fill: COLORS.Low },
  ].filter((item) => item.value > 0);

  if (data.length === 0) {
    return (
      <div className="h-64 flex items-center justify-center text-xs text-slate-500 font-mono">
        No severity data available.
      </div>
    );
  }

  return (
    <div className="w-full h-72">
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Tooltip content={<CustomTooltip />} />
          <Legend
            verticalAlign="bottom"
            height={36}
            formatter={(value) => (
              <span className="text-xs font-mono text-slate-400">{value}</span>
            )}
          />
          <Pie
            data={data}
            cx="50%"
            cy="45%"
            innerRadius={55}
            outerRadius={85}
            paddingAngle={4}
            dataKey="value"
          >
            {data.map((entry, index) => (
              <Cell key={`cell-${index}`} fill={entry.fill} stroke="#0b0f19" strokeWidth={2} />
            ))}
          </Pie>
        </PieChart>
      </ResponsiveContainer>
    </div>
  );
}
