import React, { useMemo } from 'react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  ReferenceLine,
  ReferenceArea,
} from 'recharts';
import { useTheme } from '../../context/useTheme';

const HISTORICAL_CUTOFF_YEAR = 2015;
const CURRENT_START_YEAR = 2020;

function parseIsoYear(dateStr) {
  const year = Number(String(dateStr || '').slice(0, 4));
  return Number.isFinite(year) && year > 0 ? year : null;
}

function getEra(dateStr) {
  const year = parseIsoYear(dateStr);
  if (year && year <= HISTORICAL_CUTOFF_YEAR) return 'cert';
  if (year && year >= CURRENT_START_YEAR) return 'current';
  return 'cert';
}

function formatAxisDate(dateStr) {
  if (!dateStr) return '';
  const parsed = new Date(`${dateStr}T00:00:00Z`);
  if (Number.isNaN(parsed.getTime())) return String(dateStr);
  const month = parsed.toLocaleString('en-US', { month: 'short', timeZone: 'UTC' });
  const day = parsed.getUTCDate();
  const shortYear = String(parsed.getUTCFullYear()).slice(-2);
  return `${month} ${day} ’${shortYear}`;
}

function formatFullDate(dateStr) {
  if (!dateStr) return '';
  const parsed = new Date(`${dateStr}T00:00:00Z`);
  if (Number.isNaN(parsed.getTime())) return String(dateStr);
  return parsed.toLocaleDateString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    timeZone: 'UTC',
  });
}

function summarizeYearSpan(points) {
  if (!points.length) return '';
  const years = points.map((p) => parseIsoYear(p.date)).filter(Boolean);
  if (!years.length) return '';
  const minY = Math.min(...years);
  const maxY = Math.max(...years);
  return minY === maxY ? `${minY}` : `${minY}–${maxY}`;
}

function CustomTooltip({ active, payload, label }) {
  if (!active || !payload || !payload.length) return null;
  const era = getEra(label);
  const year = parseIsoYear(label);
  const eraLabel =
    era === 'current'
      ? `Current / Synthetic${year ? ` (${year})` : ''}`
      : `Historical CERT${year ? ` (${year})` : ''}`;

  return (
    <div
      className="bg-surface border border-border-strong p-2.5 rounded-[var(--radius-md)] text-xs font-sans"
      style={{ boxShadow: 'var(--shadow-popover)' }}
    >
      <div className="flex items-center justify-between gap-3 mb-1">
        <span className="text-fg-primary font-semibold">{formatFullDate(label)}</span>
        <span className="font-mono text-[10px] text-fg-muted">{label}</span>
      </div>
      <div className="mb-1.5 flex items-center gap-1.5 text-[11px]">
        <span
          className="inline-block h-1.5 w-1.5 rounded-full"
          style={{
            backgroundColor: era === 'current' ? 'var(--status-medium)' : 'var(--accent)',
          }}
        />
        <span className="text-fg-secondary">{eraLabel}</span>
      </div>
      <p className="text-accent font-medium tabular-nums">
        Anomalous Events:{' '}
        <span className="font-mono font-semibold text-fg-primary">{payload[0].value}</span>
      </p>
    </div>
  );
}

export default function AlertTrendChart({ data = [] }) {
  const { isDark } = useTheme();

  const { chartData, certPoints, currentPoints } = useMemo(() => {
    const ordered = [...(data || [])].sort((a, b) =>
      String(a?.date || '').localeCompare(String(b?.date || ''))
    );
    const cert = ordered.filter((d) => getEra(d?.date) === 'cert');
    const current = ordered.filter((d) => getEra(d?.date) === 'current');
    return {
      chartData: ordered,
      certPoints: cert,
      currentPoints: current,
    };
  }, [data]);

  if (!chartData.length) {
    return (
      <div className="h-64 flex items-center justify-center text-xs text-fg-muted font-sans">
        No chronological alert data available.
      </div>
    );
  }

  const gridColor = isDark ? '#263642' : '#dce5ea';
  const axisColor = isDark ? '#8598a6' : '#536671';
  const strokeColor = isDark ? '#20B8A6' : '#087F75';
  const currentStrokeColor = isDark ? '#F59E0B' : '#D97706';
  const currentLabelColor = isDark ? '#F59E0B' : '#A16207';
  const currentBandFill = isDark ? 'rgba(245, 158, 11, 0.08)' : 'rgba(217, 119, 6, 0.08)';

  const hasMixedEras = certPoints.length > 0 && currentPoints.length > 0;
  const currentStart = currentPoints[0]?.date;
  const currentEnd = currentPoints[currentPoints.length - 1]?.date;
  const certSpan = summarizeYearSpan(certPoints);
  const currentSpan = summarizeYearSpan(currentPoints);
  const currentStartIndex = currentStart
    ? chartData.findIndex((d) => d.date === currentStart)
    : -1;
  const placeReferenceLabelLeft =
    currentStartIndex >= 0 &&
    currentStartIndex / Math.max(1, chartData.length - 1) >= 0.4;

  const renderEraDot = (props) => {
    const { cx, cy, index, payload } = props;
    if (cx == null || cy == null) return null;
    const isModern = getEra(payload?.date) === 'current';
    if (!isModern) {
      return <circle key={`dot-${index}`} cx={cx} cy={cy} r={0} fill="none" />;
    }
    return (
      <circle
        key={`dot-${index}`}
        cx={cx}
        cy={cy}
        r={3.5}
        fill={currentStrokeColor}
        stroke={isDark ? '#192630' : '#FFFFFF'}
        strokeWidth={1.5}
      />
    );
  };

  return (
    <div className="space-y-3">
      {/* Telemetry Era Strip */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-sans text-fg-secondary">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          {certPoints.length > 0 && (
            <span className="inline-flex items-center gap-1.5">
              <span
                className="h-2 w-2 rounded-full shrink-0"
                style={{ backgroundColor: strokeColor }}
              />
              <span>
                Historical CERT ({certSpan}):{' '}
                <strong className="font-mono text-fg-primary tabular-nums">{certPoints.length}d</strong>
              </span>
            </span>
          )}
          {currentPoints.length > 0 && (
            <span className="inline-flex items-center gap-1.5">
              <span
                className="h-2 w-2 rounded-full shrink-0"
                style={{ backgroundColor: currentStrokeColor }}
              />
              <span>
                Current / Synthetic ({currentSpan}):{' '}
                <strong className="font-mono text-fg-primary tabular-nums">{currentPoints.length}d</strong>
              </span>
            </span>
          )}
        </div>
        {hasMixedEras && (
          <span className="text-[11px] text-fg-muted">
            Dashed divider separates CERT archive from {currentSpan} window
          </span>
        )}
      </div>

      <div className="w-full min-w-0 h-64">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={chartData} margin={{ top: 16, right: 24, left: -8, bottom: 4 }}>
            <defs>
              <linearGradient id="alertAreaGradient" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor={strokeColor} stopOpacity={isDark ? 0.28 : 0.2} />
                <stop offset="95%" stopColor={strokeColor} stopOpacity={0.0} />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke={gridColor} vertical={false} />
            {hasMixedEras && currentPoints.length > 1 && (
              <ReferenceArea
                x1={currentStart}
                x2={currentEnd}
                fill={currentBandFill}
                strokeOpacity={0}
              />
            )}
            <XAxis
              dataKey="date"
              stroke={axisColor}
              tickFormatter={formatAxisDate}
              minTickGap={48}
              tickMargin={8}
              padding={{ left: 12, right: 16 }}
              tick={{ fill: axisColor, fontSize: 10, fontFamily: 'var(--font-geist-mono)' }}
              tickLine={false}
              axisLine={{ stroke: gridColor }}
            />
            <YAxis
              stroke={axisColor}
              tick={{ fill: axisColor, fontSize: 10, fontFamily: 'var(--font-geist-mono)' }}
              tickLine={false}
              axisLine={false}
              allowDecimals={false}
            />
            <Tooltip content={<CustomTooltip />} />
            {hasMixedEras && currentStart && (
              <ReferenceLine
                x={currentStart}
                stroke={currentStrokeColor}
                strokeDasharray="4 4"
                strokeWidth={1.5}
                label={{
                  value: `${currentSpan} Telemetry`,
                  position: placeReferenceLabelLeft ? 'insideTopRight' : 'insideTopLeft',
                  offset: 8,
                  fill: currentLabelColor,
                  fontSize: 10,
                  fontWeight: 500,
                  fontFamily: 'var(--font-geist-sans)',
                }}
              />
            )}
            <Area
              type="monotone"
              dataKey="count"
              stroke={strokeColor}
              strokeWidth={2}
              fillOpacity={1}
              fill="url(#alertAreaGradient)"
              dot={currentPoints.length > 0 ? renderEraDot : false}
              activeDot={{ r: 5 }}
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
