import React from 'react';
import {
  FolderKanban,
  AlertCircle,
  Clock,
  AlertTriangle,
  CheckCircle2,
} from 'lucide-react';

export default function CaseStats({ stats, loading = false }) {
  const cards = [
    {
      title: 'Total Cases',
      value: stats?.total_cases ?? 0,
      icon: FolderKanban,
      color: 'cyan',
      textColor: 'text-cyan-400',
      bgColor: 'bg-cyan-950/40',
      borderColor: 'border-cyan-800/60',
      subtext: 'All tracked incidents',
    },
    {
      title: 'Open Cases',
      value: stats?.open_cases ?? stats?.by_status?.OPEN ?? 0,
      icon: AlertCircle,
      color: 'rose',
      textColor: 'text-rose-400',
      bgColor: 'bg-rose-950/40',
      borderColor: 'border-rose-800/60',
      subtext: 'Awaiting analyst triage',
    },
    {
      title: 'Investigating',
      value: stats?.investigating_cases ?? stats?.by_status?.INVESTIGATING ?? 0,
      icon: Clock,
      color: 'blue',
      textColor: 'text-blue-400',
      bgColor: 'bg-blue-950/40',
      borderColor: 'border-blue-800/60',
      subtext: 'Active analyst analysis',
    },
    {
      title: 'Critical Cases',
      value: stats?.critical_cases ?? stats?.by_severity?.CRITICAL ?? 0,
      icon: AlertTriangle,
      color: 'red',
      textColor: 'text-red-400',
      bgColor: 'bg-red-950/40',
      borderColor: 'border-red-800/60',
      subtext: 'Highest risk priority',
    },
    {
      title: 'Resolved',
      value: stats?.resolved_cases ?? stats?.by_status?.RESOLVED ?? 0,
      icon: CheckCircle2,
      color: 'emerald',
      textColor: 'text-emerald-400',
      bgColor: 'bg-emerald-950/40',
      borderColor: 'border-emerald-800/60',
      subtext: 'Findings classified',
    },
  ];

  if (loading && !stats) {
    return (
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-3 sm:gap-4">
        {[...Array(5)].map((_, i) => (
          <div
            key={i}
            className="h-24 rounded-lg bg-slate-900/60 border border-slate-800 animate-pulse"
          />
        ))}
      </div>
    );
  }

  return (
    <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-3 sm:gap-4">
      {cards.map((card) => {
        const Icon = card.icon;
        return (
          <div
            key={card.title}
            className={`p-4 rounded-lg border ${card.bgColor} ${card.borderColor} flex flex-col justify-between transition-all hover:scale-[1.01]`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-mono font-medium text-slate-400 truncate">
                {card.title}
              </span>
              <Icon className={`w-4 h-4 ${card.textColor}`} />
            </div>
            <div className="mt-2 flex items-baseline justify-between">
              <span className="text-2xl font-black font-mono text-slate-100 tracking-tight">
                {card.value}
              </span>
              <span className="text-[10px] text-slate-500 font-mono hidden sm:inline">
                {card.subtext}
              </span>
            </div>
          </div>
        );
      })}
    </div>
  );
}
