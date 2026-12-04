import React, { useState, useEffect } from 'react';
import { Menu, Activity, Database, Sparkles, Clock, RefreshCw, LogOut } from 'lucide-react';
import { getHealth } from '../../services/api';
import { useAuth } from '../../context/useAuth';

export default function Topbar({ onMenuClick }) {
  const [health, setHealth] = useState(null);
  const [loading, setLoading] = useState(false);
  const [utcTime, setUtcTime] = useState('');
  const { user, logout } = useAuth();

  const fetchHealth = async () => {
    try {
      setLoading(true);
      const data = await getHealth();
      setHealth(data);
    } catch {
      setHealth({
        status: 'degraded',
        ml_model: false,
        mongodb: false,
        gemini: false,
      });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) fetchHealth();
    });
    const interval = setInterval(fetchHealth, 30000); // 30s poll
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, []);

  useEffect(() => {
    const updateClock = () => {
      const now = new Date();
      setUtcTime(now.toUTCString().replace('GMT', 'UTC'));
    };
    updateClock();
    const clockInterval = setInterval(updateClock, 1000);
    return () => clearInterval(clockInterval);
  }, []);

  const getRoleBadgeClass = (role) => {
    switch (role?.toUpperCase()) {
      case 'ADMIN':
        return 'bg-purple-500/15 text-purple-300 border-purple-500/40';
      case 'ANALYST':
        return 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40';
      case 'VIEWER':
      default:
        return 'bg-slate-700/30 text-slate-300 border-slate-700';
    }
  };

  return (
    <header className="h-16 bg-[#0a0e1a]/90 backdrop-blur-md border-b border-slate-800/80 px-4 lg:px-6 flex items-center justify-between sticky top-0 z-30">
      {/* Left: Mobile Toggle & Page Context */}
      <div className="flex items-center gap-3">
        <button
          onClick={onMenuClick}
          className="p-2 text-slate-400 hover:text-slate-200 hover:bg-slate-800 rounded-lg lg:hidden cursor-pointer"
          aria-label="Toggle Navigation"
        >
          <Menu className="w-5 h-5" />
        </button>

        <div className="hidden sm:flex items-center gap-2 text-xs font-mono text-slate-400">
          <span className="w-2 h-2 rounded-full bg-cyan-400 animate-ping" />
          <span className="text-slate-300 font-semibold">SOC MONITOR</span>
          <span className="text-slate-600">/</span>
          <span>CERT R4.2 TELEMETRY</span>
        </div>
      </div>

      {/* Right: Health Telemetry Badges, Clock & User Profile */}
      <div className="flex items-center gap-2 sm:gap-4">
        {/* UTC Clock */}
        <div className="hidden xl:flex items-center gap-1.5 text-[11px] font-mono text-slate-400 bg-slate-900/60 px-2.5 py-1 rounded border border-slate-800">
          <Clock className="w-3.5 h-3.5 text-slate-500" />
          <span>{utcTime || 'UTC Live'}</span>
        </div>

        {/* Live Service Indicators */}
        <div className="hidden md:flex items-center gap-1.5 sm:gap-2">
          {/* ML Model Status */}
          <div
            className="flex items-center gap-1.5 px-2 py-1 rounded bg-slate-900/80 border border-slate-800 text-[11px] font-mono"
            title="Isolation Forest Detection Model"
          >
            <Activity className="w-3.5 h-3.5 text-cyan-400" />
            <span className="hidden sm:inline text-slate-400">ML:</span>
            <span
              className={health?.ml_model ? 'text-emerald-400 font-semibold' : 'text-red-400'}
            >
              {health?.ml_model ? 'ONLINE' : 'OFFLINE'}
            </span>
          </div>

          {/* MongoDB Status */}
          <div
            className="flex items-center gap-1.5 px-2 py-1 rounded bg-slate-900/80 border border-slate-800 text-[11px] font-mono"
            title="MongoDB Data Store"
          >
            <Database className="w-3.5 h-3.5 text-cyan-400" />
            <span className="hidden sm:inline text-slate-400">DB:</span>
            <span
              className={health?.mongodb ? 'text-emerald-400 font-semibold' : 'text-red-400'}
            >
              {health?.mongodb ? 'CONNECTED' : 'DISCONNECTED'}
            </span>
          </div>

          {/* Gemini AI Status */}
          <div
            className="flex items-center gap-1.5 px-2 py-1 rounded bg-slate-900/80 border border-slate-800 text-[11px] font-mono"
            title="Gemini AI Threat Reasoning Engine"
          >
            <Sparkles className="w-3.5 h-3.5 text-purple-400" />
            <span className="hidden sm:inline text-slate-400">AI:</span>
            <span
              className={
                health?.gemini || health?.gemini_configured
                  ? 'text-purple-300 font-semibold'
                  : 'text-amber-400'
              }
            >
              {health?.gemini || health?.gemini_configured ? 'GEMINI' : 'FALLBACK'}
            </span>
          </div>

          {/* Refresh Button */}
          <button
            onClick={fetchHealth}
            disabled={loading}
            className="p-1.5 text-slate-400 hover:text-slate-200 hover:bg-slate-850 rounded border border-slate-800 transition-colors cursor-pointer"
            title="Refresh System Health"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
          </button>
        </div>

        {/* User Profile & Role Info */}
        {user && (
          <div className="flex items-center gap-2 pl-2 border-l border-slate-800">
            <div className="flex flex-col items-end text-right">
              <div className="flex items-center gap-1.5">
                <span className="text-xs font-medium text-slate-200">{user.name || user.email}</span>
                <span
                  className={`text-[10px] font-mono uppercase px-1.5 py-0.5 rounded border font-semibold ${getRoleBadgeClass(
                    user.role
                  )}`}
                >
                  {user.role || 'ANALYST'}
                </span>
              </div>
              <span className="text-[10px] text-slate-400 font-mono hidden sm:inline">
                {user.email}
              </span>
            </div>

            <button
              onClick={logout}
              className="p-1.5 text-slate-400 hover:text-rose-400 hover:bg-rose-500/10 rounded-lg border border-slate-800 hover:border-rose-500/30 transition-colors cursor-pointer"
              title="Sign Out of Session"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        )}
      </div>
    </header>
  );
}
