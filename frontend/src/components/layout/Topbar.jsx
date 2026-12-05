import React, { useState, useEffect, useRef, useMemo } from 'react';
import { Link, useLocation } from 'react-router-dom';
import {
  Menu,
  Activity,
  Database,
  Sparkles,
  RefreshCw,
  LogOut,
  Sun,
  Moon,
  ChevronRight,
  ChevronDown,
  Settings,
} from 'lucide-react';
import { getHealth } from '../../services/api';
import { useAuth } from '../../context/useAuth';
import { useTheme } from '../../context/useTheme';
import { Badge } from '../ui/Badge';
import { IconButton } from '../ui/Button';

const ROUTE_META = {
  dashboard: { section: 'SOC Operations', title: 'Dashboard' },
  alerts: { section: 'SOC Operations', title: 'Alerts Queue', detailPrefix: 'Alert' },
  cases: { section: 'SOC Operations', title: 'Cases & Incidents', detailPrefix: 'Case' },
  ingestion: { section: 'Telemetry & Simulation', title: 'Data Ingestion' },
  simulator: { section: 'Telemetry & Simulation', title: 'Threat Simulator' },
  users: { section: 'Intelligence & Governance', title: 'User Directory', detailPrefix: 'Profile' },
  analytics: { section: 'Intelligence & Governance', title: 'Analytics' },
  model: { section: 'Intelligence & Governance', title: 'ML Pipeline' },
  settings: { section: 'Intelligence & Governance', title: 'Settings' },
};

function getInitials(name, email) {
  const source = (name || email || 'OP').trim();
  const parts = source.split(/\s+/);
  if (parts.length >= 2) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  }
  return source.slice(0, 2).toUpperCase();
}

export default function Topbar({ onMenuClick }) {
  const [health, setHealth] = useState(null);
  const [loading, setLoading] = useState(false);
  const [utcTime, setUtcTime] = useState('');
  const [menuOpen, setMenuOpen] = useState(false);
  const menuRef = useRef(null);

  const location = useLocation();
  const { user, logout } = useAuth();
  const { theme, isDark, toggleTheme } = useTheme();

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
        gemini_configured: false,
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
    const interval = setInterval(fetchHealth, 30000);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, []);

  useEffect(() => {
    const updateClock = () => {
      const now = new Date();
      setUtcTime(now.toISOString().slice(11, 19) + ' UTC');
    };
    updateClock();
    const clockInterval = setInterval(updateClock, 1000);
    return () => clearInterval(clockInterval);
  }, []);

  useEffect(() => {
    if (!menuOpen) return undefined;
    const handleClickOutside = (e) => {
      if (menuRef.current && !menuRef.current.contains(e.target)) {
        setMenuOpen(false);
      }
    };
    const handleEscape = (e) => {
      if (e.key === 'Escape') setMenuOpen(false);
    };
    window.addEventListener('mousedown', handleClickOutside);
    window.addEventListener('keydown', handleEscape);
    return () => {
      window.removeEventListener('mousedown', handleClickOutside);
      window.removeEventListener('keydown', handleEscape);
    };
  }, [menuOpen]);

  const breadcrumbs = useMemo(() => {
    const segments = location.pathname.split('/').filter(Boolean);
    const rootKey = segments[0] || 'dashboard';
    const meta = ROUTE_META[rootKey] || { section: 'SentinelAI', title: 'Workspace' };
    const crumbs = [{ label: meta.section, to: null }];

    if (segments[1]) {
      crumbs.push({ label: meta.title, to: `/${rootKey}` });
      crumbs.push({
        label: decodeURIComponent(segments[1]),
        to: null,
        mono: true,
      });
    } else {
      crumbs.push({ label: meta.title, to: null });
    }
    return crumbs;
  }, [location.pathname]);

  const getRoleVariant = (role) => {
    switch (role?.toUpperCase()) {
      case 'ADMIN':
        return 'teal';
      case 'ANALYST':
        return 'info';
      case 'VIEWER':
      default:
        return 'neutral';
    }
  };

  const isGeminiReady = Boolean(health?.gemini || health?.gemini_configured);
  const aiFallbackActive = Boolean(health?.ai_fallback_active || health?.ai_status === 'fallback');

  return (
    <header className="h-16 bg-surface/95 backdrop-blur-sm border-b border-border-subtle px-4 lg:px-6 flex items-center justify-between gap-3 sticky top-0 z-30">
      {/* Left: Mobile Drawer Trigger + Route Breadcrumbs */}
      <div className="flex items-center gap-3 min-w-0">
        <IconButton
          onClick={onMenuClick}
          className="lg:hidden"
          aria-label="Open navigation menu"
        >
          <Menu className="w-5 h-5" />
        </IconButton>

        <nav aria-label="Breadcrumb" className="flex items-center gap-1.5 text-xs min-w-0">
          <span className="hidden sm:inline font-semibold text-fg-primary shrink-0">
            SentinelAI
          </span>
          {breadcrumbs.map((crumb, idx) => (
            <React.Fragment key={`${crumb.label}-${idx}`}>
              <ChevronRight
                className={`w-3.5 h-3.5 text-fg-muted shrink-0 ${idx === 0 ? 'hidden sm:inline' : ''}`}
                aria-hidden="true"
              />
              {crumb.to ? (
                <Link
                  to={crumb.to}
                  className="text-fg-secondary hover:text-fg-primary transition-colors truncate"
                >
                  {crumb.label}
                </Link>
              ) : (
                <span
                  className={`truncate ${
                    idx === 0
                      ? 'hidden sm:inline text-fg-muted'
                      : 'font-semibold text-fg-primary'
                  } ${crumb.mono ? 'font-mono' : ''}`}
                >
                  {crumb.label}
                </span>
              )}
            </React.Fragment>
          ))}
        </nav>
      </div>

      {/* Right: Health Status, UTC Clock, Theme Switcher, Operator Profile */}
      <div className="flex items-center gap-2 shrink-0">
        {/* Live UTC Clock */}
        <div
          className="hidden xl:flex items-center px-2.5 h-8 rounded-[var(--radius-md)] bg-surface-secondary border border-border-subtle text-[11px] font-mono tabular-nums text-fg-secondary"
          title="Coordinated Universal Time"
        >
          {utcTime || '00:00:00 UTC'}
        </div>

        {/* Service Health Badges */}
        <div className="hidden md:flex items-center gap-1.5">
          <div
            className="flex items-center gap-1.5 px-2.5 h-8 rounded-[var(--radius-md)] bg-surface-secondary border border-border-subtle text-[11px] font-mono"
            title="Isolation Forest Detection Model"
          >
            <Activity className="w-3.5 h-3.5 text-accent shrink-0" aria-hidden="true" />
            <span className="text-fg-muted hidden lg:inline">ML</span>
            <span
              className={
                health?.ml_model
                  ? 'text-[var(--status-low)] font-semibold'
                  : 'text-[var(--status-critical)] font-semibold'
              }
            >
              {health?.ml_model ? 'ONLINE' : 'OFFLINE'}
            </span>
          </div>

          <div
            className="flex items-center gap-1.5 px-2.5 h-8 rounded-[var(--radius-md)] bg-surface-secondary border border-border-subtle text-[11px] font-mono"
            title="MongoDB Persistence Store"
          >
            <Database className="w-3.5 h-3.5 text-accent shrink-0" aria-hidden="true" />
            <span className="text-fg-muted hidden lg:inline">DB</span>
            <span
              className={
                health?.mongodb
                  ? 'text-[var(--status-low)] font-semibold'
                  : 'text-[var(--status-critical)] font-semibold'
              }
            >
              {health?.mongodb ? 'UP' : 'DOWN'}
            </span>
          </div>

          <div
            className="flex items-center gap-1.5 px-2.5 h-8 rounded-[var(--radius-md)] bg-surface-secondary border border-border-subtle text-[11px] font-mono"
            title={
              health?.ai_model
                ? `AI Engine: ${health.ai_model} (${isGeminiReady && !aiFallbackActive ? 'Live' : 'Fallback'})`
                : 'Gemini AI Threat Reasoning Engine'
            }
          >
            <Sparkles className="w-3.5 h-3.5 text-accent shrink-0" aria-hidden="true" />
            <span className="text-fg-muted hidden lg:inline">AI</span>
            <span
              className={
                isGeminiReady && !aiFallbackActive
                  ? 'text-accent font-semibold'
                  : 'text-[var(--status-medium)] font-semibold'
              }
            >
              {isGeminiReady && !aiFallbackActive ? 'GEMINI' : 'FALLBACK'}
            </span>
          </div>

          <IconButton
            onClick={fetchHealth}
            disabled={loading}
            variant="secondary"
            aria-label="Refresh system health"
            title="Refresh System Health"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-accent' : ''}`} />
          </IconButton>
        </div>

        {/* Global Dark/Light Theme Toggle */}
        <IconButton
          onClick={toggleTheme}
          variant="secondary"
          aria-label={`Switch to ${isDark ? 'light' : 'dark'} theme`}
          title={`Theme: ${theme === 'dark' ? 'Dark' : 'Light'} (click to switch)`}
        >
          {isDark ? <Sun className="w-4 h-4 text-[var(--status-medium)]" /> : <Moon className="w-4 h-4 text-accent" />}
        </IconButton>

        {/* Operator Profile Menu & Sign-Out */}
        {user && (
          <div className="relative pl-1.5 border-l border-border-subtle" ref={menuRef}>
            <button
              type="button"
              onClick={() => setMenuOpen((prev) => !prev)}
              aria-expanded={menuOpen}
              aria-haspopup="menu"
              className="flex items-center gap-2 h-8 px-2 rounded-[var(--radius-md)] hover:bg-surface-secondary transition-colors cursor-pointer"
            >
              <span className="w-6 h-6 rounded-[var(--radius-sm)] bg-[var(--accent-tint)] border border-[var(--accent-border)] text-accent text-[11px] font-mono font-semibold flex items-center justify-center shrink-0">
                {getInitials(user.name, user.email)}
              </span>
              <span className="hidden sm:inline text-xs font-medium text-fg-primary max-w-[120px] truncate">
                {user.name || user.email}
              </span>
              <Badge
                variant={getRoleVariant(user.role)}
                size="sm"
                mono
                className="hidden md:inline-flex uppercase"
              >
                {user.role || 'ANALYST'}
              </Badge>
              <ChevronDown className="w-3.5 h-3.5 text-fg-muted hidden sm:inline" aria-hidden="true" />
            </button>

            {menuOpen && (
              <div
                role="menu"
                className="absolute right-0 mt-2 w-60 rounded-[var(--radius-lg)] bg-surface border border-border-strong shadow-[var(--shadow-popover)] py-1.5 z-50"
              >
                <div className="px-3.5 py-2.5 border-b border-border-subtle">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-fg-primary truncate">
                      {user.name || 'SOC Operator'}
                    </span>
                    <Badge variant={getRoleVariant(user.role)} size="sm" mono className="uppercase">
                      {user.role || 'ANALYST'}
                    </Badge>
                  </div>
                  <div className="text-[11px] font-mono text-fg-secondary truncate mt-0.5">
                    {user.email}
                  </div>
                </div>

                <div className="py-1">
                  <Link
                    to="/settings"
                    role="menuitem"
                    onClick={() => setMenuOpen(false)}
                    className="flex items-center gap-2.5 px-3.5 py-2 text-xs text-fg-secondary hover:text-fg-primary hover:bg-surface-secondary transition-colors"
                  >
                    <Settings className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Environment &amp; Settings</span>
                  </Link>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      toggleTheme();
                    }}
                    className="w-full flex items-center justify-between px-3.5 py-2 text-xs text-fg-secondary hover:text-fg-primary hover:bg-surface-secondary transition-colors cursor-pointer"
                  >
                    <span className="flex items-center gap-2.5">
                      {isDark ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
                      <span>Switch to {isDark ? 'Light' : 'Dark'} Mode</span>
                    </span>
                  </button>
                </div>

                <div className="pt-1 border-t border-border-subtle">
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setMenuOpen(false);
                      logout();
                    }}
                    className="w-full flex items-center gap-2.5 px-3.5 py-2 text-xs font-medium text-[var(--status-critical)] hover:bg-[var(--status-critical-bg)] transition-colors cursor-pointer"
                  >
                    <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Sign Out</span>
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </header>
  );
}
