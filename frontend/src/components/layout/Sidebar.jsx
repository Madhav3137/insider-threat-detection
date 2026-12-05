import React, { useEffect } from 'react';
import { NavLink } from 'react-router-dom';
import {
  Shield,
  LayoutDashboard,
  BellRing,
  Users,
  BarChart3,
  Cpu,
  Settings,
  Activity,
  Database,
  FolderKanban,
  PanelLeftClose,
  PanelLeftOpen,
  X,
} from 'lucide-react';
import { IconButton } from '../ui/Button';

const NAV_GROUPS = [
  {
    label: 'SOC Operations',
    items: [
      { name: 'Dashboard', path: '/dashboard', icon: LayoutDashboard },
      { name: 'Alerts Queue', path: '/alerts', icon: BellRing },
      { name: 'Cases & Incidents', path: '/cases', icon: FolderKanban },
    ],
  },
  {
    label: 'Telemetry & Simulation',
    items: [
      { name: 'Data Ingestion', path: '/ingestion', icon: Database },
      { name: 'Threat Simulator', path: '/simulator', icon: Activity },
    ],
  },
  {
    label: 'Intelligence & Governance',
    items: [
      { name: 'User Directory', path: '/users', icon: Users },
      { name: 'Analytics', path: '/analytics', icon: BarChart3 },
      { name: 'ML Pipeline', path: '/model', icon: Cpu },
      { name: 'Settings', path: '/settings', icon: Settings },
    ],
  },
];

export default function Sidebar({ isOpen, onClose, collapsed = false, onToggleCollapse }) {
  useEffect(() => {
    if (!isOpen) return undefined;
    const handleKey = (e) => {
      if (e.key === 'Escape') onClose?.();
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [isOpen, onClose]);

  return (
    <>
      {/* Mobile Drawer Backdrop */}
      {isOpen && (
        <div
          className="fixed inset-0 z-40 lg:hidden bg-[var(--bg-overlay)] backdrop-blur-xs"
          onClick={onClose}
          aria-hidden="true"
        />
      )}

      <aside
        aria-label="Primary Navigation"
        className={`fixed top-0 bottom-0 left-0 z-50 bg-surface border-r border-border-subtle flex flex-col transition-all duration-200 ease-out lg:translate-x-0 ${
          isOpen ? 'translate-x-0' : '-translate-x-full'
        } ${collapsed ? 'w-64 lg:w-[72px]' : 'w-64'}`}
      >
        {/* Brand Header */}
        <div
          className={`h-16 flex items-center border-b border-border-subtle shrink-0 ${
            collapsed ? 'justify-between lg:justify-center px-4 lg:px-2' : 'justify-between px-4'
          }`}
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-8 h-8 rounded-[var(--radius-md)] bg-[var(--accent-tint)] border border-[var(--accent-border)] flex items-center justify-center text-accent shrink-0">
              <Shield className="w-4 h-4" aria-hidden="true" />
            </div>
            <div className={`min-w-0 ${collapsed ? 'lg:hidden' : 'block'}`}>
              <div className="flex items-center gap-1.5">
                <span className="font-semibold text-sm tracking-tight text-fg-primary">
                  Sentinel<span className="text-accent">AI</span>
                </span>
                <span className="px-1.5 py-0.5 rounded bg-surface-secondary border border-border-subtle text-[10px] font-mono font-medium text-fg-secondary">
                  SOC
                </span>
              </div>
              <span className="block text-[11px] text-fg-muted truncate">
                Threat Intelligence
              </span>
            </div>
          </div>

          {/* Mobile Close */}
          <IconButton
            onClick={onClose}
            aria-label="Close navigation menu"
            className="lg:hidden"
          >
            <X className="w-4 h-4" />
          </IconButton>

          {/* Desktop Collapse Button (only shown inside header when expanded) */}
          {!collapsed && onToggleCollapse && (
            <IconButton
              onClick={onToggleCollapse}
              aria-label="Collapse sidebar"
              title="Collapse navigation"
              className="hidden lg:inline-flex text-fg-muted hover:text-fg-primary"
            >
              <PanelLeftClose className="w-4 h-4" />
            </IconButton>
          )}
        </div>

        {/* Navigation Sections */}
        <nav className="flex-1 px-2.5 py-4 space-y-5 overflow-y-auto">
          {NAV_GROUPS.map((group) => (
            <div key={group.label} className="space-y-1">
              <div
                className={`px-2.5 pb-1 text-[10px] font-semibold uppercase tracking-wider text-fg-muted ${
                  collapsed ? 'lg:hidden' : 'block'
                }`}
              >
                {group.label}
              </div>

              {group.items.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.path}
                    to={item.path}
                    onClick={onClose}
                    title={collapsed ? item.name : undefined}
                    className={({ isActive }) =>
                      `flex items-center gap-3 px-2.5 py-2 rounded-[var(--radius-md)] text-xs sm:text-[13px] transition-colors border ${
                        collapsed ? 'lg:justify-center lg:px-0' : ''
                      } ${
                        isActive
                          ? 'bg-[var(--accent-tint)] text-accent border-[var(--accent-border)] font-semibold'
                          : 'text-fg-secondary hover:text-fg-primary hover:bg-surface-secondary border-transparent font-medium'
                      }`
                    }
                  >
                    <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                    <span className={`truncate ${collapsed ? 'lg:hidden' : 'block'}`}>
                      {item.name}
                    </span>
                  </NavLink>
                );
              })}
            </div>
          ))}
        </nav>

        {/* Bottom Engine Metadata / Expand Toggle */}
        <div className="p-3 border-t border-border-subtle shrink-0 space-y-2">
          {collapsed && onToggleCollapse ? (
            <div className="hidden lg:flex justify-center">
              <IconButton
                onClick={onToggleCollapse}
                aria-label="Expand sidebar"
                title="Expand navigation"
                variant="ghost"
              >
                <PanelLeftOpen className="w-4 h-4" />
              </IconButton>
            </div>
          ) : null}

          <div
            className={`rounded-[var(--radius-md)] bg-surface-secondary/70 border border-border-subtle p-3 ${
              collapsed ? 'lg:hidden' : 'block'
            }`}
          >
            <div className="flex items-center justify-between gap-2 mb-1">
              <span className="text-[11px] font-semibold text-fg-primary flex items-center gap-1.5">
                <span className="w-1.5 h-1.5 rounded-full bg-[var(--status-low)]" />
                Isolation Forest
              </span>
              <span className="text-[10px] font-mono text-fg-muted tabular-nums">v1.0</span>
            </div>
            <p className="text-[11px] text-fg-secondary leading-snug">
              20 behavioral features calibrated on CERT r4.2.
            </p>
            <div className="mt-2 pt-2 border-t border-border-subtle flex items-center justify-between text-[10px] font-mono text-fg-muted tabular-nums">
              <span>Contamination: 1.5%</span>
              <span>ROC-AUC: 0.82</span>
            </div>
          </div>
        </div>
      </aside>
    </>
  );
}
