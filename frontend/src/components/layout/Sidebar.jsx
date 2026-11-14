import React from 'react';
import { NavLink } from 'react-router-dom';
import {
  Shield,
  LayoutDashboard,
  BellRing,
  Users,
  BarChart3,
  Cpu,
  Settings,
  Flame,
  Activity,
  Database,
  FolderKanban,
} from 'lucide-react';

const NAV_ITEMS = [
  { name: 'Dashboard', path: '/dashboard', icon: LayoutDashboard },
  { name: 'Alerts Queue', path: '/alerts', icon: BellRing, badge: 'Active' },
  { name: 'Cases & Incidents', path: '/cases', icon: FolderKanban, badge: 'SOC' },
  { name: 'Data Ingestion', path: '/ingestion', icon: Database, badge: 'CERT' },
  { name: 'Threat Simulator', path: '/simulator', icon: Activity, badge: 'Demo' },
  { name: 'User Directory', path: '/users', icon: Users },
  { name: 'Analytics', path: '/analytics', icon: BarChart3 },
  { name: 'ML Pipeline', path: '/model', icon: Cpu },
  { name: 'Settings', path: '/settings', icon: Settings },
];

export default function Sidebar({ isOpen, onClose }) {
  return (
    <>
      {/* Mobile overlay */}
      {isOpen && (
        <div
          className="fixed inset-0 bg-black/60 z-40 lg:hidden backdrop-blur-sm"
          onClick={onClose}
        />
      )}

      <aside
        className={`fixed top-0 bottom-0 left-0 z-50 w-64 bg-[#0a0e1a] border-r border-slate-800/80 flex flex-col transition-transform duration-300 ease-in-out lg:translate-x-0 ${
          isOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        {/* Brand Header */}
        <div className="h-16 flex items-center gap-3 px-5 border-b border-slate-800/80 bg-slate-950/40">
          <div className="w-9 h-9 rounded-lg bg-gradient-to-tr from-cyan-600 to-blue-500 flex items-center justify-center shadow-lg shadow-cyan-500/20 text-white font-bold">
            <Shield className="w-5 h-5" />
          </div>
          <div className="flex flex-col">
            <div className="flex items-center gap-1.5">
              <span className="font-extrabold text-base tracking-wider text-slate-100 font-mono">
                Sentinel<span className="text-cyan-400">AI</span>
              </span>
              <span className="px-1.5 py-0.2 bg-cyan-950/80 border border-cyan-800 text-cyan-300 text-[9px] font-semibold rounded font-mono">
                SOC
              </span>
            </div>
            <span className="text-[10px] text-slate-400 truncate max-w-[150px]">
              Behavioral Analytics
            </span>
          </div>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
          <div className="px-3 mb-2 text-[10px] font-semibold uppercase tracking-widest text-slate-400 font-mono">
            Navigation
          </div>

          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.path}
                to={item.path}
                onClick={onClose}
                className={({ isActive }) =>
                  `flex items-center justify-between px-3 py-2.5 rounded-lg text-xs font-medium transition-all group ${
                    isActive
                      ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/30 shadow-sm shadow-cyan-500/10 font-semibold'
                      : 'text-slate-400 hover:text-slate-200 hover:bg-slate-850 border border-transparent'
                  }`
                }
              >
                <div className="flex items-center gap-3">
                  <Icon className="w-4 h-4 transition-transform group-hover:scale-110" />
                  <span>{item.name}</span>
                </div>
                {item.badge && (
                  <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-red-950/80 border border-red-800/80 text-red-300">
                    {item.badge}
                  </span>
                )}
              </NavLink>
            );
          })}
        </nav>

        {/* Engine Telemetry Card at Bottom */}
        <div className="p-3 m-3 rounded-lg bg-slate-900/60 border border-slate-800">
          <div className="flex items-center gap-2 mb-1.5">
            <Flame className="w-3.5 h-3.5 text-amber-400 animate-pulse" />
            <span className="text-[11px] font-semibold text-slate-300 font-mono">
              Detection Engine
            </span>
          </div>
          <p className="text-[10px] text-slate-400 leading-relaxed">
            Primary Isolation Forest calibrated across 330k user-days.
          </p>
          <div className="mt-2 text-[9px] text-cyan-400 font-mono flex items-center justify-between">
            <span>Contamination: 1.5%</span>
            <span>Features: 20</span>
          </div>
        </div>
      </aside>
    </>
  );
}
