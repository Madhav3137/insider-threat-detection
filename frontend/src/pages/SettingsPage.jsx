import React, { useState, useEffect } from 'react';
import { Server, CheckCircle2, Lock } from 'lucide-react';
import { getHealth } from '../services/api';

export default function SettingsPage() {
  const [health, setHealth] = useState(null);
  const [healthError, setHealthError] = useState(false);

  useEffect(() => {
    let cancelled = false;
    getHealth()
      .then((data) => {
        if (!cancelled) {
          setHealth(data);
          setHealthError(false);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setHealthError(true);
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const isProviderConfigured = Boolean(
    health && (health.gemini || health.gemini_configured)
  );
  const isFallbackActive = Boolean(
    health && (health.ai_fallback_active || health.ai_status === 'fallback' || !isProviderConfigured)
  );
  const aiProviderLabel = !health
    ? (healthError ? 'Status Unavailable' : 'Checking status...')
    : !isProviderConfigured
    ? 'Local Fallback (Deterministic)'
    : isFallbackActive
    ? 'Local Fallback (Gemini Degraded)'
    : (health.ai_provider || 'Google Gemini');
  const configuredModelName = health?.ai_model || (isProviderConfigured ? 'Configured (restart backend to inspect model)' : 'Not configured');
  const aiModelSubtitle = !health
    ? (healthError ? 'Unable to load runtime AI metadata' : 'Loading runtime AI metadata...')
    : !isProviderConfigured
    ? `Configured model: ${configuredModelName} (API key missing — fallback active)`
    : isFallbackActive
    ? `Configured model: ${configuredModelName} (Runtime fallback active)`
    : `Model: ${configuredModelName} (Configured • Live API active)`;

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="text-xl sm:text-2xl font-black text-slate-100 font-mono tracking-tight flex items-center gap-2">
          <span>SOC Environment & Settings</span>
        </h1>
        <p className="text-xs text-slate-400 mt-1 font-mono">
          System telemetry endpoints, security constraints, and service connectivity
        </p>
      </div>

      {/* Health Telemetry Status */}
      <div className="p-5 rounded-xl border border-slate-800 bg-[#0d121f] shadow-lg space-y-4">
        <h2 className="text-sm font-bold text-slate-100 font-mono uppercase tracking-wide flex items-center gap-2">
          <Server className="w-4 h-4 text-cyan-400" />
          <span>Core Subsystem Status</span>
        </h2>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 font-mono text-xs">
          <div className="p-3.5 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
            <span className="text-slate-500 text-[11px]">Primary ML Detector</span>
            <div className="flex items-center gap-2 text-slate-200 font-bold">
              <span className={`w-2 h-2 rounded-full ${health?.ml_model ? 'bg-emerald-400' : 'bg-red-400'}`} />
              <span>{health?.ml_model ? 'Active & Calibrated' : 'Offline'}</span>
            </div>
            <span className="text-[10px] text-slate-500 block">Isolation Forest (v1.0-primary-20feat)</span>
          </div>

          <div className="p-3.5 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
            <span className="text-slate-500 text-[11px]">Database Connectivity</span>
            <div className="flex items-center gap-2 text-slate-200 font-bold">
              <span className={`w-2 h-2 rounded-full ${health?.mongodb ? 'bg-emerald-400' : 'bg-red-400'}`} />
              <span>{health?.mongodb ? 'Connected' : 'Disconnected'}</span>
            </div>
            <span className="text-[10px] text-slate-500 block">MongoDB 7.0 (insider_threat)</span>
          </div>

          <div className="p-3.5 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
            <span className="text-slate-500 text-[11px]">AI Threat Explainer</span>
            <div className="flex items-center gap-2 text-slate-200 font-bold">
              <span
                className={`w-2 h-2 rounded-full ${
                  !health
                    ? (healthError ? 'bg-red-400' : 'bg-slate-500')
                    : !isFallbackActive
                    ? 'bg-purple-400'
                    : 'bg-amber-400'
                }`}
              />
              <span>{aiProviderLabel}</span>
            </div>
            <span className="text-[10px] text-slate-500 block">{aiModelSubtitle}</span>
          </div>
        </div>
      </div>

      {/* Architectural Security Principles */}
      <div className="p-5 rounded-xl border border-slate-800 bg-[#0d121f] shadow-lg space-y-3">
        <h2 className="text-sm font-bold text-slate-100 font-mono uppercase tracking-wide flex items-center gap-2">
          <Lock className="w-4 h-4 text-emerald-400" />
          <span>Security & Architectural Boundaries</span>
        </h2>
        <div className="space-y-2 text-xs font-mono text-slate-300">
          <div className="flex items-start gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            <span>Isolation Forest remains the sole detection authority. Gemini never overrides ML decisions.</span>
          </div>
          <div className="flex items-start gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            <span>Zero raw CERT dataset logs, email text, or sensitive URLs are ever transmitted to Gemini.</span>
          </div>
          <div className="flex items-start gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            <span>All AI prompts are strictly grounded in structured numerical deviations and Z-scores.</span>
          </div>
          <div className="flex items-start gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            <span>Non-accusatory guardrails strictly enforce advisory language rather than malicious intent claims.</span>
          </div>
        </div>
      </div>
    </div>
  );
}
