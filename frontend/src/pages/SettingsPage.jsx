import React, { useState, useEffect, useCallback } from 'react';
import {
  Database,
  Brain,
  Sparkles,
  RefreshCw,
  Sun,
  Moon,
  Monitor,
  ShieldCheck,
} from 'lucide-react';
import { getHealth } from '../services/api';
import { useTheme } from '../context/useTheme';
import { PageHeader } from '../components/ui/PageHeader';
import { Card, CardHeader, CardBody } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import ErrorAlert from '../components/common/ErrorAlert';
import { LoadingSpinner } from '../components/common/LoadingSkeleton';

export default function SettingsPage() {
  const { theme, preference, setTheme, resetToSystem } = useTheme();
  const [health, setHealth] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchStatus = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await getHealth();
      setHealth(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) fetchStatus();
    });
    return () => {
      cancelled = true;
    };
  }, [fetchStatus]);

  if (loading && !health) {
    return <LoadingSpinner text="Verifying platform connections..." />;
  }

  const aiProvider = health?.ai_provider || 'Google Gemini';
  const configuredModel = health?.ai_model;
  const geminiConfigured = health?.gemini_configured ?? health?.gemini ?? false;
  const aiStatus = health?.ai_status || (geminiConfigured ? 'configured' : 'fallback');
  const fallbackActive = health?.ai_fallback_active ?? !geminiConfigured;

  const modelDisplay = configuredModel
    ? fallbackActive
      ? `${configuredModel} (Fallback Active)`
      : configuredModel
    : 'Unconfigured';

  const statusBadgeLabel =
    aiStatus === 'configured' && !fallbackActive
      ? 'CONFIGURED · LIVE'
      : geminiConfigured
      ? 'CONFIGURED · FALLBACK ACTIVE'
      : 'FALLBACK';

  const themeOptions = [
    {
      id: 'dark',
      label: 'Dark SOC',
      description: 'Low-glare charcoal & teal palette optimized for continuous monitoring.',
      icon: Moon,
    },
    {
      id: 'light',
      label: 'Light Clinical',
      description: 'High-contrast daylight workspace for bright rooms and executive briefings.',
      icon: Sun,
    },
    {
      id: 'system',
      label: 'System Default',
      description: `Follows operating system appearance preference (currently ${theme}).`,
      icon: Monitor,
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Platform Settings & System Diagnostics"
        subtitle="Real-time backend health, runtime Gemini AI configuration, database connectivity, and workspace preferences"
        breadcrumbs={[{ label: 'System', to: '/' }, { label: 'Settings' }]}
        badge={
          <Badge variant="neutral" mono size="sm">
            <ShieldCheck className="h-3 w-3 text-accent" />
            v{health?.version || '1.0.0'}
          </Badge>
        }
        actions={
          <Button
            type="button"
            variant="secondary"
            size="md"
            icon={RefreshCw}
            loading={loading}
            onClick={fetchStatus}
          >
            Refresh Status
          </Button>
        }
      />

      {error && <ErrorAlert title="Diagnostics Warning" message={error} onRetry={fetchStatus} />}

      {/* Service Health Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        {/* ML Engine */}
        <Card>
          <CardHeader
            title="ML Engine"
            subtitle="Primary Isolation Forest Detector"
            icon={Brain}
            actions={
              <Badge variant={health?.ml_model ? 'success' : 'error'} mono size="sm" dot>
                {health?.ml_model ? 'LOADED' : 'ERROR'}
              </Badge>
            }
          />
          <CardBody className="space-y-2 text-xs">
            <div className="flex justify-between">
              <span className="text-fg-secondary">Algorithm</span>
              <span className="font-mono font-medium text-fg-primary">Isolation Forest</span>
            </div>
            <div className="flex justify-between">
              <span className="text-fg-secondary">Feature Schema</span>
              <span className="font-mono font-medium text-fg-primary">20 Clean Dimensions</span>
            </div>
            <div className="flex justify-between">
              <span className="text-fg-secondary">Contamination Target</span>
              <span className="font-mono font-medium text-accent">1.5% (Calibrated)</span>
            </div>
          </CardBody>
        </Card>

        {/* MongoDB Storage */}
        <Card>
          <CardHeader
            title="MongoDB"
            subtitle="Alert, Case & Analytics Store"
            icon={Database}
            actions={
              <Badge variant={health?.mongodb ? 'success' : 'error'} mono size="sm" dot>
                {health?.mongodb ? 'CONNECTED' : 'DISCONNECTED'}
              </Badge>
            }
          />
          <CardBody className="space-y-2 text-xs">
            <div className="flex justify-between">
              <span className="text-fg-secondary">Collections</span>
              <span className="font-mono font-medium text-fg-primary">
                alerts, cases, baselines
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-fg-secondary">Write Mode</span>
              <span className="font-mono font-medium text-fg-primary">Idempotent Upsert</span>
            </div>
            <div className="flex justify-between">
              <span className="text-fg-secondary">Connection State</span>
              <span
                className="font-mono font-medium"
                style={{
                  color: health?.mongodb ? 'var(--status-low)' : 'var(--status-critical)',
                }}
              >
                {health?.mongodb ? 'Healthy Ping' : 'Unreachable'}
              </span>
            </div>
          </CardBody>
        </Card>

        {/* Runtime AI Provider */}
        <Card>
          <CardHeader
            title="AI Threat Synthesis"
            subtitle="Runtime Gemini Configuration"
            icon={Sparkles}
            actions={
              <Badge
                variant={aiStatus === 'configured' && !fallbackActive ? 'teal' : 'warning'}
                mono
                size="sm"
                dot
              >
                {statusBadgeLabel}
              </Badge>
            }
          />
          <CardBody className="space-y-2 text-xs">
            <div className="flex justify-between gap-2">
              <span className="text-fg-secondary">AI Provider</span>
              <span className="font-mono font-medium text-fg-primary text-right">
                {aiProvider}
              </span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-fg-secondary">Model</span>
              <span className="font-mono font-medium text-accent text-right">{modelDisplay}</span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-fg-secondary">Runtime Mode</span>
              <span className="font-mono font-medium text-fg-primary text-right">
                {fallbackActive ? 'Deterministic Fallback' : 'Live API Synthesis'}
              </span>
            </div>
          </CardBody>
        </Card>
      </div>

      {/* Workspace Appearance */}
      <Card>
        <CardHeader
          title="Workspace Appearance"
          subtitle="Choose between low-glare dark SOC mode, clinical light mode, or follow your operating system"
        />
        <CardBody>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {themeOptions.map((opt) => {
              const Icon = opt.icon;
              const active = preference === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => (opt.id === 'system' ? resetToSystem() : setTheme(opt.id))}
                  className={`text-left rounded-[var(--radius-lg)] border p-4 transition-colors cursor-pointer ${
                    active
                      ? 'border-[var(--accent-border)] bg-[var(--accent-tint)]'
                      : 'border-border-subtle bg-surface-secondary hover:border-border-strong'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 mb-2">
                    <div className="flex items-center gap-2">
                      <Icon className={`h-4 w-4 ${active ? 'text-accent' : 'text-fg-muted'}`} />
                      <span className="text-sm font-semibold text-fg-primary">{opt.label}</span>
                    </div>
                    {active && (
                      <Badge variant="teal" size="sm">
                        Active
                      </Badge>
                    )}
                  </div>
                  <p className="text-xs text-fg-secondary leading-relaxed">{opt.description}</p>
                </button>
              );
            })}
          </div>
        </CardBody>
      </Card>
    </div>
  );
}
