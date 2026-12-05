import React, { useState, useEffect } from 'react';
import {
  Cpu,
  Database,
  Layers,
  Sparkles,
  GitCommit,
  CheckCircle,
  FileCheck,
  Activity,
  ArrowRight,
  RefreshCw,
} from 'lucide-react';
import { getModelInfo } from '../services/api';
import { PageHeader } from '../components/ui/PageHeader';
import { Card, CardHeader, CardBody } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import ErrorAlert from '../components/common/ErrorAlert';
import { LoadingSpinner } from '../components/common/LoadingSkeleton';

export default function ModelPage() {
  const [info, setInfo] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchModelInfo = async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await getModelInfo();
      setInfo(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) fetchModelInfo();
    });
    return () => {
      cancelled = true;
    };
  }, []);

  if (loading) {
    return <LoadingSpinner text="Retrieving Isolation Forest model architecture..." size="lg" />;
  }

  if (error) {
    return <ErrorAlert title="Model Metadata Error" message={error} onRetry={fetchModelInfo} />;
  }

  const pipelineSteps = [
    {
      title: 'CERT Dataset',
      desc: '15.07 GB raw event logs (logon, device, file, email, http)',
      icon: Database,
      badge: 'Input Data',
    },
    {
      title: 'Feature Engineering',
      desc: 'Normalized temporal windows into 330,452 user-days',
      icon: Layers,
      badge: 'Aggregations',
    },
    {
      title: '20 Clean Features',
      desc: 'Zero ground-truth or scenario leakage in primary model',
      icon: FileCheck,
      badge: 'Feature Matrix',
    },
    {
      title: 'Isolation Forest',
      desc: '200 decision trees isolating sparse multivariate anomalies',
      icon: Cpu,
      badge: 'Unsupervised ML',
    },
    {
      title: 'Anomaly Severity (0–100)',
      desc: 'Bounded tree-depth index calibrated against training bounds',
      icon: Activity,
      badge: 'Primary Metric',
    },
    {
      title: 'Gemini Threat Brief',
      desc: 'Generative natural language reasoning & investigation steps',
      icon: Sparkles,
      badge: 'Analyst Aid',
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Machine Learning Architecture"
        subtitle="Model hyperparameters, score calibration bounds, and non-leaking 20-feature metadata"
        breadcrumbs={[{ label: 'Intelligence', to: '/' }, { label: 'ML Architecture' }]}
        badge={
          <Badge variant="teal" mono size="sm">
            {info?.model_type || 'IsolationForest'} · {info?.model_version || 'v1.0-primary-20feat'}
          </Badge>
        }
        actions={
          <Button
            type="button"
            variant="secondary"
            size="md"
            icon={RefreshCw}
            onClick={fetchModelInfo}
          >
            Refresh Spec
          </Button>
        }
      />

      {/* End-to-End Detection Pipeline */}
      <Card>
        <CardHeader
          title="End-to-End Detection Pipeline"
          subtitle="Strict separation: Isolation Forest acts as the sole detection authority; Gemini translates numeric deviations into investigator briefs"
          icon={GitCommit}
        />
        <CardBody>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3">
            {pipelineSteps.map((step, idx) => {
              const Icon = step.icon;
              return (
                <div
                  key={step.title}
                  className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5 flex flex-col justify-between hover:border-border-strong transition-colors"
                >
                  <div>
                    <div className="flex items-center justify-between gap-2 mb-2.5">
                      <div className="flex h-7 w-7 items-center justify-center rounded-[var(--radius-sm)] border border-[var(--accent-border)] bg-[var(--accent-tint)] text-accent">
                        <Icon className="h-3.5 w-3.5" />
                      </div>
                      <Badge variant="neutral" mono size="sm">
                        {step.badge}
                      </Badge>
                    </div>
                    <h3 className="text-xs font-semibold text-fg-primary mb-1">{step.title}</h3>
                    <p className="text-[11px] text-fg-secondary leading-relaxed">{step.desc}</p>
                  </div>

                  <div className="mt-3 pt-2 border-t border-border-subtle flex items-center justify-between font-mono text-[10px] text-fg-muted">
                    <span>Step 0{idx + 1}</span>
                    {idx < pipelineSteps.length - 1 && (
                      <ArrowRight className="h-3 w-3 text-fg-muted hidden lg:block" />
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </CardBody>
      </Card>

      {/* Hyperparameters & Score Calibration */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Card>
          <CardHeader title="Isolation Forest Hyperparameters" icon={Cpu} />
          <CardBody className="space-y-4">
            <div className="grid grid-cols-2 gap-3">
              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5">
                <div className="font-mono text-[11px] text-fg-muted">n_estimators</div>
                <div className="mt-1 font-mono text-base font-bold text-fg-primary tabular-nums">
                  {info?.parameters?.n_estimators ?? 200}
                </div>
              </div>
              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5">
                <div className="font-mono text-[11px] text-fg-muted">contamination</div>
                <div className="mt-1 font-mono text-base font-bold text-fg-primary tabular-nums">
                  {info?.parameters?.contamination ?? 0.015} (1.5%)
                </div>
              </div>
              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5">
                <div className="font-mono text-[11px] text-fg-muted">max_samples</div>
                <div className="mt-1 font-mono text-base font-bold text-fg-primary">
                  {info?.parameters?.max_samples ?? 'auto'}
                </div>
              </div>
              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5">
                <div className="font-mono text-[11px] text-fg-muted">random_state</div>
                <div className="mt-1 font-mono text-base font-bold text-fg-primary tabular-nums">
                  {info?.parameters?.random_state ?? 42} (Deterministic)
                </div>
              </div>
            </div>

            <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5 space-y-1 text-xs">
              <div className="font-medium text-fg-secondary">Model Artifacts on Disk</div>
              <div className="font-mono text-[11px] text-accent truncate">
                {info?.artifacts?.model_path || 'models/isolation_forest_primary.joblib'}
              </div>
              <div className="font-mono text-[11px] text-accent truncate">
                {info?.artifacts?.metadata_path || 'models/model_metadata.json'}
              </div>
            </div>
          </CardBody>
        </Card>

        <Card>
          <CardHeader title="Training & Score Calibration" icon={Database} />
          <CardBody className="space-y-4">
            <div className="grid grid-cols-2 gap-3">
              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5">
                <div className="text-xs font-medium text-fg-muted">Training Split</div>
                <div className="mt-1 font-mono text-xs font-semibold text-fg-primary tabular-nums">
                  {info?.training_date_range?.start || '2010-01-02'} to{' '}
                  {info?.training_date_range?.end || '2010-12-17'}
                </div>
              </div>
              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5">
                <div className="text-xs font-medium text-fg-muted">Training Population</div>
                <div className="mt-1 font-mono text-xs font-semibold text-fg-primary tabular-nums">
                  {info?.score_calibration?.train_sample_count?.toLocaleString() || '239,854'} user-days
                </div>
              </div>
              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5">
                <div className="text-xs font-medium text-fg-muted">Calibration Lower Bound</div>
                <div className="mt-1 font-mono text-sm font-bold text-fg-primary tabular-nums">
                  s_min={info?.score_calibration?.train_score_min?.toFixed(4) || '0.3800'}
                </div>
              </div>
              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5">
                <div className="text-xs font-medium text-fg-muted">Calibration Upper Bound</div>
                <div className="mt-1 font-mono text-sm font-bold text-fg-primary tabular-nums">
                  s_max={info?.score_calibration?.train_score_max?.toFixed(4) || '0.7725'}
                </div>
              </div>
            </div>

            <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5 space-y-1.5">
              <div className="text-xs font-medium text-fg-secondary">
                Score Normalization Formula
              </div>
              <code className="block rounded-[var(--radius-sm)] border border-border-subtle bg-app px-2.5 py-1.5 font-mono text-[11px] text-accent">
                AnomalyScore = clip(((raw_score - s_min) / (s_max - s_min)) * 100, 0, 100)
              </code>
            </div>
          </CardBody>
        </Card>
      </div>

      {/* Primary Feature Dictionary */}
      <Card>
        <CardHeader
          title={`Primary Feature Dictionary (${info?.n_features || 20} Behavioral Metrics)`}
          subtitle="Strictly non-leaking features capturing logon, removable storage, email, and web channels"
          actions={
            <Badge variant="success" mono size="sm">
              <CheckCircle className="h-3 w-3" />
              Leakage Verified
            </Badge>
          }
        />
        <CardBody>
          <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-5 gap-3">
            {info?.feature_names?.map((feat, idx) => (
              <div
                key={feat}
                className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary px-3 py-2.5 hover:border-border-strong transition-colors"
              >
                <div className="flex items-center justify-between font-mono text-[10px] text-fg-muted mb-1">
                  <span>#{idx + 1}</span>
                  <span className="font-semibold text-accent">float</span>
                </div>
                <div
                  className="text-xs font-semibold text-fg-primary truncate"
                  title={feat}
                >
                  {feat.replace(/_/g, ' ')}
                </div>
              </div>
            ))}
          </div>
        </CardBody>
      </Card>
    </div>
  );
}
