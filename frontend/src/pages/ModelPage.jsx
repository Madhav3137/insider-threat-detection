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
} from 'lucide-react';
import { getModelInfo } from '../services/api';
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
      title: 'Anomaly Severity (0-100)',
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
      {/* Page Header */}
      <div>
        <h1 className="text-xl sm:text-2xl font-black text-slate-100 font-mono tracking-tight flex items-center gap-2">
          <span>Machine Learning Architecture</span>
          <span className="text-xs px-2 py-0.5 rounded bg-cyan-950/80 border border-cyan-800 text-cyan-300 font-mono">
            {info?.model_type || 'IsolationForest'}
          </span>
        </h1>
        <p className="text-xs text-slate-400 mt-1 font-mono">
          Model configuration, score calibration bounds, and feature metadata
        </p>
      </div>

      {/* Visual Pipeline Section */}
      <div className="p-5 sm:p-6 rounded-xl border border-slate-800 bg-[#0d121f] shadow-lg space-y-4">
        <h2 className="text-sm font-bold text-slate-100 font-mono uppercase tracking-wide flex items-center gap-2">
          <GitCommit className="w-4 h-4 text-cyan-400" />
          <span>End-to-End Detection Pipeline</span>
        </h2>
        <p className="text-xs text-slate-400 font-mono">
          Strict separation: Isolation Forest acts as the sole detection authority; Gemini translates numeric deviations into investigator briefs.
        </p>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3 pt-2">
          {pipelineSteps.map((step, idx) => {
            const Icon = step.icon;
            return (
              <div
                key={idx}
                className="p-3.5 rounded-lg bg-slate-900/80 border border-slate-800 flex flex-col justify-between relative group hover:border-cyan-700 transition-colors"
              >
                <div>
                  <div className="flex items-center justify-between mb-2">
                    <div className="p-1.5 rounded bg-slate-800 text-cyan-400">
                      <Icon className="w-4 h-4" />
                    </div>
                    <span className="text-[9px] font-mono font-bold px-1.5 py-0.5 rounded bg-slate-800 text-slate-400">
                      {step.badge}
                    </span>
                  </div>
                  <h3 className="text-xs font-bold text-slate-200 font-mono mb-1">
                    {step.title}
                  </h3>
                  <p className="text-[10px] text-slate-400 leading-relaxed font-mono">
                    {step.desc}
                  </p>
                </div>

                <div className="mt-3 pt-2 border-t border-slate-800/80 flex items-center justify-between text-[10px] font-mono text-slate-500">
                  <span>Step 0{idx + 1}</span>
                  {idx < pipelineSteps.length - 1 && (
                    <ArrowRight className="w-3 h-3 text-slate-600 hidden lg:block" />
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Grid: Hyperparameters & Training Bounds */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Hyperparameters Card */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0d121f] shadow-lg space-y-3">
          <h2 className="text-sm font-bold text-slate-100 font-mono uppercase tracking-wide flex items-center gap-2">
            <Cpu className="w-4 h-4 text-cyan-400" />
            <span>Isolation Forest Hyperparameters</span>
          </h2>

          <div className="grid grid-cols-2 gap-3 text-xs font-mono">
            <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800">
              <div className="text-slate-500 text-[11px]">n_estimators</div>
              <div className="text-base font-bold text-slate-100 mt-0.5">
                {info?.parameters?.n_estimators ?? 200}
              </div>
            </div>
            <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800">
              <div className="text-slate-500 text-[11px]">contamination</div>
              <div className="text-base font-bold text-slate-100 mt-0.5">
                {info?.parameters?.contamination ?? 0.015} (1.5%)
              </div>
            </div>
            <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800">
              <div className="text-slate-500 text-[11px]">max_samples</div>
              <div className="text-base font-bold text-slate-100 mt-0.5">
                {info?.parameters?.max_samples ?? 'auto'}
              </div>
            </div>
            <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800">
              <div className="text-slate-500 text-[11px]">random_state</div>
              <div className="text-base font-bold text-slate-100 mt-0.5">
                {info?.parameters?.random_state ?? 42} (Deterministic)
              </div>
            </div>
          </div>

          <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800 text-xs font-mono space-y-1">
            <div className="text-slate-400 font-semibold">Model Artifacts on Disk:</div>
            <div className="text-[11px] text-cyan-400 truncate">
              {info?.artifacts?.model_path || 'models/isolation_forest_primary.joblib'}
            </div>
            <div className="text-[11px] text-cyan-400 truncate">
              {info?.artifacts?.metadata_path || 'models/model_metadata.json'}
            </div>
          </div>
        </div>

        {/* Training Metadata & Calibration Card */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0d121f] shadow-lg space-y-3">
          <h2 className="text-sm font-bold text-slate-100 font-mono uppercase tracking-wide flex items-center gap-2">
            <Database className="w-4 h-4 text-purple-400" />
            <span>Training & Score Calibration</span>
          </h2>

          <div className="grid grid-cols-2 gap-3 text-xs font-mono">
            <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800">
              <div className="text-slate-500 text-[11px]">Training Split</div>
              <div className="text-slate-200 font-bold mt-0.5">
                {info?.training_date_range?.start || '2010-01-02'} to {info?.training_date_range?.end || '2010-12-17'}
              </div>
            </div>
            <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800">
              <div className="text-slate-500 text-[11px]">Training Population</div>
              <div className="text-slate-200 font-bold mt-0.5">
                {info?.score_calibration?.train_sample_count?.toLocaleString() || '239,854'} user-days
              </div>
            </div>
            <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800">
              <div className="text-slate-500 text-[11px]">Calibration Bounds</div>
              <div className="text-slate-200 font-bold mt-0.5">
                s_min={info?.score_calibration?.train_score_min?.toFixed(4) || '0.3800'}
              </div>
            </div>
            <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800">
              <div className="text-slate-500 text-[11px]">Upper Isolation Bound</div>
              <div className="text-slate-200 font-bold mt-0.5">
                s_max={info?.score_calibration?.train_score_max?.toFixed(4) || '0.7725'}
              </div>
            </div>
          </div>

          <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800 text-xs font-mono">
            <div className="text-slate-400 font-semibold mb-1">Score Normalization Formula:</div>
            <code className="text-[11px] text-cyan-300 bg-slate-950 px-2 py-1 rounded block">
              AnomalyScore = clip(((raw_score - s_min) / (s_max - s_min)) * 100, 0, 100)
            </code>
          </div>
        </div>
      </div>

      {/* 20 Clean Features Grid */}
      <div className="p-5 rounded-xl border border-slate-800 bg-[#0d121f] shadow-lg space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-bold text-slate-100 font-mono uppercase tracking-wide">
              Primary Feature Dictionary ({info?.n_features || 20} Behavioral Metrics)
            </h2>
            <p className="text-[11px] text-slate-400 font-mono mt-0.5">
              Strictly non-leaking features capturing logon, removable storage, email, and web channels
            </p>
          </div>
          <span className="text-xs font-mono text-emerald-400 flex items-center gap-1.5 bg-emerald-950/80 px-2.5 py-0.5 rounded border border-emerald-800">
            <CheckCircle className="w-3.5 h-3.5" />
            <span>Leakage Verified</span>
          </span>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-5 gap-2.5">
          {info?.feature_names?.map((feat, idx) => (
            <div
              key={feat}
              className="p-2.5 rounded-lg bg-slate-900/80 border border-slate-800 hover:border-slate-700 transition-colors font-mono text-xs"
            >
              <div className="flex items-center justify-between text-slate-500 text-[10px] mb-1">
                <span>#{idx + 1}</span>
                <span className="text-cyan-400 font-semibold">float</span>
              </div>
              <div className="text-slate-200 font-semibold text-[11px] truncate" title={feat}>
                {feat.replace(/_/g, ' ')}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
