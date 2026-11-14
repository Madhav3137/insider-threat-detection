import React, { useState, useEffect } from 'react';
import {
  Activity,
  Play,
  PlayCircle,
  RotateCcw,
  Sparkles,
  ShieldAlert,
  ShieldCheck,
  CheckCircle2,
  AlertTriangle,
  Flame,
  Clock,
  HardDrive,
  FileSpreadsheet,
  Mail,
  Globe,
  Terminal,
  Cpu,
  Layers,
  ChevronRight,
  Info,
} from 'lucide-react';
import {
  getSimulationScenarios,
  runSimulation,
  runLiveSimulation,
  resetSimulation,
  explainAlert,
} from '../services/api';

const SCENARIOS = [
  {
    id: 'normal_employee',
    title: 'Normal Employee',
    badge: 'Baseline Pattern',
    badgeColor: 'border-emerald-700 bg-emerald-950/60 text-emerald-400',
    description: 'Standard 9-to-5 working hours, single workstation, routine file access, normal email traffic, and everyday web browsing.',
    indicator: 'Aligns closely with CERT training population averages (low anomaly score expected).',
    icon: CheckCircle2,
    accent: 'emerald',
  },
  {
    id: 'after_hours_activity',
    title: 'After-Hours Activity',
    badge: 'Temporal Anomaly',
    badgeColor: 'border-indigo-700 bg-indigo-950/60 text-indigo-400',
    description: 'Multiple late-night workstation logins (11 PM - 3 AM), nocturnal emails to coworkers, and off-hour web browsing.',
    indicator: 'Tests temporal access deviation without destructive actions.',
    icon: Clock,
    accent: 'indigo',
  },
  {
    id: 'usb_data_copy',
    title: 'USB / Data Copy',
    badge: 'Data Exfiltration',
    badgeColor: 'border-amber-700 bg-amber-950/60 text-amber-400',
    description: 'External removable storage device connections paired with bulk file copying (35+ files across .docx, .pdf, .zip, .sql).',
    indicator: 'Simulates physical data leakage and bulk file stage-and-copy behavior.',
    icon: HardDrive,
    accent: 'amber',
  },
  {
    id: 'multi_action_risk',
    title: 'Multi-Action Insider Risk',
    badge: 'Compound Threat',
    badgeColor: 'border-red-700 bg-red-950/60 text-red-400',
    description: 'Weekend nocturnal logins across multiple computers, removable USB drives, mass archive extraction, external emails with large attachments, and nighttime web uploads.',
    indicator: 'Compound multi-vector deviation designed to evaluate full SOC alert escalation.',
    icon: ShieldAlert,
    accent: 'red',
  },
];

const PRESET_USERS = ['SIM_USER_001', 'SIM_USER_002', 'SIM_USER_003'];

export default function SimulatorPage() {
  const [selectedScenario, setSelectedScenario] = useState('normal_employee');
  const [selectedUser, setSelectedUser] = useState('SIM_USER_001');
  const [customUser, setCustomUser] = useState('');

  // Execution States
  const [isLoading, setIsLoading] = useState(false);
  const [isLiveRunning, setIsLiveRunning] = useState(false);
  const [error, setError] = useState(null);
  const [successMessage, setSuccessMessage] = useState(null);

  // Results State
  const [simResult, setSimResult] = useState(null);
  const [liveSteps, setLiveSteps] = useState([]);
  const [currentStepIndex, setCurrentStepIndex] = useState(-1);

  // Gemini AI State
  const [isExplaining, setIsExplaining] = useState(false);
  const [incidentBrief, setIncidentBrief] = useState(null);

  const activeUserId = customUser.trim() || selectedUser;

  const handleRunSingle = async () => {
    setIsLoading(true);
    setError(null);
    setSuccessMessage(null);
    setIncidentBrief(null);
    setLiveSteps([]);
    setCurrentStepIndex(-1);

    try {
      const res = await runSimulation(selectedScenario, activeUserId);
      setSimResult(res);
      setSuccessMessage(`Simulation executed successfully for ${activeUserId}.`);
    } catch (err) {
      setError(err.message || 'Failed to execute simulation.');
    } finally {
      setIsLoading(false);
    }
  };

  const handleRunLive = async () => {
    setIsLoading(true);
    setIsLiveRunning(true);
    setError(null);
    setSuccessMessage(null);
    setIncidentBrief(null);
    setSimResult(null);
    setLiveSteps([]);
    setCurrentStepIndex(0);

    try {
      const res = await runLiveSimulation(selectedScenario, activeUserId);
      setSimResult({
        simulation_id: res.simulation_id,
        user_id: res.user_id,
        scenario: res.scenario,
        scenario_title: res.scenario_title,
        features: res.final_features,
        anomaly_score: res.final_anomaly_score,
        is_anomaly: res.final_is_anomaly,
        severity: res.final_severity,
        deviations: res.steps[res.steps.length - 1]?.deviations || [],
        events: res.steps.flatMap((s) => s.new_events),
        alert_id: res.final_alert_id,
        user_type: 'SIMULATED',
        is_simulated: true,
      });

      // Animate steps progressively for rich visualization
      setLiveSteps(res.steps);
      for (let i = 0; i < res.steps.length; i++) {
        setCurrentStepIndex(i);
        await new Promise((r) => setTimeout(r, 600));
      }
      setSuccessMessage('Progressive live simulation stream completed.');
    } catch (err) {
      setError(err.message || 'Live simulation stream failed.');
    } finally {
      setIsLoading(false);
      setIsLiveRunning(false);
    }
  };

  const handleReset = async () => {
    if (!window.confirm('Reset will permanently remove ONLY simulator-generated alerts and briefs (is_simulated: true). Real CERT records will remain untouched. Proceed?')) {
      return;
    }

    setIsLoading(true);
    setError(null);
    setSuccessMessage(null);

    try {
      const res = await resetSimulation();
      setSimResult(null);
      setLiveSteps([]);
      setIncidentBrief(null);
      setSuccessMessage(`${res.message}`);
    } catch (err) {
      setError(err.message || 'Failed to reset simulation data.');
    } finally {
      setIsLoading(false);
    }
  };

  const handleGenerateBrief = async () => {
    if (!simResult?.alert_id) return;

    setIsExplaining(true);
    setError(null);

    try {
      const res = await explainAlert(simResult.alert_id);
      if (res.success && res.incident_brief) {
        setIncidentBrief(res.incident_brief);
      }
    } catch (err) {
      setError(err.message || 'Failed to generate AI incident brief.');
    } finally {
      setIsExplaining(false);
    }
  };

  const getSeverityBadge = (severity) => {
    switch (severity?.toUpperCase()) {
      case 'CRITICAL':
        return 'bg-rose-950/80 text-rose-300 border-rose-700/80';
      case 'HIGH':
        return 'bg-red-950/80 text-red-300 border-red-700/80';
      case 'MEDIUM':
        return 'bg-amber-950/80 text-amber-300 border-amber-700/80';
      case 'LOW':
      default:
        return 'bg-emerald-950/80 text-emerald-300 border-emerald-700/80';
    }
  };

  return (
    <div className="space-y-8 pb-16">
      {/* Top Banner Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 p-6 rounded-2xl bg-gradient-to-r from-slate-900 via-slate-900/90 to-cyan-950/30 border border-slate-800 shadow-xl">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
              <Activity className="w-5 h-5 animate-pulse" />
            </div>
            <h1 className="text-xl font-bold tracking-tight text-white font-mono">
              Sentinel<span className="text-cyan-400">AI</span> Threat Simulator
            </h1>
            <span className="px-2 py-0.5 rounded text-[10px] font-mono uppercase bg-cyan-950/90 border border-cyan-700 text-cyan-300">
              SOC Demonstration
            </span>
          </div>
          <p className="text-xs text-slate-400 max-w-2xl leading-relaxed">
            Generate synthetic behavioral telemetry, aggregate into the production 20-feature schema, and observe live detection through the calibrated Primary Isolation Forest.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={handleReset}
            disabled={isLoading || isLiveRunning}
            className="flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold text-slate-300 bg-slate-800/80 hover:bg-red-950/50 hover:text-red-300 border border-slate-700 hover:border-red-700/80 transition-all disabled:opacity-50 font-mono"
            title="Purges only records marked with is_simulated: true"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            Reset Simulator Data
          </button>
        </div>
      </div>

      {/* Notifications */}
      {error && (
        <div className="p-4 rounded-xl bg-red-950/60 border border-red-800/80 text-red-200 text-xs flex items-center gap-3">
          <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
          <span>{error}</span>
        </div>
      )}
      {successMessage && (
        <div className="p-4 rounded-xl bg-emerald-950/60 border border-emerald-800/80 text-emerald-200 text-xs flex items-center gap-3">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{successMessage}</span>
        </div>
      )}

      {/* Control Panel: Scenario Selection & User Target */}
      <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
        {/* Scenario Picker (3 Cols) */}
        <div className="lg:col-span-3 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-bold text-slate-300 uppercase tracking-wider font-mono flex items-center gap-2">
              <Layers className="w-3.5 h-3.5 text-cyan-400" />
              1. Choose Behavioral Scenario
            </h2>
            <span className="text-[11px] text-slate-500 font-mono">Select telemetry pattern</span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {SCENARIOS.map((sc) => {
              const Icon = sc.icon;
              const isSelected = selectedScenario === sc.id;
              return (
                <div
                  key={sc.id}
                  onClick={() => setSelectedScenario(sc.id)}
                  className={`p-4 rounded-xl cursor-pointer border transition-all relative flex flex-col justify-between ${
                    isSelected
                      ? 'bg-slate-850 border-cyan-500/80 shadow-lg shadow-cyan-950/40 ring-1 ring-cyan-500/50'
                      : 'bg-slate-900/60 border-slate-800 hover:border-slate-700 hover:bg-slate-850/50'
                  }`}
                >
                  <div className="space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5">
                        <div className={`p-1.5 rounded-md ${isSelected ? 'bg-cyan-500/20 text-cyan-400' : 'bg-slate-800 text-slate-400'}`}>
                          <Icon className="w-4 h-4" />
                        </div>
                        <span className="font-bold text-sm text-slate-100 font-mono">{sc.title}</span>
                      </div>
                      <span className={`px-2 py-0.5 rounded text-[10px] font-mono border ${sc.badgeColor}`}>
                        {sc.badge}
                      </span>
                    </div>
                    <p className="text-xs text-slate-400 leading-relaxed">{sc.description}</p>
                  </div>

                  <div className="mt-3 pt-3 border-t border-slate-800/80 flex items-center justify-between text-[11px] font-mono text-slate-400">
                    <span className="truncate max-w-[280px]">{sc.indicator}</span>
                    <ChevronRight className={`w-3.5 h-3.5 ${isSelected ? 'text-cyan-400' : 'text-slate-600'}`} />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Target Identity & Execution Actions (1 Col) */}
        <div className="space-y-4 p-5 rounded-2xl bg-slate-900/60 border border-slate-800 flex flex-col justify-between">
          <div className="space-y-3">
            <h2 className="text-xs font-bold text-slate-300 uppercase tracking-wider font-mono flex items-center gap-2">
              <Terminal className="w-3.5 h-3.5 text-cyan-400" />
              2. Synthetic Target
            </h2>

            <div className="space-y-2">
              <label className="text-[11px] text-slate-400 font-mono">Select Identity (Tagged SIMULATED)</label>
              <div className="grid grid-cols-3 gap-1.5">
                {PRESET_USERS.map((usr) => (
                  <button
                    key={usr}
                    onClick={() => {
                      setSelectedUser(usr);
                      setCustomUser('');
                    }}
                    className={`px-2 py-1.5 rounded text-[11px] font-mono border transition-all ${
                      selectedUser === usr && !customUser
                        ? 'bg-cyan-950/80 border-cyan-500 text-cyan-300 font-bold'
                        : 'bg-slate-800/60 border-slate-700/60 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {usr.replace('SIM_USER_', 'SIM_')}
                  </button>
                ))}
              </div>

              <input
                type="text"
                placeholder="Or custom synthetic user ID..."
                value={customUser}
                onChange={(e) => setCustomUser(e.target.value.toUpperCase())}
                className="w-full mt-2 px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500/80 placeholder:text-slate-600"
              />
            </div>

            <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800/80 text-[11px] font-mono space-y-1 text-slate-400">
              <div className="flex justify-between">
                <span>Active Target:</span>
                <span className="text-cyan-400 font-bold">{activeUserId}</span>
              </div>
              <div className="flex justify-between">
                <span>Database Tag:</span>
                <span className="text-amber-400">user_type: SIMULATED</span>
              </div>
            </div>
          </div>

          <div className="space-y-2 pt-4">
            <button
              onClick={handleRunSingle}
              disabled={isLoading || isLiveRunning}
              className="w-full flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl font-mono text-xs font-bold text-white bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 shadow-lg shadow-cyan-950/50 disabled:opacity-50 transition-all"
            >
              <Play className="w-3.5 h-3.5 fill-current" />
              {isLoading && !isLiveRunning ? 'Evaluating Telemetry...' : 'Run Single Simulation'}
            </button>

            <button
              onClick={handleRunLive}
              disabled={isLoading || isLiveRunning}
              className="w-full flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl font-mono text-xs font-bold text-cyan-300 bg-cyan-950/40 hover:bg-cyan-950/80 border border-cyan-800/80 hover:border-cyan-600 disabled:opacity-50 transition-all"
            >
              <PlayCircle className="w-4 h-4 text-cyan-400" />
              {isLiveRunning ? 'Streaming Steps...' : 'Run Progressive Stream'}
            </button>
          </div>
        </div>
      </div>

      {/* Live Stream Animated Progress (if live mode active or steps available) */}
      {liveSteps.length > 0 && (
        <div className="space-y-3 p-5 rounded-2xl bg-slate-900/80 border border-cyan-800/50 shadow-xl">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Flame className="w-4 h-4 text-amber-400 animate-pulse" />
              <h3 className="text-xs font-bold text-white uppercase tracking-wider font-mono">
                Progressive Real-Time Event Stream
              </h3>
            </div>
            <span className="text-[11px] font-mono text-cyan-400">
              Step {currentStepIndex + 1} of {liveSteps.length}
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-5 gap-3 pt-2">
            {liveSteps.map((step, idx) => {
              const isActive = idx <= currentStepIndex;
              const isCurrent = idx === currentStepIndex;
              return (
                <div
                  key={step.step}
                  className={`p-3.5 rounded-xl border transition-all flex flex-col justify-between ${
                    isCurrent
                      ? 'bg-cyan-950/40 border-cyan-500 ring-1 ring-cyan-500'
                      : isActive
                      ? 'bg-slate-850 border-slate-700'
                      : 'bg-slate-900/30 border-slate-800/50 opacity-40'
                  }`}
                >
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="text-[10px] font-bold font-mono px-1.5 py-0.5 rounded bg-slate-800 text-slate-300">
                        Step {step.step}
                      </span>
                      <span className={`text-[10px] font-mono font-bold px-1.5 py-0.2 rounded border ${getSeverityBadge(step.severity)}`}>
                        {step.severity}
                      </span>
                    </div>
                    <div className="text-xs font-bold text-slate-200 font-mono truncate">{step.title}</div>
                    <p className="text-[10px] text-slate-400 leading-tight line-clamp-2">{step.description}</p>
                  </div>

                  <div className="mt-3 pt-2 border-t border-slate-800 text-[11px] font-mono flex items-center justify-between">
                    <span className="text-slate-400">Score:</span>
                    <span className="font-extrabold text-cyan-300">{step.anomaly_score.toFixed(1)}</span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Model Scoring & Detection Results Banner */}
      {simResult && (
        <div className="space-y-6">
          <div className="p-6 rounded-2xl bg-gradient-to-r from-slate-900 via-slate-900/90 to-slate-950 border border-slate-800 shadow-2xl space-y-6">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-4 border-b border-slate-800">
              <div className="flex items-center gap-3">
                <div className={`p-3 rounded-xl border ${simResult.is_anomaly ? 'bg-red-950/80 border-red-700 text-red-400' : 'bg-emerald-950/80 border-emerald-700 text-emerald-400'}`}>
                  {simResult.is_anomaly ? <ShieldAlert className="w-6 h-6" /> : <ShieldCheck className="w-6 h-6" />}
                </div>
                <div>
                  <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
                    Isolation Forest Verdict
                  </div>
                  <div className="text-lg font-bold font-mono text-white flex items-center gap-2">
                    {simResult.is_anomaly ? (
                      <span className="text-red-400">ANOMALY OUTLIER DETECTED</span>
                    ) : (
                      <span className="text-emerald-400">NORMAL BASELINE BEHAVIOR</span>
                    )}
                  </div>
                </div>
              </div>

              {/* Alert ID & Gemini Trigger Action */}
              <div className="flex items-center gap-3">
                {simResult.alert_id && (
                  <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-red-950/40 border border-red-800 text-red-300 text-xs font-mono">
                    <span>Alert ID:</span>
                    <span className="font-bold">{simResult.alert_id}</span>
                  </div>
                )}

                {simResult.alert_id && (
                  <button
                    onClick={handleGenerateBrief}
                    disabled={isExplaining}
                    className="flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-mono font-bold text-white bg-gradient-to-r from-purple-600 to-indigo-600 hover:from-purple-500 hover:to-indigo-500 shadow-lg shadow-purple-950/50 disabled:opacity-50 transition-all"
                  >
                    <Sparkles className="w-3.5 h-3.5" />
                    {isExplaining ? 'Reasoning with Gemini...' : 'Generate AI Investigation Brief'}
                  </button>
                )}
              </div>
            </div>

            {/* Score & Telemetry Cards */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
              <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 font-mono space-y-1">
                <div className="text-[10px] text-slate-400 uppercase">Normalized Anomaly Score</div>
                <div className="text-2xl font-extrabold text-cyan-400">
                  {simResult.anomaly_score.toFixed(2)}
                  <span className="text-xs text-slate-500 font-normal"> / 100</span>
                </div>
                <div className="w-full bg-slate-800 h-1.5 rounded-full overflow-hidden mt-2">
                  <div
                    className={`h-full transition-all duration-700 ${
                      simResult.anomaly_score >= 75
                        ? 'bg-red-500'
                        : simResult.anomaly_score >= 50
                        ? 'bg-amber-500'
                        : 'bg-emerald-500'
                    }`}
                    style={{ width: `${Math.min(100, Math.max(5, simResult.anomaly_score))}%` }}
                  />
                </div>
              </div>

              <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 font-mono space-y-1">
                <div className="text-[10px] text-slate-400 uppercase">SOC Severity Tier</div>
                <div className="flex items-center gap-2 pt-0.5">
                  <span className={`px-2.5 py-1 rounded text-xs font-bold border ${getSeverityBadge(simResult.severity)}`}>
                    {simResult.severity}
                  </span>
                </div>
                <div className="text-[10px] text-slate-400 mt-2">
                  Calibrated at 1.5% contamination
                </div>
              </div>

              <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 font-mono space-y-1">
                <div className="text-[10px] text-slate-400 uppercase">Events Generated</div>
                <div className="text-2xl font-extrabold text-slate-100">
                  {simResult.events?.length || 0}
                </div>
                <div className="text-[10px] text-slate-400">Total telemetry events</div>
              </div>

              <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 font-mono space-y-1">
                <div className="text-[10px] text-slate-400 uppercase">Production Features</div>
                <div className="text-2xl font-extrabold text-slate-100">
                  {Object.keys(simResult.features || {}).length}
                </div>
                <div className="text-[10px] text-emerald-400">Exact 20-feature schema</div>
              </div>
            </div>

            {/* Why Did the Model Flag This? (Statistical Deviations) */}
            <div className="space-y-3 pt-2">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono flex items-center gap-2">
                  <Cpu className="w-3.5 h-3.5 text-cyan-400" />
                  Why did the model flag this? (Empirical Feature Deviations)
                </h3>
                <span className="text-[11px] font-mono text-slate-500">Z-score vs CERT training population mean</span>
              </div>

              {simResult.deviations?.length > 0 ? (
                <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-950/60">
                  <table className="w-full text-left font-mono text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 text-[10px] text-slate-400 uppercase bg-slate-900/50">
                        <th className="py-2.5 px-4">Feature Name</th>
                        <th className="py-2.5 px-4">Observed Value</th>
                        <th className="py-2.5 px-4">Training Baseline Mean</th>
                        <th className="py-2.5 px-4">Z-Score Deviation</th>
                        <th className="py-2.5 px-4">Signal Tier</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60 text-slate-300">
                      {simResult.deviations.map((dev, idx) => (
                        <tr key={idx} className="hover:bg-slate-900/40">
                          <td className="py-2.5 px-4 font-bold text-slate-200">{dev.feature}</td>
                          <td className="py-2.5 px-4 text-cyan-400 font-extrabold">{dev.value}</td>
                          <td className="py-2.5 px-4 text-slate-400">{dev.baseline_mean ?? 'N/A'}</td>
                          <td className="py-2.5 px-4 text-amber-400 font-bold">
                            {dev.z_score >= 0 ? `+${dev.z_score.toFixed(2)}σ` : `${dev.z_score.toFixed(2)}σ`}
                          </td>
                          <td className="py-2.5 px-4">
                            <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                              dev.anomaly_signal === 'HIGH'
                                ? 'bg-red-950/80 text-red-300 border border-red-800'
                                : 'bg-amber-950/80 text-amber-300 border border-amber-800'
                            }`}>
                              {dev.anomaly_signal || 'ELEVATED'}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="p-4 rounded-xl bg-slate-950/60 border border-slate-800 text-slate-400 text-xs font-mono flex items-center gap-2">
                  <Info className="w-4 h-4 text-cyan-400 shrink-0" />
                  <span>No extreme behavioral deviations detected. All features fall within typical baseline variance (&lt; 1.5σ).</span>
                </div>
              )}
            </div>

            {/* Gemini AI Incident Brief (if generated) */}
            {incidentBrief && (
              <div className="p-6 rounded-2xl bg-slate-950/90 border border-purple-800/80 shadow-2xl space-y-4 font-mono">
                <div className="flex items-center justify-between pb-3 border-b border-purple-900/60">
                  <div className="flex items-center gap-2 text-purple-300 font-bold text-sm">
                    <Sparkles className="w-4 h-4 text-purple-400" />
                    <span>Gemini AI Investigation Brief</span>
                  </div>
                  <span className="px-2 py-0.5 rounded text-[10px] bg-purple-950 border border-purple-700 text-purple-300">
                    Confidence: {incidentBrief.confidence?.toUpperCase()}
                  </span>
                </div>

                <div className="space-y-3 text-xs">
                  <div>
                    <h4 className="text-[11px] uppercase tracking-wider text-purple-400 font-bold">Executive Incident Summary</h4>
                    <p className="text-slate-300 mt-1 leading-relaxed">{incidentBrief.incident_summary}</p>
                  </div>

                  <div>
                    <h4 className="text-[11px] uppercase tracking-wider text-purple-400 font-bold">Operational & Security Risk Analysis</h4>
                    <p className="text-slate-300 mt-1 leading-relaxed">{incidentBrief.risk_explanation}</p>
                  </div>

                  <div>
                    <h4 className="text-[11px] uppercase tracking-wider text-purple-400 font-bold">Chronological Behavioral Narrative</h4>
                    <p className="text-slate-300 mt-1 leading-relaxed">{incidentBrief.behavioral_story}</p>
                  </div>

                  <div>
                    <h4 className="text-[11px] uppercase tracking-wider text-purple-400 font-bold">Recommended SOC Investigation Steps</h4>
                    <ul className="list-disc list-inside space-y-1 text-slate-300 mt-1">
                      {incidentBrief.recommended_investigation_steps?.map((step, idx) => (
                        <li key={idx}>{step}</li>
                      ))}
                    </ul>
                  </div>

                  <div className="pt-3 border-t border-purple-950 text-[10px] text-slate-500 italic">
                    {incidentBrief.disclaimer}
                  </div>
                </div>
              </div>
            )}

            {/* Exact 20 Features Grid */}
            <div className="space-y-3 pt-2">
              <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono flex items-center gap-2">
                <Layers className="w-3.5 h-3.5 text-cyan-400" />
                Aggregated 20-Feature Schema Summary
              </h3>

              <div className="grid grid-cols-2 sm:grid-cols-4 md:grid-cols-5 gap-2 font-mono text-[11px]">
                {Object.entries(simResult.features || {}).map(([key, val]) => (
                  <div key={key} className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80 space-y-0.5">
                    <div className="text-[10px] text-slate-400 truncate" title={key}>{key}</div>
                    <div className="text-xs font-bold text-slate-100">{val}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
