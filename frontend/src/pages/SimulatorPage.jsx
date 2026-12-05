import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  RotateCcw,
  Layers,
  ChevronRight,
  Terminal,
  Play,
  PlayCircle,
  Flame,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Cpu,
  Info,
  Moon,
  Usb,
  UserCheck,
  ExternalLink,
} from 'lucide-react';
import {
  runSimulation,
  runLiveSimulation,
  resetSimulation,
  explainAlert,
} from '../services/api';
import { PageHeader } from '../components/ui/PageHeader';
import { Card, CardHeader, CardBody } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { Input } from '../components/ui/Input';
import { Toast } from '../components/ui/Toast';
import {
  TableContainer,
  Table,
  TableHead,
  TableHeaderCell,
  TableBody,
  TableRow,
  TableCell,
} from '../components/ui/Table';
import SeverityBadge from '../components/common/SeverityBadge';
import AIIncidentBriefCard from '../components/alerts/AIIncidentBriefCard';
import DeviationBarChart from '../components/alerts/DeviationBarChart';

const PRESET_USERS = ['SIM_USER_001', 'SIM_USER_002', 'SIM_USER_003'];

const SCENARIOS = [
  {
    id: 'normal_employee',
    title: 'Normal Baseline Employee',
    description:
      'Typical 9-to-5 logon cadence, internal emails, and standard web browsing within normative Z-score bounds.',
    indicator: 'Low variance across all 20 telemetry dimensions',
    badge: 'LOW RISK',
    badgeVariant: 'low',
    icon: UserCheck,
  },
  {
    id: 'after_hours_activity',
    title: 'Nocturnal Access Escalation',
    description:
      'Off-hour workstation authentications combined with atypical web reconnaissance outside scheduled shift hours.',
    indicator: 'Spike in after_hours_login_count & after_hours_web_count',
    badge: 'MEDIUM / HIGH',
    badgeVariant: 'high',
    icon: Moon,
  },
  {
    id: 'usb_data_copy',
    title: 'Unauthorized USB Staging',
    description:
      'Sudden mount of multiple distinct removable storage drives accompanied by bulk multi-extension file copying.',
    indicator: 'Spike in usb_connect_count, unique_devices & files_copied',
    badge: 'HIGH RISK',
    badgeVariant: 'high',
    icon: Usb,
  },
  {
    id: 'multi_action_risk',
    title: 'Multi-Vector Exfiltration Chain',
    description:
      'Coordinated after-hours access, USB media staging, and large external emails with multiple attachments.',
    indicator: 'Compound Z-score surge across USB, Email & Login vectors',
    badge: 'CRITICAL',
    badgeVariant: 'critical',
    icon: ShieldAlert,
  },
];

export default function SimulatorPage() {
  const [selectedScenario, setSelectedScenario] = useState('multi_action_risk');
  const [selectedUser, setSelectedUser] = useState(PRESET_USERS[0]);
  const [customUser, setCustomUser] = useState('');

  const [simResult, setSimResult] = useState(null);
  const [liveSteps, setLiveSteps] = useState([]);
  const [currentStepIndex, setCurrentStepIndex] = useState(-1);

  const [isLoading, setIsLoading] = useState(false);
  const [isLiveRunning, setIsLiveRunning] = useState(false);
  const [isExplaining, setIsExplaining] = useState(false);

  const [incidentBrief, setIncidentBrief] = useState(null);
  const [briefSource, setBriefSource] = useState('gemini');
  const [error, setError] = useState(null);
  const [successMessage, setSuccessMessage] = useState(null);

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
    if (
      !window.confirm(
        'Reset will permanently remove ONLY simulator-generated alerts and briefs (is_simulated: true). Real CERT records will remain untouched. Proceed?'
      )
    ) {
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

  const handleGenerateBrief = async (regenerate = false) => {
    if (!simResult?.alert_id) return;

    setIsExplaining(true);
    setError(null);

    try {
      const res = await explainAlert(simResult.alert_id, regenerate);
      if (res.success && res.incident_brief) {
        setIncidentBrief(res.incident_brief);
        setBriefSource(res.source || 'gemini');
      }
    } catch (err) {
      setError(err.message || 'Failed to generate AI incident brief.');
    } finally {
      setIsExplaining(false);
    }
  };

  return (
    <div className="space-y-6 pb-8">
      <PageHeader
        title="Threat Simulator"
        subtitle="Generate synthetic behavioral telemetry, aggregate into the 20-feature schema, and evaluate live Isolation Forest detections"
        breadcrumbs={[{ label: 'Operations', to: '/' }, { label: 'Simulator' }]}
        badge={
          <Badge variant="teal" mono size="sm">
            <Activity className="h-3 w-3" />
            SOC Demonstration
          </Badge>
        }
        actions={
          <Button
            type="button"
            variant="danger"
            size="md"
            icon={RotateCcw}
            disabled={isLoading || isLiveRunning}
            onClick={handleReset}
            title="Purges only records marked with is_simulated: true"
          >
            Reset Simulator Data
          </Button>
        }
      />

      {error && (
        <Toast
          variant="error"
          title="Simulation Error"
          message={error}
          onDismiss={() => setError(null)}
        />
      )}

      {successMessage && (
        <Toast
          variant="success"
          title="Simulation Status"
          message={successMessage}
          onDismiss={() => setSuccessMessage(null)}
        />
      )}

      {/* Scenario Selector + Target Configuration */}
      <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
        <div className="lg:col-span-3 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-fg-secondary">
              <Layers className="h-3.5 w-3.5 text-accent" />
              1. Choose Behavioral Scenario
            </h2>
            <span className="text-xs text-fg-muted">Select synthetic telemetry pattern</span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
            {SCENARIOS.map((sc) => {
              const Icon = sc.icon;
              const isSelected = selectedScenario === sc.id;
              return (
                <button
                  key={sc.id}
                  type="button"
                  onClick={() => setSelectedScenario(sc.id)}
                  className={`text-left rounded-[var(--radius-lg)] border p-4 transition-colors flex flex-col justify-between cursor-pointer ${
                    isSelected
                      ? 'border-[var(--accent-border)] bg-[var(--accent-tint)]'
                      : 'border-border-subtle bg-surface hover:border-border-strong'
                  }`}
                  style={{ boxShadow: 'var(--shadow-card)' }}
                >
                  <div className="space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5 min-w-0">
                        <div
                          className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-[var(--radius-md)] border ${
                            isSelected
                              ? 'border-[var(--accent-border)] bg-surface text-accent'
                              : 'border-border-subtle bg-surface-secondary text-fg-muted'
                          }`}
                        >
                          <Icon className="h-4 w-4" />
                        </div>
                        <span className="font-semibold text-sm text-fg-primary leading-snug">
                          {sc.title}
                        </span>
                      </div>
                      <Badge variant={sc.badgeVariant} mono size="sm" className="shrink-0">
                        {sc.badge}
                      </Badge>
                    </div>
                    <p className="text-xs text-fg-secondary leading-relaxed">{sc.description}</p>
                  </div>

                  <div className="mt-3 pt-3 border-t border-border-subtle flex items-start justify-between gap-2 text-xs font-sans text-fg-muted">
                    <span className="leading-relaxed break-words" title={sc.indicator}>
                      {sc.indicator}
                    </span>
                    <ChevronRight
                      className={`h-3.5 w-3.5 mt-0.5 shrink-0 ${
                        isSelected ? 'text-accent' : 'text-fg-muted'
                      }`}
                    />
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        <Card className="flex flex-col justify-between">
          <CardHeader title="2. Synthetic Target" icon={Terminal} />
          <CardBody className="flex flex-1 flex-col justify-between space-y-5">
            <div className="space-y-3">
              <div>
                <span className="block text-xs font-medium text-fg-secondary mb-2">
                  Select Identity (Tagged SIMULATED)
                </span>
                <div className="grid grid-cols-3 gap-1.5">
                  {PRESET_USERS.map((usr) => {
                    const active = selectedUser === usr && !customUser;
                    return (
                      <button
                        key={usr}
                        type="button"
                        onClick={() => {
                          setSelectedUser(usr);
                          setCustomUser('');
                        }}
                        className={`rounded-[var(--radius-sm)] border px-2 py-1.5 font-mono text-[11px] transition-colors cursor-pointer ${
                          active
                            ? 'border-[var(--accent-border)] bg-[var(--accent-tint)] text-accent font-semibold'
                            : 'border-border-subtle bg-surface-secondary text-fg-secondary hover:text-fg-primary'
                        }`}
                      >
                        {usr.replace('SIM_USER_', 'SIM_')}
                      </button>
                    );
                  })}
                </div>
              </div>

              <Input
                mono
                placeholder="Or custom synthetic user ID..."
                value={customUser}
                onChange={(e) => setCustomUser(e.target.value.toUpperCase())}
                aria-label="Custom synthetic user ID"
              />

              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3 font-mono text-[11px] space-y-1.5">
                <div className="flex justify-between">
                  <span className="text-fg-muted">Active Target:</span>
                  <span className="font-semibold text-accent">{activeUserId}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-fg-muted">Database Tag:</span>
                  <span className="text-[var(--status-medium)]">user_type: SIMULATED</span>
                </div>
              </div>
            </div>

            <div className="space-y-2.5 pt-2">
              <Button
                type="button"
                variant="primary"
                size="md"
                icon={Play}
                loading={isLoading && !isLiveRunning}
                disabled={isLoading || isLiveRunning}
                onClick={handleRunSingle}
                className="w-full"
              >
                {isLoading && !isLiveRunning ? 'Evaluating Telemetry...' : 'Run Single Simulation'}
              </Button>

              <Button
                type="button"
                variant="outline"
                size="md"
                icon={PlayCircle}
                loading={isLiveRunning}
                disabled={isLoading || isLiveRunning}
                onClick={handleRunLive}
                className="w-full"
              >
                {isLiveRunning ? 'Streaming Steps...' : 'Run Progressive Stream'}
              </Button>
            </div>
          </CardBody>
        </Card>
      </div>

      {/* Live Progressive Stream */}
      {liveSteps.length > 0 && (
        <Card>
          <CardHeader
            title="Progressive Real-Time Event Stream"
            icon={Flame}
            actions={
              <Badge variant="teal" mono size="sm">
                Step {currentStepIndex + 1} of {liveSteps.length}
              </Badge>
            }
          />
          <CardBody>
            <div className="grid grid-cols-1 md:grid-cols-5 gap-3">
              {liveSteps.map((step, idx) => {
                const isActive = idx <= currentStepIndex;
                const isCurrent = idx === currentStepIndex;
                return (
                  <div
                    key={step.step}
                    className={`rounded-[var(--radius-md)] border p-3.5 transition-all flex flex-col justify-between ${
                      isCurrent
                        ? 'border-[var(--accent-border)] bg-[var(--accent-tint)]'
                        : isActive
                        ? 'border-border-strong bg-surface-secondary'
                        : 'border-border-subtle bg-surface-secondary/40 opacity-45'
                    }`}
                  >
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between gap-1">
                        <Badge variant="neutral" mono size="sm">
                          Step {step.step}
                        </Badge>
                        <SeverityBadge severity={step.severity} />
                      </div>
                      <div className="text-xs font-semibold text-fg-primary truncate">
                        {step.title}
                      </div>
                      <p className="text-[11px] text-fg-secondary leading-snug line-clamp-2">
                        {step.description}
                      </p>
                    </div>

                    <div className="mt-3 pt-2 border-t border-border-subtle font-mono text-[11px] flex items-center justify-between">
                      <span className="text-fg-muted">Score</span>
                      <span className="font-bold text-accent tabular-nums">
                        {step.anomaly_score.toFixed(1)}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          </CardBody>
        </Card>
      )}

      {/* Detection Output & Inspection */}
      {simResult && (
        <div className="space-y-6">
          <Card>
            <CardHeader
              title={
                simResult.is_anomaly ? 'Anomaly Outlier Detected' : 'Normal Baseline Behavior'
              }
              subtitle="Isolation Forest detection verdict and synthetic telemetry telemetry vector"
              icon={simResult.is_anomaly ? ShieldAlert : ShieldCheck}
              actions={
                <div className="flex flex-wrap items-center gap-2">
                  {simResult.alert_id && (
                    <Link
                      to={`/alerts/${simResult.alert_id}`}
                      className="inline-flex items-center gap-1.5 rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary px-2.5 py-1 font-mono text-xs font-medium text-accent hover:border-[var(--accent-border)] transition-colors"
                    >
                      <span>{simResult.alert_id}</span>
                      <ExternalLink className="h-3 w-3" />
                    </Link>
                  )}

                  {simResult.alert_id && (
                    <Button
                      type="button"
                      variant="primary"
                      size="xs"
                      icon={Sparkles}
                      loading={isExplaining}
                      onClick={() => handleGenerateBrief(false)}
                    >
                      {isExplaining ? 'Reasoning with Gemini...' : 'Generate AI Investigation Brief'}
                    </Button>
                  )}
                </div>
              }
            />
            <CardBody className="space-y-6">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
                <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-4 space-y-2">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-fg-muted">
                    Normalized Anomaly Score
                  </div>
                  <div className="font-sans text-2xl sm:text-[1.75rem] font-semibold tracking-[-0.03em] leading-none text-accent tabular-nums">
                    {simResult.anomaly_score.toFixed(2)}
                    <span className="font-mono text-xs font-normal text-fg-muted"> / 100</span>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-surface overflow-hidden border border-border-subtle">
                    <div
                      className="h-full rounded-full transition-all duration-500"
                      style={{
                        width: `${Math.min(100, Math.max(5, simResult.anomaly_score))}%`,
                        backgroundColor:
                          simResult.anomaly_score >= 75
                            ? 'var(--status-critical)'
                            : simResult.anomaly_score >= 50
                            ? 'var(--status-medium)'
                            : 'var(--status-low)',
                      }}
                    />
                  </div>
                </div>

                <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-4 space-y-2">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-fg-muted">
                    SOC Severity Tier
                  </div>
                  <div>
                    <SeverityBadge severity={simResult.severity} />
                  </div>
                  <div className="text-[11px] text-fg-muted">
                    Calibrated at 1.5% contamination
                  </div>
                </div>

                <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-4 space-y-1">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-fg-muted">
                    Events Generated
                  </div>
                  <div className="font-sans text-2xl sm:text-[1.75rem] font-semibold tracking-[-0.03em] leading-none text-fg-primary tabular-nums">
                    {simResult.events?.length || 0}
                  </div>
                  <div className="text-[11px] text-fg-muted">Total telemetry events</div>
                </div>

                <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-4 space-y-1">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-fg-muted">
                    Production Features
                  </div>
                  <div className="font-sans text-2xl sm:text-[1.75rem] font-semibold tracking-[-0.03em] leading-none text-fg-primary tabular-nums">
                    {Object.keys(simResult.features || {}).length}
                  </div>
                  <div className="text-[11px] text-[var(--status-low)]">
                    Exact 20-feature schema
                  </div>
                </div>
              </div>

              {/* Statistical Deviations Chart & Table */}
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-fg-primary">
                    <Cpu className="h-3.5 w-3.5 text-accent" />
                    Why did the model flag this? (Empirical Feature Deviations)
                  </h3>
                  <span className="font-mono text-[11px] text-fg-muted">
                    Z-score vs CERT training population mean
                  </span>
                </div>

                {simResult.deviations?.length > 0 ? (
                  <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
                    <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3">
                      <DeviationBarChart deviations={simResult.deviations} />
                    </div>

                    <TableContainer>
                      <Table>
                        <TableHead>
                          <tr>
                            <TableHeaderCell>Feature</TableHeaderCell>
                            <TableHeaderCell align="right">Observed</TableHeaderCell>
                            <TableHeaderCell align="right">Baseline</TableHeaderCell>
                            <TableHeaderCell align="right">Z-Score</TableHeaderCell>
                            <TableHeaderCell>Tier</TableHeaderCell>
                          </tr>
                        </TableHead>
                        <TableBody>
                          {simResult.deviations.map((dev, idx) => (
                            <TableRow key={`${dev.feature}-${idx}`}>
                              <TableCell mono className="font-medium text-fg-primary">
                                {dev.feature}
                              </TableCell>
                              <TableCell align="right" mono className="font-semibold text-accent tabular-nums">
                                {dev.value}
                              </TableCell>
                              <TableCell align="right" mono className="text-fg-secondary tabular-nums">
                                {dev.baseline_mean ?? 'N/A'}
                              </TableCell>
                              <TableCell align="right" mono className="font-semibold text-[var(--status-medium)] tabular-nums">
                                {dev.z_score >= 0
                                  ? `+${dev.z_score.toFixed(2)}σ`
                                  : `${dev.z_score.toFixed(2)}σ`}
                              </TableCell>
                              <TableCell>
                                <Badge
                                  variant={dev.anomaly_signal === 'HIGH' ? 'critical' : 'medium'}
                                  mono
                                  size="sm"
                                >
                                  {dev.anomaly_signal || 'ELEVATED'}
                                </Badge>
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </TableContainer>
                  </div>
                ) : (
                  <div className="flex items-center gap-2 rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-4 text-xs text-fg-secondary">
                    <Info className="h-4 w-4 text-accent shrink-0" />
                    <span>
                      No extreme behavioral deviations detected. All features fall within typical baseline variance (&lt; 1.5σ).
                    </span>
                  </div>
                )}
              </div>

              {/* Aggregated 20-Feature Schema Summary */}
              <div className="space-y-3 pt-2 border-t border-border-subtle">
                <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-fg-primary">
                  <Layers className="h-3.5 w-3.5 text-accent" />
                  Aggregated 20-Feature Schema Summary
                </h3>
                <div className="grid grid-cols-2 sm:grid-cols-4 md:grid-cols-5 gap-2.5">
                  {Object.entries(simResult.features || {}).map(([key, val]) => (
                    <div
                      key={key}
                      className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary px-3 py-2 space-y-0.5"
                    >
                      <div className="truncate font-mono text-[10px] text-fg-muted" title={key}>
                        {key}
                      </div>
                      <div className="font-mono text-xs font-bold text-fg-primary tabular-nums">
                        {val}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </CardBody>
          </Card>

          {(incidentBrief || isExplaining) && (
            <AIIncidentBriefCard
              brief={incidentBrief}
              source={briefSource}
              generating={isExplaining}
              canGenerate={Boolean(simResult.alert_id)}
              onGenerate={() => handleGenerateBrief(false)}
              onRegenerate={() => handleGenerateBrief(true)}
            />
          )}
        </div>
      )}
    </div>
  );
}
