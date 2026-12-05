import React, { useState, useEffect, useCallback } from 'react';
import { useParams, useNavigate, Link } from 'react-router-dom';
import {
  ArrowLeft,
  Briefcase,
  User,
  Calendar,
  Cpu,
  Activity,
  ExternalLink,
  CheckCircle2,
  AlertTriangle,
} from 'lucide-react';
import {
  getAlert,
  updateAlertStatus,
  explainAlert,
  createCaseFromAlert,
} from '../services/api';
import { useAuth } from '../context/useAuth';
import { PageHeader } from '../components/ui/PageHeader';
import { Card, CardHeader, CardBody } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { Select } from '../components/ui/Input';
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
import StatusBadge from '../components/common/StatusBadge';
import AnomalyScoreGauge from '../components/common/AnomalyScoreGauge';
import { LoadingSkeleton } from '../components/common/LoadingSkeleton';
import ErrorAlert from '../components/common/ErrorAlert';
import DeviationBarChart from '../components/alerts/DeviationBarChart';
import AIIncidentBriefCard from '../components/alerts/AIIncidentBriefCard';

const STATUS_OPTIONS = [
  { value: 'OPEN', label: 'OPEN' },
  { value: 'INVESTIGATING', label: 'INVESTIGATING' },
  { value: 'RESOLVED', label: 'RESOLVED' },
  { value: 'FALSE_POSITIVE', label: 'FALSE POSITIVE' },
];

export function AlertDetailPage() {
  const { alertId, id } = useParams();
  const resolvedAlertId = (alertId || id || '').trim();
  const navigate = useNavigate();
  const { isViewer } = useAuth();

  const [alert, setAlert] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const [updatingStatus, setUpdatingStatus] = useState(false);
  const [generatingBrief, setGeneratingBrief] = useState(false);
  const [briefSource, setBriefSource] = useState('cached');
  const [briefError, setBriefError] = useState(null);

  const [creatingCase, setCreatingCase] = useState(false);
  const [toast, setToast] = useState(null);

  const loadAlert = useCallback(async () => {
    if (!resolvedAlertId || resolvedAlertId === 'undefined' || resolvedAlertId === 'null') {
      setAlert(null);
      setError('Alert identifier is missing or invalid.');
      setLoading(false);
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const data = await getAlert(resolvedAlertId);
      setAlert(data);
      if (data.incident_brief) {
        setBriefSource('cached');
      }
    } catch (err) {
      setAlert(null);
      setError(err.message || `Failed to load alert ${resolvedAlertId}.`);
    } finally {
      setLoading(false);
    }
  }, [resolvedAlertId]);

  useEffect(() => {
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) loadAlert();
    });
    return () => {
      cancelled = true;
    };
  }, [loadAlert]);

  const handleStatusChange = async (newStatus) => {
    if (!alert || newStatus === alert.status) return;
    setUpdatingStatus(true);
    try {
      const updated = await updateAlertStatus(alert.alert_id, newStatus);
      setAlert((prev) => ({ ...prev, ...updated }));
      setToast({
        variant: 'success',
        title: 'Status Updated',
        message: `Alert ${alert.alert_id} transitioned to ${newStatus}.`,
      });
    } catch (err) {
      setToast({
        variant: 'error',
        title: 'Status Update Failed',
        message: err.message || 'Could not update alert status.',
      });
    } finally {
      setUpdatingStatus(false);
    }
  };

  const handleExplain = async (regenerate = false) => {
    if (!alert) return;
    setGeneratingBrief(true);
    setBriefError(null);
    try {
      const res = await explainAlert(alert.alert_id, regenerate);
      if (res.incident_brief) {
        setAlert((prev) => ({
          ...prev,
          incident_brief: res.incident_brief,
        }));
        setBriefSource(res.source || (regenerate ? 'gemini' : 'cached'));
      }
      if (res.error) {
        setBriefError(res.error);
      }
    } catch (err) {
      setBriefError(err.message || 'Failed to generate AI incident brief.');
    } finally {
      setGeneratingBrief(false);
    }
  };

  const handleEscalateToCase = async () => {
    if (!alert) return;
    if (alert.case_id) {
      navigate(`/cases/${alert.case_id}`);
      return;
    }

    setCreatingCase(true);
    try {
      const createdCase = await createCaseFromAlert(alert.alert_id);
      setAlert((prev) => ({
        ...prev,
        case_id: createdCase.case_id,
        status: prev.status === 'OPEN' ? 'INVESTIGATING' : prev.status,
      }));
      navigate(`/cases/${createdCase.case_id}`);
    } catch (err) {
      const msg = err.message || 'Failed to escalate alert into a case.';
      const existingMatch = msg.match(/(CASE-\d{8}-\d{4})/);
      if (existingMatch) {
        setAlert((prev) => ({ ...prev, case_id: existingMatch[1] }));
        navigate(`/cases/${existingMatch[1]}`);
        return;
      }
      setToast({
        variant: 'error',
        title: 'Escalation Failed',
        message: msg,
      });
    } finally {
      setCreatingCase(false);
    }
  };

  if (loading) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Alert Investigation"
          breadcrumbs={[
            { label: 'Operations', to: '/' },
            { label: 'Alerts', to: '/alerts' },
            { label: resolvedAlertId || 'Unknown' },
          ]}
        />
        <LoadingSkeleton count={6} />
      </div>
    );
  }

  if (error || !alert) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Alert Investigation"
          breadcrumbs={[
            { label: 'Operations', to: '/' },
            { label: 'Alerts', to: '/alerts' },
            { label: resolvedAlertId || 'Unknown' },
          ]}
          actions={
            <Button variant="secondary" size="sm" icon={ArrowLeft} onClick={() => navigate('/alerts')}>
              Back to Alerts
            </Button>
          }
        />
        <ErrorAlert message={error || 'Alert record could not be located.'} onRetry={loadAlert} />
      </div>
    );
  }

  const deviations = alert.behavioral_deviations || [];
  const featureEntries = Object.entries(alert.features || {});
  const isModelAnomaly =
    alert.is_anomaly !== false && alert.alert_type !== 'INFORMATIONAL_OBSERVATION';

  return (
    <div className="space-y-6">
      {toast && (
        <Toast
          floating
          variant={toast.variant}
          title={toast.title}
          message={toast.message}
          onDismiss={() => setToast(null)}
        />
      )}

      <PageHeader
        title={alert.alert_id}
        subtitle={`Behavioral anomaly dossier for employee ${alert.user_id} observed on ${alert.date}`}
        breadcrumbs={[
          { label: 'Operations', to: '/' },
          { label: 'Alerts', to: '/alerts' },
          { label: alert.alert_id },
        ]}
        badge={
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={alert.severity} />
            <StatusBadge status={alert.status} />
            {isModelAnomaly ? (
              <Badge variant="teal" size="sm">
                <Cpu className="h-3 w-3" />
                Isolation Forest Anomaly
              </Badge>
            ) : (
              <Badge variant="neutral" size="sm">
                Informational Observation
              </Badge>
            )}
          </div>
        }
        actions={
          <div className="flex flex-wrap items-center gap-2.5">
            <Button
              variant="secondary"
              size="sm"
              icon={ArrowLeft}
              onClick={() => navigate('/alerts')}
            >
              Alerts
            </Button>

            {!isViewer && (
              <div className="w-44">
                <Select
                  aria-label="Update Alert Status"
                  value={alert.status}
                  disabled={updatingStatus}
                  onChange={(e) => handleStatusChange(e.target.value)}
                >
                  {STATUS_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </Select>
              </div>
            )}

            {alert.case_id ? (
              <Button
                variant="outline"
                size="sm"
                icon={ExternalLink}
                onClick={() => navigate(`/cases/${alert.case_id}`)}
              >
                View Case {alert.case_id}
              </Button>
            ) : (
              !isViewer && (
                <Button
                  variant="primary"
                  size="sm"
                  icon={Briefcase}
                  loading={creatingCase}
                  onClick={handleEscalateToCase}
                >
                  Escalate to Case
                </Button>
              )
            )}
          </div>
        }
      />

      {alert.case_id && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-[var(--radius-lg)] border border-[var(--accent-border)] bg-[var(--accent-tint)] px-4 py-3 text-xs">
          <div className="flex items-center gap-2.5 text-fg-primary">
            <CheckCircle2 className="h-4 w-4 text-accent shrink-0" />
            <span>
              Escalated to incident case{' '}
              <Link
                to={`/cases/${alert.case_id}`}
                className="font-mono font-semibold text-accent hover:underline"
              >
                {alert.case_id}
              </Link>
              . Track investigator assignments, RAG playbooks, and audit steps in Case Management.
            </span>
          </div>
          <Link
            to={`/cases/${alert.case_id}`}
            className="inline-flex items-center gap-1 font-medium text-accent hover:underline"
          >
            Open Case Dossier
            <ExternalLink className="h-3.5 w-3.5" />
          </Link>
        </div>
      )}

      {!isModelAnomaly && (
        <div className="flex items-start gap-2.5 rounded-[var(--radius-lg)] border border-[var(--status-info-border)] bg-[var(--status-info-bg)] px-4 py-3 text-xs text-[var(--status-info)]">
          <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
          <span>
            This record was logged as an elevated informational observation rather than a hard Isolation Forest outlier.
          </span>
        </div>
      )}

      {/* Summary Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <Card>
          <CardHeader title="Anomaly Risk Index" subtitle="Normalized Isolation Forest score" />
          <CardBody className="flex items-center justify-center py-6">
            <AnomalyScoreGauge score={alert.anomaly_score} size="lg" />
          </CardBody>
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader
            title="Telemetry & Subject Metadata"
            subtitle="Ingestion origin and model versioning details"
          />
          <CardBody>
            <dl className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-4">
              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5">
                <dt className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-fg-muted">
                  <User className="h-3.5 w-3.5 text-accent" />
                  Subject User
                </dt>
                <dd className="mt-1.5">
                  <Link
                    to={`/users/${alert.user_id}`}
                    className="font-mono text-sm font-semibold text-accent hover:underline"
                  >
                    {alert.user_id}
                  </Link>
                </dd>
              </div>

              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5">
                <dt className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-fg-muted">
                  <Calendar className="h-3.5 w-3.5 text-accent" />
                  Observation Date
                </dt>
                <dd className="mt-1.5 font-mono text-sm font-semibold text-fg-primary tabular-nums">
                  {alert.date}
                </dd>
              </div>

              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5">
                <dt className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-fg-muted">
                  <Cpu className="h-3.5 w-3.5 text-accent" />
                  Model Version
                </dt>
                <dd className="mt-1.5 font-mono text-sm font-semibold text-fg-primary">
                  {alert.model_version || 'v1.0-primary-20feat'}
                </dd>
              </div>

              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5">
                <dt className="text-[11px] font-medium uppercase tracking-wider text-fg-muted">
                  Telemetry Source
                </dt>
                <dd className="mt-1.5 font-mono text-xs font-medium text-fg-primary">
                  {alert.source || (alert.is_simulated ? 'SIMULATOR' : 'CERT_INGESTION')}
                </dd>
              </div>

              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5">
                <dt className="text-[11px] font-medium uppercase tracking-wider text-fg-muted">
                  Entity Classification
                </dt>
                <dd className="mt-1.5 font-mono text-xs font-medium text-fg-primary">
                  {alert.user_type || (alert.is_simulated ? 'SIMULATED' : 'CERT')}
                </dd>
              </div>

              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5">
                <dt className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-fg-muted">
                  <Activity className="h-3.5 w-3.5 text-accent" />
                  Top Signals
                </dt>
                <dd className="mt-1.5 font-mono text-sm font-semibold text-fg-primary tabular-nums">
                  {deviations.length} Deviating Features
                </dd>
              </div>
            </dl>
          </CardBody>
        </Card>
      </div>

      {/* AI Incident Brief */}
      <AIIncidentBriefCard
        brief={alert.incident_brief}
        source={briefSource}
        generating={generatingBrief}
        canGenerate={!isViewer}
        error={briefError}
        onGenerate={() => handleExplain(false)}
        onRegenerate={() => handleExplain(true)}
      />

      {/* Deviations Chart + Table */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <Card>
          <CardHeader
            title="Behavioral Baseline Deviations"
            subtitle="Observed feature magnitude compared against population baseline mean"
          />
          <CardBody>
            <DeviationBarChart deviations={deviations} />
          </CardBody>
        </Card>

        <Card>
          <CardHeader
            title="Z-Score Variance Breakdown"
            subtitle="Statistical distance from normal employee activity"
          />
          <CardBody className="p-0">
            {deviations.length ? (
              <TableContainer className="border-0 rounded-none">
                <Table>
                  <TableHead>
                    <tr>
                      <TableHeaderCell>Feature</TableHeaderCell>
                      <TableHeaderCell align="right">Observed</TableHeaderCell>
                      <TableHeaderCell align="right">Baseline</TableHeaderCell>
                      <TableHeaderCell align="right">Z-Score</TableHeaderCell>
                    </tr>
                  </TableHead>
                  <TableBody>
                    {deviations.map((dev, idx) => {
                      const z = Number(dev.z_score ?? 0);
                      const zVariant =
                        Math.abs(z) >= 3
                          ? 'critical'
                          : Math.abs(z) >= 2
                          ? 'high'
                          : 'medium';
                      return (
                        <TableRow key={`${dev.feature}-${idx}`}>
                          <TableCell mono className="text-xs text-fg-primary">
                            {dev.feature || dev.feature_name}
                          </TableCell>
                          <TableCell align="right" mono className="text-xs font-semibold tabular-nums">
                            {Number(dev.value ?? dev.observed_value ?? 0).toFixed(2)}
                          </TableCell>
                          <TableCell align="right" mono className="text-xs text-fg-secondary tabular-nums">
                            {dev.baseline_mean != null
                              ? Number(dev.baseline_mean).toFixed(2)
                              : '—'}
                          </TableCell>
                          <TableCell align="right">
                            <Badge variant={zVariant} mono size="sm">
                              {z >= 0 ? `+${z.toFixed(2)}` : z.toFixed(2)}σ
                            </Badge>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </TableContainer>
            ) : (
              <div className="p-6 text-center text-xs text-fg-muted">
                No statistical deviation items recorded.
              </div>
            )}
          </CardBody>
        </Card>
      </div>

      {/* Full Feature Vector */}
      {featureEntries.length > 0 && (
        <Card>
          <CardHeader
            title="20-Feature Daily Behavioral Vector"
            subtitle="Complete standardized telemetry snapshot ingested for Isolation Forest scoring"
          />
          <CardBody>
            <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-5 gap-3">
              {featureEntries.map(([key, val]) => (
                <div
                  key={key}
                  className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary px-3 py-2.5"
                >
                  <p className="truncate font-mono text-[11px] text-fg-muted" title={key}>
                    {key}
                  </p>
                  <p className="mt-1 font-mono text-sm font-semibold text-fg-primary tabular-nums">
                    {typeof val === 'number'
                      ? Number.isInteger(val)
                        ? val
                        : val.toFixed(2)
                      : String(val ?? '—')}
                  </p>
                </div>
              ))}
            </div>
          </CardBody>
        </Card>
      )}
    </div>
  );
}

export default AlertDetailPage;
