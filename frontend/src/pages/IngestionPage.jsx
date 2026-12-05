import React, { useState, useEffect, useRef } from 'react';
import { Link } from 'react-router-dom';
import {
  UploadCloud,
  FileText,
  Play,
  Database,
  ShieldAlert,
  ArrowRight,
  RefreshCw,
  Cpu,
  Layers,
  CheckCircle2,
} from 'lucide-react';
import {
  uploadIngestionFile,
  getIngestionJobs,
  processIngestionJob,
  getDetectionJobs,
} from '../services/api';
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
import ErrorAlert from '../components/common/ErrorAlert';
import { LoadingSkeleton } from '../components/common/LoadingSkeleton';

function getJobStatusVariant(status) {
  if (status === 'COMPLETED') return 'success';
  if (status === 'FAILED') return 'error';
  return 'warning';
}

export default function IngestionPage() {
  const [selectedFile, setSelectedFile] = useState(null);
  const [fileTypeOverride, setFileTypeOverride] = useState('');
  const [isDragging, setIsDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState(null);
  const [uploadSuccess, setUploadSuccess] = useState(null);

  const [ingestionJobs, setIngestionJobs] = useState([]);
  const [detectionJobs, setDetectionJobs] = useState([]);
  const [loadingJobs, setLoadingJobs] = useState(true);
  const [detectingJobId, setDetectingJobId] = useState(null);
  const [activeDetectionResult, setActiveDetectionResult] = useState(null);

  const fileInputRef = useRef(null);

  const loadJobs = async () => {
    try {
      setLoadingJobs(true);
      const [ingRes, detRes] = await Promise.all([
        getIngestionJobs({ limit: 20 }),
        getDetectionJobs({ limit: 20 }),
      ]);
      setIngestionJobs(ingRes.jobs || []);
      setDetectionJobs(detRes || []);
    } catch (err) {
      console.error('Failed to load ingestion or detection jobs:', err);
    } finally {
      setLoadingJobs(false);
    }
  };

  useEffect(() => {
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) loadJobs();
    });
    return () => {
      cancelled = true;
    };
  }, []);

  const handleDragOver = (e) => {
    e.preventDefault();
    setIsDragging(true);
  };

  const handleDragLeave = (e) => {
    e.preventDefault();
    setIsDragging(false);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setIsDragging(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      validateAndSelectFile(e.dataTransfer.files[0]);
    }
  };

  const handleFileChange = (e) => {
    if (e.target.files && e.target.files.length > 0) {
      validateAndSelectFile(e.target.files[0]);
    }
  };

  const validateAndSelectFile = (file) => {
    setUploadError(null);
    setUploadSuccess(null);
    if (!file.name.toLowerCase().endsWith('.csv')) {
      setUploadError(
        'Invalid format. Please select an enterprise CERT telemetry CSV (.csv) file.'
      );
      setSelectedFile(null);
      return;
    }
    setSelectedFile(file);

    const lower = file.name.toLowerCase();
    for (const t of ['logon', 'device', 'file', 'email', 'http']) {
      if (lower.includes(t)) {
        setFileTypeOverride(t);
        return;
      }
    }
    setFileTypeOverride('');
  };

  const handleUpload = async () => {
    if (!selectedFile) return;

    try {
      setUploading(true);
      setUploadError(null);
      setUploadSuccess(null);

      const formData = new FormData();
      formData.append('file', selectedFile);
      if (fileTypeOverride) {
        formData.append('file_type', fileTypeOverride);
      }

      const res = await uploadIngestionFile(formData);
      setUploadSuccess(
        `Telemetry file '${res.job.filename}' successfully validated and ingested (${res.job.rows_processed?.toLocaleString()} rows).`
      );
      setSelectedFile(null);
      if (fileInputRef.current) fileInputRef.current.value = '';

      await loadJobs();
    } catch (err) {
      setUploadError(err.message || 'Telemetry upload and validation failed.');
    } finally {
      setUploading(false);
    }
  };

  const handleRunDetection = async (ingestionId) => {
    try {
      setDetectingJobId(ingestionId);
      setUploadError(null);
      setActiveDetectionResult(null);

      const res = await processIngestionJob(ingestionId);
      setActiveDetectionResult(res);
      await loadJobs();
    } catch (err) {
      setUploadError(err.message || 'Batch threat detection failed.');
    } finally {
      setDetectingJobId(null);
    }
  };

  const formatBytes = (bytes) => {
    if (!bytes || bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return `${parseFloat((bytes / Math.pow(k, i)).toFixed(2))} ${sizes[i]}`;
  };

  const activeJob = activeDetectionResult?.job || activeDetectionResult || {};

  return (
    <div className="space-y-6">
      <PageHeader
        title="CERT Telemetry Ingestion"
        subtitle="Upload CERT r4.2 CSV event logs to run automated feature extraction and batch Isolation Forest scoring"
        breadcrumbs={[{ label: 'Operations', to: '/' }, { label: 'Data Ingestion' }]}
        badge={
          <Badge variant="info" mono size="sm">
            Batch Pipeline
          </Badge>
        }
        actions={
          <Button
            type="button"
            variant="secondary"
            size="md"
            icon={RefreshCw}
            loading={loadingJobs}
            onClick={loadJobs}
          >
            Refresh Queue
          </Button>
        }
      />

      {uploadError && (
        <ErrorAlert
          title="Telemetry Ingestion Alert"
          message={uploadError}
          onRetry={() => setUploadError(null)}
        />
      )}

      {uploadSuccess && (
        <Toast
          variant="success"
          title="Telemetry Ingested"
          message={uploadSuccess}
          onDismiss={() => setUploadSuccess(null)}
        />
      )}

      {/* Upload Zone & Pipeline Architecture Spec */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <Card className="lg:col-span-2">
          <CardHeader
            title="Upload CERT Telemetry CSV"
            subtitle="Supported sources: logon, device, file, email, http"
            icon={UploadCloud}
          />
          <CardBody className="space-y-4">
            <div
              onDragOver={handleDragOver}
              onDragLeave={handleDragLeave}
              onDrop={handleDrop}
              onClick={() => fileInputRef.current?.click()}
              className={`rounded-[var(--radius-lg)] border-2 border-dashed p-8 text-center cursor-pointer transition-colors ${
                isDragging
                  ? 'border-accent bg-[var(--accent-tint)]'
                  : 'border-border-strong bg-surface-secondary/50 hover:border-accent/60'
              }`}
            >
              <input
                ref={fileInputRef}
                type="file"
                accept=".csv"
                onChange={handleFileChange}
                className="hidden"
              />
              <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-[var(--radius-md)] border border-border-subtle bg-surface text-accent">
                <FileText className="h-6 w-6" />
              </div>
              <p className="text-sm font-medium text-fg-primary">
                Drag and drop your CERT CSV file here, or{' '}
                <span className="text-accent font-semibold hover:underline">browse</span>
              </p>
              <p className="mt-1 text-xs text-fg-muted">
                Validates schema, user normalization, and required headers prior to ingestion
              </p>
            </div>

            {selectedFile && (
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-4">
                <div className="space-y-2 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-fg-primary truncate">
                      {selectedFile.name}
                    </span>
                    <Badge variant="neutral" mono size="sm">
                      {formatBytes(selectedFile.size)}
                    </Badge>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs text-fg-muted shrink-0">Log Type:</span>
                    <Select
                      aria-label="CERT Log Type"
                      value={fileTypeOverride}
                      onChange={(e) => setFileTypeOverride(e.target.value)}
                      wrapperClassName="w-60"
                    >
                      <option value="">Auto-Detect</option>
                      <option value="logon">logon.csv (Authentication)</option>
                      <option value="device">device.csv (Removable USB)</option>
                      <option value="file">file.csv (File Transfers)</option>
                      <option value="email">email.csv (Email Comms)</option>
                      <option value="http">http.csv (Web Browsing)</option>
                    </Select>
                  </div>
                </div>

                <Button
                  type="button"
                  variant="primary"
                  size="md"
                  icon={UploadCloud}
                  loading={uploading}
                  onClick={handleUpload}
                >
                  {uploading ? 'Validating & Ingesting...' : 'Upload Telemetry'}
                </Button>
              </div>
            )}
          </CardBody>
        </Card>

        <Card>
          <CardHeader title="Production ML Pipeline" icon={Cpu} />
          <CardBody className="flex flex-col justify-between space-y-5">
            <ul className="space-y-2.5 text-xs text-fg-secondary">
              <li className="flex items-center gap-2.5">
                <span className="h-1.5 w-1.5 rounded-full bg-accent shrink-0" />
                <span>20 Calibrated Features</span>
              </li>
              <li className="flex items-center gap-2.5">
                <span className="h-1.5 w-1.5 rounded-full bg-accent shrink-0" />
                <span>RobustScaler Normalization</span>
              </li>
              <li className="flex items-center gap-2.5">
                <span className="h-1.5 w-1.5 rounded-full bg-accent shrink-0" />
                <span>Isolation Forest (Contamination 1.5%)</span>
              </li>
              <li className="flex items-center gap-2.5">
                <span className="h-1.5 w-1.5 rounded-full bg-accent shrink-0" />
                <span>Calibrated 0–100 Severity Index</span>
              </li>
              <li className="flex items-center gap-2.5">
                <span className="h-1.5 w-1.5 rounded-full bg-accent shrink-0" />
                <span>
                  Alert Source: <code className="font-mono text-accent">CERT_INGESTION</code>
                </span>
              </li>
            </ul>

            <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5 space-y-1.5">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-fg-primary">
                <Layers className="h-3.5 w-3.5 text-accent" />
                <span>Idempotent Alert Upsert</span>
              </div>
              <p className="text-[11px] leading-relaxed text-fg-secondary">
                Re-running identical CERT telemetry updates the alert record without duplicating WebSocket alert counters.
              </p>
            </div>
          </CardBody>
        </Card>
      </div>

      {/* Active Detection Job Result */}
      {activeDetectionResult && (
        <Card className="border-[var(--accent-border)]">
          <CardHeader
            title="Batch Detection Completed Successfully"
            icon={CheckCircle2}
            actions={
              <Link
                to="/alerts"
                className="inline-flex items-center gap-1.5 rounded-[var(--radius-md)] border border-[var(--accent-border)] bg-[var(--accent-tint)] px-3 py-1.5 text-xs font-medium text-accent hover:opacity-85 transition-opacity"
              >
                <span>View Generated Alerts</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            }
          />
          <CardBody>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5">
                <div className="text-[11px] font-medium uppercase tracking-wider text-fg-muted">
                  Observations Analyzed
                </div>
                <div className="mt-1.5 font-sans text-2xl font-semibold tracking-[-0.03em] leading-none text-fg-primary tabular-nums">
                  {activeJob.observations_processed ?? 0}
                </div>
              </div>
              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5">
                <div className="text-[11px] font-medium uppercase tracking-wider text-fg-muted">
                  Unique Users
                </div>
                <div className="mt-1.5 font-sans text-2xl font-semibold tracking-[-0.03em] leading-none text-fg-primary tabular-nums">
                  {activeJob.users_processed ?? 0}
                </div>
              </div>
              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5">
                <div className="text-[11px] font-medium uppercase tracking-wider text-fg-muted">
                  Anomalies Detected
                </div>
                <div className="mt-1.5 font-sans text-2xl font-semibold tracking-[-0.03em] leading-none text-[var(--status-high)] tabular-nums">
                  {activeJob.anomalies_detected ?? 0}
                </div>
              </div>
              <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-3.5">
                <div className="text-[11px] font-medium uppercase tracking-wider text-fg-muted">
                  Observations Persisted
                </div>
                <div className="mt-1.5 font-sans text-2xl font-semibold tracking-[-0.03em] leading-none text-accent tabular-nums">
                  {activeDetectionResult.informational_alerts_created ??
                    activeJob.informational_alerts_created ??
                    0}
                </div>
              </div>
            </div>
          </CardBody>
        </Card>
      )}

      {/* Ingested Telemetry Queue */}
      <Card>
        <CardHeader
          title="Ingested Telemetry Queue"
          icon={Database}
          actions={
            <Badge variant="neutral" mono size="sm">
              {ingestionJobs.length} Jobs Logged
            </Badge>
          }
        />
        <CardBody className="p-0">
          {loadingJobs ? (
            <div className="p-6">
              <LoadingSkeleton count={4} />
            </div>
          ) : ingestionJobs.length === 0 ? (
            <div className="p-10 text-center text-xs text-fg-muted">
              No CERT telemetry files ingested yet. Upload a CSV file above to begin.
            </div>
          ) : (
            <TableContainer className="border-0 rounded-none">
              <Table>
                <TableHead>
                  <tr>
                    <TableHeaderCell>Ingestion ID</TableHeaderCell>
                    <TableHeaderCell>Filename</TableHeaderCell>
                    <TableHeaderCell>Log Type</TableHeaderCell>
                    <TableHeaderCell align="right">Rows</TableHeaderCell>
                    <TableHeaderCell align="right">Users</TableHeaderCell>
                    <TableHeaderCell>Date Range</TableHeaderCell>
                    <TableHeaderCell>Status</TableHeaderCell>
                    <TableHeaderCell align="right">Detection Action</TableHeaderCell>
                  </tr>
                </TableHead>
                <TableBody>
                  {ingestionJobs.map((job) => (
                    <TableRow key={job.ingestion_id}>
                      <TableCell mono className="font-semibold text-accent whitespace-nowrap">
                        {job.ingestion_id}
                      </TableCell>
                      <TableCell
                        className="max-w-[200px] truncate text-fg-primary font-medium"
                        title={job.filename}
                      >
                        {job.filename}
                      </TableCell>
                      <TableCell>
                        <Badge variant="neutral" mono size="sm">
                          {job.file_type}
                        </Badge>
                      </TableCell>
                      <TableCell align="right" mono className="tabular-nums">
                        {job.rows_processed?.toLocaleString() || 0}
                      </TableCell>
                      <TableCell align="right" mono className="tabular-nums">
                        {job.users_discovered || 0}
                      </TableCell>
                      <TableCell mono className="text-xs text-fg-secondary whitespace-nowrap tabular-nums">
                        {job.date_range?.start && job.date_range?.end
                          ? `${job.date_range.start} → ${job.date_range.end}`
                          : '—'}
                      </TableCell>
                      <TableCell>
                        <Badge variant={getJobStatusVariant(job.status)} mono size="sm">
                          {job.status}
                        </Badge>
                      </TableCell>
                      <TableCell align="right" className="whitespace-nowrap">
                        <Button
                          type="button"
                          variant="primary"
                          size="xs"
                          icon={Play}
                          loading={detectingJobId === job.ingestion_id}
                          disabled={detectingJobId === job.ingestion_id || job.status === 'FAILED'}
                          onClick={() => handleRunDetection(job.ingestion_id)}
                        >
                          {detectingJobId === job.ingestion_id ? 'Scoring...' : 'Run Detection'}
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
          )}
        </CardBody>
      </Card>

      {/* Batch Detection Runs */}
      <Card>
        <CardHeader
          title="Batch Detection Runs"
          icon={ShieldAlert}
          actions={
            <Link
              to="/alerts"
              className="inline-flex items-center gap-1 text-xs font-medium text-accent hover:underline"
            >
              <span>Go to Alerts Queue</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          }
        />
        <CardBody className="p-0">
          {detectionJobs.length === 0 ? (
            <div className="p-8 text-center text-xs text-fg-muted">
              No batch detection jobs executed yet. Click &quot;Run Detection&quot; on an ingested file.
            </div>
          ) : (
            <TableContainer className="border-0 rounded-none">
              <Table>
                <TableHead>
                  <tr>
                    <TableHeaderCell>Detection ID</TableHeaderCell>
                    <TableHeaderCell>Ingestion ID</TableHeaderCell>
                    <TableHeaderCell align="right">Observations</TableHeaderCell>
                    <TableHeaderCell align="right">Users</TableHeaderCell>
                    <TableHeaderCell align="right">Anomalies Detected</TableHeaderCell>
                    <TableHeaderCell>Status</TableHeaderCell>
                    <TableHeaderCell>Timestamp</TableHeaderCell>
                  </tr>
                </TableHead>
                <TableBody>
                  {detectionJobs.map((det) => (
                    <TableRow key={det.detection_id}>
                      <TableCell mono className="font-semibold text-accent whitespace-nowrap">
                        {det.detection_id}
                      </TableCell>
                      <TableCell mono className="text-fg-secondary whitespace-nowrap">
                        {det.ingestion_id}
                      </TableCell>
                      <TableCell align="right" mono className="tabular-nums">
                        {det.observations_processed}
                      </TableCell>
                      <TableCell align="right" mono className="tabular-nums">
                        {det.users_processed}
                      </TableCell>
                      <TableCell
                        align="right"
                        mono
                        className="font-semibold text-[var(--status-high)] tabular-nums"
                      >
                        {det.anomalies_detected}
                      </TableCell>
                      <TableCell>
                        <Badge variant={getJobStatusVariant(det.status)} mono size="sm">
                          {det.status}
                        </Badge>
                      </TableCell>
                      <TableCell mono className="text-xs text-fg-secondary whitespace-nowrap tabular-nums">
                        {det.completion_time
                          ? new Date(det.completion_time).toLocaleTimeString([], {
                              hour: '2-digit',
                              minute: '2-digit',
                              second: '2-digit',
                            })
                          : '—'}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
          )}
        </CardBody>
      </Card>
    </div>
  );
}
