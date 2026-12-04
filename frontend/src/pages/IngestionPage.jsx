import React, { useState, useEffect, useRef } from 'react';
import { Link } from 'react-router-dom';
import {
  UploadCloud,
  FileText,
  Play,
  CheckCircle2,
  Database,
  ShieldAlert,
  ArrowRight,
  RefreshCw,
  Cpu,
  Layers,
} from 'lucide-react';
import {
  uploadIngestionFile,
  getIngestionJobs,
  processIngestionJob,
  getDetectionJobs,
} from '../services/api';
import ErrorAlert from '../components/common/ErrorAlert';
import { LoadingSkeleton } from '../components/common/LoadingSkeleton';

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
      const file = e.dataTransfer.files[0];
      validateAndSelectFile(file);
    }
  };

  const handleFileChange = (e) => {
    if (e.target.files && e.target.files.length > 0) {
      const file = e.target.files[0];
      validateAndSelectFile(file);
    }
  };

  const validateAndSelectFile = (file) => {
    setUploadError(null);
    setUploadSuccess(null);
    if (!file.name.toLowerCase().endsWith('.csv')) {
      setUploadError('Invalid format. Please select an enterprise CERT telemetry CSV (.csv) file.');
      setSelectedFile(null);
      return;
    }
    setSelectedFile(file);

    // Auto-detect type hint from filename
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
      setUploadSuccess(`Telemetry file '${res.job.filename}' successfully validated and ingested (${res.job.rows_processed?.toLocaleString()} rows).`);
      setSelectedFile(null);
      if (fileInputRef.current) fileInputRef.current.value = '';

      // Reload jobs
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
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl sm:text-2xl font-black text-slate-100 font-mono tracking-tight flex items-center gap-2">
            <span>CERT Telemetry Ingestion</span>
            <span className="text-xs px-2 py-0.5 rounded bg-blue-950/80 border border-blue-800 text-blue-300 font-mono">
              Batch Pipeline
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1 font-mono">
            Process real CERT r4.2 event streams through existing feature extraction and Isolation Forest
          </p>
        </div>

        <button
          onClick={loadJobs}
          disabled={loadingJobs}
          className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-800/80 hover:bg-slate-700/80 text-slate-300 text-xs font-mono font-medium border border-slate-700 transition-colors cursor-pointer w-fit"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loadingJobs ? 'animate-spin text-cyan-400' : ''}`} />
          <span>Refresh Queue</span>
        </button>
      </div>

      {/* Notifications */}
      {uploadError && (
        <ErrorAlert
          title="Telemetry Ingestion Alert"
          message={uploadError}
          onRetry={() => setUploadError(null)}
        />
      )}

      {uploadSuccess && (
        <div className="p-4 rounded-lg bg-emerald-950/40 border border-emerald-800/60 text-emerald-300 flex items-center justify-between">
          <div className="flex items-center gap-2 text-xs font-mono">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{uploadSuccess}</span>
          </div>
          <button
            onClick={() => setUploadSuccess(null)}
            className="text-xs text-emerald-400 hover:text-emerald-200 underline cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Section 1: Upload Zone */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 bg-[#0c1222] border border-slate-800 rounded-xl p-6 shadow-xl space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
            <div className="flex items-center gap-2">
              <UploadCloud className="w-5 h-5 text-cyan-400" />
              <h2 className="text-sm font-bold text-slate-100 font-mono uppercase tracking-wider">
                Upload CERT Telemetry CSV
              </h2>
            </div>
            <span className="text-[10px] text-slate-400 font-mono">
              Supported: logon, device, file, email, http
            </span>
          </div>

          {/* Drag & Drop Box */}
          <div
            onDragOver={handleDragOver}
            onDragLeave={handleDragLeave}
            onDrop={handleDrop}
            onClick={() => fileInputRef.current?.click()}
            className={`border-2 border-dashed rounded-xl p-8 text-center cursor-pointer transition-all ${
              isDragging
                ? 'border-cyan-400 bg-cyan-950/20 shadow-lg shadow-cyan-500/10'
                : 'border-slate-700/80 hover:border-slate-600 bg-slate-900/30'
            }`}
          >
            <input
              ref={fileInputRef}
              type="file"
              accept=".csv"
              onChange={handleFileChange}
              className="hidden"
            />
            <div className="w-12 h-12 rounded-xl bg-slate-800/80 border border-slate-700 flex items-center justify-center mx-auto mb-3 text-cyan-400">
              <FileText className="w-6 h-6" />
            </div>
            <p className="text-xs font-semibold text-slate-200">
              Drag and drop your CERT CSV file here, or{' '}
              <span className="text-cyan-400 hover:underline">browse</span>
            </p>
            <p className="text-[10px] text-slate-400 mt-1 font-mono">
              Validates schema, user normalization, and required headers prior to ingestion
            </p>
          </div>

          {/* Selected File Card & Actions */}
          {selectedFile && (
            <div className="p-4 rounded-lg bg-slate-900/80 border border-slate-700/80 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-bold text-slate-200 font-mono">
                    {selectedFile.name}
                  </span>
                  <span className="text-[10px] px-2 py-0.5 rounded bg-slate-800 text-slate-400 font-mono">
                    {formatBytes(selectedFile.size)}
                  </span>
                </div>
                <div className="flex items-center gap-2 text-[11px] text-slate-400 font-mono">
                  <span>Log Type:</span>
                  <select
                    value={fileTypeOverride}
                    onChange={(e) => setFileTypeOverride(e.target.value)}
                    className="bg-slate-950 border border-slate-700 rounded px-2 py-0.5 text-xs text-slate-200 font-mono"
                  >
                    <option value="">Auto-Detect</option>
                    <option value="logon">logon.csv (Authentication)</option>
                    <option value="device">device.csv (Removable USB)</option>
                    <option value="file">file.csv (File Transfers)</option>
                    <option value="email">email.csv (Email Comms)</option>
                    <option value="http">http.csv (Web Browsing)</option>
                  </select>
                </div>
              </div>

              <button
                onClick={handleUpload}
                disabled={uploading}
                className="px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white text-xs font-mono font-bold flex items-center gap-2 transition-all shadow-md shadow-cyan-500/20 disabled:opacity-50 cursor-pointer"
              >
                {uploading ? (
                  <>
                    <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                    <span>Validating & Ingesting...</span>
                  </>
                ) : (
                  <>
                    <UploadCloud className="w-4 h-4" />
                    <span>Upload Telemetry</span>
                  </>
                )}
              </button>
            </div>
          )}
        </div>

        {/* Pipeline Architecture Spec Card */}
        <div className="bg-[#0c1222] border border-slate-800 rounded-xl p-6 shadow-xl flex flex-col justify-between space-y-4">
          <div>
            <div className="flex items-center gap-2 border-b border-slate-800/80 pb-3 mb-3">
              <Cpu className="w-4 h-4 text-cyan-400" />
              <h3 className="text-xs font-bold text-slate-200 font-mono uppercase tracking-wider">
                Production ML Pipeline
              </h3>
            </div>
            <ul className="space-y-2.5 text-[11px] text-slate-300 font-mono">
              <li className="flex items-center gap-2">
                <span className="w-1.5 h-1.5 rounded-full bg-cyan-400" />
                <span>20 Calibrated Features</span>
              </li>
              <li className="flex items-center gap-2">
                <span className="w-1.5 h-1.5 rounded-full bg-cyan-400" />
                <span>RobustScaler Normalization</span>
              </li>
              <li className="flex items-center gap-2">
                <span className="w-1.5 h-1.5 rounded-full bg-cyan-400" />
                <span>Isolation Forest (Contamination 1.5%)</span>
              </li>
              <li className="flex items-center gap-2">
                <span className="w-1.5 h-1.5 rounded-full bg-cyan-400" />
                <span>Calibrated 0-100 Severity Index</span>
              </li>
              <li className="flex items-center gap-2">
                <span className="w-1.5 h-1.5 rounded-full bg-cyan-400" />
                <span>Alert Source: <code className="text-cyan-300">CERT_INGESTION</code></span>
              </li>
            </ul>
          </div>

          <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800 text-[10px] text-slate-400 font-mono space-y-1">
            <div className="text-slate-300 font-bold flex items-center gap-1.5">
              <Layers className="w-3.5 h-3.5 text-blue-400" />
              <span>Idempotent Alert Upsert</span>
            </div>
            <p>
              Re-running identical CERT telemetry updates the alert document without creating duplicate alert records.
            </p>
          </div>
        </div>
      </div>

      {/* Section 3: Active Detection Job Result (if any recently triggered) */}
      {activeDetectionResult && (
        <div className="p-5 rounded-xl bg-[#0c1222] border border-cyan-500/40 shadow-xl shadow-cyan-500/5 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <CheckCircle2 className="w-5 h-5 text-emerald-400" />
              <h3 className="text-sm font-bold text-slate-100 font-mono">
                Batch Detection Completed Successfully
              </h3>
            </div>
            <Link
              to="/alerts"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500/10 hover:bg-cyan-500/20 border border-cyan-500/40 text-cyan-300 text-xs font-mono font-semibold transition-all"
            >
              <span>View Generated Alerts</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2">
            <div className="p-3 rounded-lg bg-slate-900/60 border border-slate-800">
              <div className="text-[10px] text-slate-400 font-mono uppercase">Observations Analyzed</div>
              <div className="text-lg font-bold text-slate-100 font-mono mt-0.5">
                {activeDetectionResult.job?.observations_processed ?? activeDetectionResult.observations_processed ?? 0}
              </div>
            </div>
            <div className="p-3 rounded-lg bg-slate-900/60 border border-slate-800">
              <div className="text-[10px] text-slate-400 font-mono uppercase">Unique Users</div>
              <div className="text-lg font-bold text-slate-100 font-mono mt-0.5">
                {activeDetectionResult.job?.users_processed ?? activeDetectionResult.users_processed ?? 0}
              </div>
            </div>
            <div className="p-3 rounded-lg bg-slate-900/60 border border-slate-800">
              <div className="text-[10px] text-slate-400 font-mono uppercase">Anomalies Detected</div>
              <div className="text-lg font-bold text-amber-400 font-mono mt-0.5">
                {activeDetectionResult.job?.anomalies_detected ?? activeDetectionResult.anomalies_detected ?? 0}
              </div>
            </div>
            <div className="p-3 rounded-lg bg-slate-900/60 border border-slate-800">
              <div className="text-[10px] text-slate-400 font-mono uppercase">Records Persisted</div>
              <div className="text-lg font-bold text-cyan-400 font-mono mt-0.5">
                {activeDetectionResult.alerts_created ?? 0}
              </div>
              <div className="text-[10px] text-slate-500 font-mono mt-0.5">
                {activeDetectionResult.anomaly_alerts_created ?? 0} anomaly /{' '}
                {activeDetectionResult.informational_alerts_created ?? 0} observation
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Section 2: Ingestion Jobs Table */}
      <div className="bg-[#0c1222] border border-slate-800 rounded-xl overflow-hidden shadow-xl">
        <div className="p-4 border-b border-slate-800/80 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Database className="w-4 h-4 text-cyan-400" />
            <h2 className="text-sm font-bold text-slate-100 font-mono uppercase tracking-wider">
              Ingested Telemetry Queue
            </h2>
          </div>
          <span className="text-xs text-slate-400 font-mono">
            {ingestionJobs.length} Jobs Logged
          </span>
        </div>

        {loadingJobs ? (
          <div className="p-6">
            <LoadingSkeleton count={3} className="h-12" />
          </div>
        ) : ingestionJobs.length === 0 ? (
          <div className="p-12 text-center text-slate-400 text-xs font-mono">
            No CERT telemetry files ingested yet. Upload a CSV file above to begin.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-900/60 text-slate-400 uppercase text-[10px] border-b border-slate-800">
                <tr>
                  <th className="px-4 py-3">Ingestion ID</th>
                  <th className="px-4 py-3">Filename</th>
                  <th className="px-4 py-3">Log Type</th>
                  <th className="px-4 py-3">Rows</th>
                  <th className="px-4 py-3">Users</th>
                  <th className="px-4 py-3">Date Range</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3 text-right">Detection Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-slate-300">
                {ingestionJobs.map((job) => (
                  <tr key={job.ingestion_id} className="hover:bg-slate-900/40 transition-colors">
                    <td className="px-4 py-3 text-cyan-400 font-semibold">{job.ingestion_id}</td>
                    <td className="px-4 py-3 truncate max-w-[180px]" title={job.filename}>
                      {job.filename}
                    </td>
                    <td className="px-4 py-3">
                      <span className="px-2 py-0.5 rounded text-[10px] uppercase font-bold bg-slate-800 text-slate-300 border border-slate-700">
                        {job.file_type}
                      </span>
                    </td>
                    <td className="px-4 py-3">{job.rows_processed?.toLocaleString() || 0}</td>
                    <td className="px-4 py-3">{job.users_discovered || 0}</td>
                    <td className="px-4 py-3 text-[11px] text-slate-400">
                      {job.date_range?.start && job.date_range?.end
                        ? `${job.date_range.start} → ${job.date_range.end}`
                        : '—'}
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          job.status === 'COMPLETED'
                            ? 'bg-emerald-950/80 border border-emerald-800 text-emerald-300'
                            : job.status === 'FAILED'
                            ? 'bg-red-950/80 border border-red-800 text-red-300'
                            : 'bg-amber-950/80 border border-amber-800 text-amber-300'
                        }`}
                      >
                        {job.status}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-right">
                      <button
                        onClick={() => handleRunDetection(job.ingestion_id)}
                        disabled={detectingJobId === job.ingestion_id || job.status === 'FAILED'}
                        className="inline-flex items-center gap-1.5 px-3 py-1 rounded bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 text-white text-[11px] font-bold transition-all shadow-sm shadow-blue-500/20 disabled:opacity-40 cursor-pointer"
                      >
                        {detectingJobId === job.ingestion_id ? (
                          <>
                            <RefreshCw className="w-3 h-3 animate-spin" />
                            <span>Scoring...</span>
                          </>
                        ) : (
                          <>
                            <Play className="w-3 h-3 fill-current" />
                            <span>Run Detection</span>
                          </>
                        )}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Section 4: Recent Detection Jobs History */}
      <div className="bg-[#0c1222] border border-slate-800 rounded-xl overflow-hidden shadow-xl">
        <div className="p-4 border-b border-slate-800/80 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-amber-400" />
            <h2 className="text-sm font-bold text-slate-100 font-mono uppercase tracking-wider">
              Batch Detection Runs
            </h2>
          </div>
          <Link
            to="/alerts"
            className="text-xs text-cyan-400 hover:text-cyan-300 font-mono flex items-center gap-1"
          >
            <span>Go to Alerts Queue</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        </div>

        {detectionJobs.length === 0 ? (
          <div className="p-8 text-center text-slate-400 text-xs font-mono">
            No batch detection jobs executed yet. Click "Run Detection" on an ingested file.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-900/60 text-slate-400 uppercase text-[10px] border-b border-slate-800">
                <tr>
                  <th className="px-4 py-3">Detection ID</th>
                  <th className="px-4 py-3">Ingestion ID</th>
                  <th className="px-4 py-3">Observations</th>
                  <th className="px-4 py-3">Users</th>
                  <th className="px-4 py-3">Anomalies Detected</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-slate-300">
                {detectionJobs.map((det) => (
                  <tr key={det.detection_id} className="hover:bg-slate-900/40 transition-colors">
                    <td className="px-4 py-3 text-cyan-400 font-semibold">{det.detection_id}</td>
                    <td className="px-4 py-3 text-slate-400">{det.ingestion_id}</td>
                    <td className="px-4 py-3">{det.observations_processed}</td>
                    <td className="px-4 py-3">{det.users_processed}</td>
                    <td className="px-4 py-3 font-bold text-amber-400">
                      {det.anomalies_detected}
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          det.status === 'COMPLETED'
                            ? 'bg-emerald-950/80 border border-emerald-800 text-emerald-300'
                            : det.status === 'FAILED'
                            ? 'bg-red-950/80 border border-red-800 text-red-300'
                            : 'bg-amber-950/80 border border-amber-800 text-amber-300'
                        }`}
                      >
                        {det.status}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-[11px] text-slate-400">
                      {det.completion_time
                        ? new Date(det.completion_time).toLocaleTimeString([], {
                            hour: '2-digit',
                            minute: '2-digit',
                            second: '2-digit',
                          })
                        : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
