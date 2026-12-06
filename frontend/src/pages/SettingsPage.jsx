import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Database,
  Brain,
  Sparkles,
  RefreshCw,
  Sun,
  Moon,
  Monitor,
  ShieldCheck,
  Trash2,
  Lock,
  AlertTriangle,
} from 'lucide-react';
import { getHealth } from '../services/api';
import { useAuth } from '../context/useAuth';
import { useTheme } from '../context/useTheme';
import { PageHeader } from '../components/ui/PageHeader';
import { Card, CardHeader, CardBody } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { Input } from '../components/ui/Input';
import { Modal } from '../components/ui/Modal';
import { Toast } from '../components/ui/Toast';
import ErrorAlert from '../components/common/ErrorAlert';
import { LoadingSpinner } from '../components/common/LoadingSkeleton';

export default function SettingsPage() {
  const { theme, preference, setTheme, resetToSystem } = useTheme();
  const { user, deleteAccount } = useAuth();
  const navigate = useNavigate();

  const [health, setHealth] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const [deleteModalOpen, setDeleteModalOpen] = useState(false);
  const [deletePassword, setDeletePassword] = useState('');
  const [deleteConfirmation, setDeleteConfirmation] = useState('');
  const [deleteAcknowledged, setDeleteAcknowledged] = useState(false);
  const [deleteError, setDeleteError] = useState(null);
  const [deletingAccount, setDeletingAccount] = useState(false);
  const [deleteSuccessNotice, setDeleteSuccessNotice] = useState(null);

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

  const handleOpenDeleteModal = () => {
    setDeletePassword('');
    setDeleteConfirmation('');
    setDeleteAcknowledged(false);
    setDeleteError(null);
    setDeleteModalOpen(true);
  };

  const handleCloseDeleteModal = () => {
    if (deletingAccount) return;
    setDeleteModalOpen(false);
    setDeletePassword('');
    setDeleteConfirmation('');
    setDeleteAcknowledged(false);
    setDeleteError(null);
  };

  const handleConfirmDeleteAccount = async (e) => {
    e.preventDefault();
    if (!deletePassword) {
      setDeleteError('Please enter your current password to confirm identity.');
      return;
    }
    if (deleteConfirmation.trim().toUpperCase() !== 'DELETE') {
      setDeleteError('Please type DELETE to confirm permanent account deletion.');
      return;
    }
    if (!deleteAcknowledged) {
      setDeleteError('Please acknowledge that account deletion is permanent.');
      return;
    }

    setDeletingAccount(true);
    setDeleteError(null);

    try {
      const res = await deleteAccount(deletePassword, deleteConfirmation.trim().toUpperCase());
      const msg =
        res?.message ||
        'Your account has been permanently deleted and historical audit records anonymized.';
      setDeleteModalOpen(false);
      setDeleteSuccessNotice(msg);
      navigate('/login', {
        replace: true,
        state: { accountDeletedMessage: msg },
      });
    } catch (err) {
      setDeleteError(err.message || 'Unable to delete account. Please verify your password.');
    } finally {
      setDeletingAccount(false);
    }
  };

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

      {/* Account Management & Permanent Deletion */}
      <Card>
        <CardHeader
          title="Account Lifecycle & Deletion"
          subtitle="Self-service credential removal with immutable preservation of SOC security evidence"
          icon={Trash2}
          actions={
            user?.email && (
              <Badge variant="neutral" mono size="sm">
                {user.email}
              </Badge>
            )
          }
        />
        <CardBody className="space-y-4">
          {deleteSuccessNotice && <Toast variant="success" message={deleteSuccessNotice} />}

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="rounded-[var(--radius-md)] border border-[var(--status-critical-border)] bg-[var(--status-critical-bg)] p-4 space-y-2">
              <p className="font-semibold text-[var(--status-critical)] uppercase tracking-wider text-[11px]">
                Permanently Removed
              </p>
              <ul className="space-y-1.5 text-fg-secondary list-disc list-inside leading-relaxed">
                <li>Your operator login credentials, password hash, and personal name/email.</li>
                <li>All active JWT sessions and WebSocket access tokens are revoked immediately.</li>
                <li>Your email address is released for future registration if needed.</li>
              </ul>
            </div>

            <div className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-4 space-y-2">
              <p className="font-semibold text-fg-primary uppercase tracking-wider text-[11px]">
                Preserved &amp; Anonymized Security Evidence
              </p>
              <ul className="space-y-1.5 text-fg-secondary list-disc list-inside leading-relaxed">
                <li>Alerts, anomaly detections, and historical telemetry/ML pipeline runs remain intact.</li>
                <li>SOC cases, analyst notes, checklists, and security audit timelines are preserved.</li>
                <li>
                  Your personal operator attribution in case logs is anonymized to{' '}
                  <span className="font-mono text-fg-primary">Deleted User</span>.
                </li>
              </ul>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-border-subtle">
            <p className="text-xs text-fg-secondary">
              Password re-authentication and explicit confirmation are required before deletion.
            </p>
            <Button
              type="button"
              variant="danger"
              size="md"
              icon={Trash2}
              onClick={handleOpenDeleteModal}
            >
              Delete My Account
            </Button>
          </div>
        </CardBody>
      </Card>

      <Modal
        isOpen={deleteModalOpen}
        onClose={handleCloseDeleteModal}
        title="Confirm Permanent Account Deletion"
        subtitle="This action permanently deletes your login access and cannot be undone."
        size="md"
      >
        <form onSubmit={handleConfirmDeleteAccount} className="space-y-4">
          <div className="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-[var(--status-critical-border)] bg-[var(--status-critical-bg)] p-3 text-xs text-fg-primary">
            <AlertTriangle
              className="w-4 h-4 text-[var(--status-critical)] shrink-0 mt-0.5"
              aria-hidden="true"
            />
            <p className="leading-relaxed">
              Account{' '}
              <span className="font-mono font-semibold">{user?.email || 'current operator'}</span>{' '}
              will be permanently deleted. Security alerts, cases, notes, and audit trails remain
              preserved under <span className="font-mono font-semibold">Deleted User</span>.
            </p>
          </div>

          {deleteError && <Toast variant="error" message={deleteError} />}

          <Input
            label="Current Password"
            type="password"
            icon={Lock}
            mono
            value={deletePassword}
            onChange={(e) => setDeletePassword(e.target.value)}
            required
            autoComplete="current-password"
            placeholder="Enter your password"
          />

          <Input
            label="Type DELETE to confirm"
            type="text"
            mono
            value={deleteConfirmation}
            onChange={(e) => setDeleteConfirmation(e.target.value)}
            required
            placeholder="DELETE"
          />

          <label className="flex items-start gap-2.5 text-xs text-fg-secondary cursor-pointer select-none">
            <input
              type="checkbox"
              checked={deleteAcknowledged}
              onChange={(e) => setDeleteAcknowledged(e.target.checked)}
              className="mt-0.5 rounded border-border-strong accent-[var(--status-critical)]"
            />
            <span>
              I understand my credentials will be permanently deleted, active sessions revoked, and
              historical investigation logs preserved as Deleted User.
            </span>
          </label>

          <div className="flex items-center justify-end gap-2 pt-2 border-t border-border-subtle">
            <Button
              type="button"
              variant="secondary"
              size="md"
              disabled={deletingAccount}
              onClick={handleCloseDeleteModal}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              variant="danger"
              size="md"
              icon={Trash2}
              loading={deletingAccount}
            >
              {deletingAccount ? 'Deleting Account...' : 'Permanently Delete Account'}
            </Button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
