import React from 'react';
import { Navigate, useLocation, Link } from 'react-router-dom';
import { ShieldAlert, RefreshCw, ArrowLeft } from 'lucide-react';
import { useAuth } from '../../context/useAuth';
import { Card } from '../ui/Card';
import { Badge } from '../ui/Badge';

const ProtectedRoute = ({ children, allowedRoles }) => {
  const { isAuthenticated, isLoading, user } = useAuth();
  const location = useLocation();

  if (isLoading) {
    return (
      <div className="min-h-screen bg-app flex flex-col items-center justify-center text-fg-secondary gap-3">
        <RefreshCw className="w-7 h-7 animate-spin text-accent" aria-hidden="true" />
        <p className="text-xs font-medium uppercase tracking-[0.06em] text-fg-secondary">
          Verifying Security Credentials...
        </p>
      </div>
    );
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" state={{ from: location }} replace />;
  }

  if (allowedRoles && allowedRoles.length > 0) {
    const userRole = user?.role?.toUpperCase();
    const hasPermission = allowedRoles.some((r) => r.toUpperCase() === userRole);

    if (!hasPermission) {
      return (
        <div className="min-h-screen bg-app flex items-center justify-center p-4">
          <Card padding="lg" className="max-w-md w-full text-center">
            <div className="w-12 h-12 mx-auto rounded-[var(--radius-lg)] bg-[var(--status-critical-bg)] border border-[var(--status-critical-border)] flex items-center justify-center text-[var(--status-critical)] mb-4">
              <ShieldAlert className="w-6 h-6" aria-hidden="true" />
            </div>
            <h2 className="text-lg font-semibold text-fg-primary mb-2">Access Denied (403)</h2>
            <p className="text-xs sm:text-sm text-fg-secondary mb-5 leading-relaxed">
              Your security role ({' '}
              <Badge variant="critical" size="sm" mono>
                {user?.role}
              </Badge>{' '}
              ) does not have authorization to view this security operations resource.
            </p>
            <div className="p-3 bg-surface-secondary rounded-[var(--radius-md)] border border-border-subtle text-xs text-fg-secondary mb-5 text-left space-y-1">
              <div>
                Required roles:{' '}
                <span className="font-mono text-accent font-medium">{allowedRoles.join(', ')}</span>
              </div>
              <div>
                Current user: <span className="font-mono text-fg-primary">{user?.email}</span>
              </div>
            </div>
            <Link
              to="/"
              className="inline-flex items-center justify-center gap-2 h-9 px-4 bg-accent hover:bg-accent-hover text-accent-contrast rounded-[var(--radius-md)] text-sm font-medium transition-colors w-full"
            >
              <ArrowLeft className="w-4 h-4" aria-hidden="true" />
              <span>Return to Security Dashboard</span>
            </Link>
          </Card>
        </div>
      );
    }
  }

  return children;
};

export default ProtectedRoute;
