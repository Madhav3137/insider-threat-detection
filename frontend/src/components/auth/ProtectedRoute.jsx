import React from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { useAuth } from '../../context/AuthContext';
import { ShieldAlert, RefreshCw, ArrowLeft } from 'lucide-react';
import { Link } from 'react-router-dom';

const ProtectedRoute = ({ children, allowedRoles }) => {
  const { isAuthenticated, isLoading, user } = useAuth();
  const location = useLocation();

  if (isLoading) {
    return (
      <div className="min-h-screen bg-slate-950 flex flex-col items-center justify-center text-slate-400">
        <RefreshCw className="w-8 h-8 animate-spin text-cyan-400 mb-3" />
        <p className="text-sm font-mono tracking-wider text-slate-400">VERIFYING SECURITY CREDENTIALS...</p>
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
        <div className="min-h-screen bg-slate-950 flex items-center justify-center p-4">
          <div className="max-w-md w-full bg-slate-900 border border-rose-500/30 rounded-xl p-8 text-center shadow-2xl">
            <div className="w-16 h-16 mx-auto bg-rose-500/10 border border-rose-500/30 rounded-2xl flex items-center justify-center text-rose-400 mb-5">
              <ShieldAlert className="w-8 h-8" />
            </div>
            <h2 className="text-xl font-bold text-white mb-2">Access Denied (403)</h2>
            <p className="text-sm text-slate-400 mb-6">
              Your security role (<span className="text-rose-400 font-mono font-semibold">{user?.role}</span>) does not have authorization to view this security operations resource.
            </p>
            <div className="p-3 bg-slate-950/60 rounded-lg border border-slate-800 text-xs font-mono text-slate-400 mb-6 text-left">
              <div>Required roles: <span className="text-cyan-400">{allowedRoles.join(', ')}</span></div>
              <div>Current user: <span className="text-slate-300">{user?.email}</span></div>
            </div>
            <Link
              to="/"
              className="inline-flex items-center justify-center gap-2 px-4 py-2.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-sm font-medium transition-colors w-full"
            >
              <ArrowLeft className="w-4 h-4" /> Return to Security Dashboard
            </Link>
          </div>
        </div>
      );
    }
  }

  return children;
};

export default ProtectedRoute;
