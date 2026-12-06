import React, { useState } from 'react';
import { useNavigate, useLocation, Link } from 'react-router-dom';
import { Shield, Lock, Mail, ArrowRight, Sun, Moon } from 'lucide-react';
import { useAuth } from '../context/useAuth';
import { useTheme } from '../context/useTheme';
import { Card } from '../components/ui/Card';
import { Input } from '../components/ui/Input';
import { Button, IconButton } from '../components/ui/Button';
import { Toast } from '../components/ui/Toast';

const LoginPage = () => {
  const { login, authNotice, clearAuthNotice } = useAuth();
  const { isDark, toggleTheme } = useTheme();
  const navigate = useNavigate();
  const location = useLocation();

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState(null);
  const [needsVerification, setNeedsVerification] = useState(false);
  const [isLoading, setIsLoading] = useState(false);

  const from = location.state?.from?.pathname || '/';
  const noticeMessage = location.state?.accountDeletedMessage || authNotice || null;

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!email || !password) {
      setError('Please enter both email and password.');
      return;
    }

    setIsLoading(true);
    setError(null);
    setNeedsVerification(false);
    clearAuthNotice();

    try {
      await login(email, password);
      navigate(from, { replace: true });
    } catch (err) {
      const msg = err.message || 'Login failed. Please check your credentials.';
      setError(msg);
      if (err.status === 403 || /not verified|verification/i.test(msg)) {
        setNeedsVerification(true);
      }
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-app text-fg-primary flex flex-col justify-between p-4 sm:p-6">
      {/* Top Bar: Branding & Theme Toggle */}
      <div className="flex items-center justify-between max-w-5xl w-full mx-auto">
        <div className="flex items-center gap-2 text-xs font-sans text-fg-secondary">
          <Shield className="w-4 h-4 text-accent" aria-hidden="true" />
          <span className="font-semibold text-fg-primary">SentinelAI</span>
          <span className="text-fg-muted">/</span>
          <span>SOC Authentication</span>
        </div>

        <IconButton
          onClick={toggleTheme}
          variant="secondary"
          aria-label={`Switch to ${isDark ? 'light' : 'dark'} theme`}
          title={`Switch to ${isDark ? 'light' : 'dark'} theme`}
        >
          {isDark ? <Sun className="w-4 h-4 text-[var(--status-medium)]" /> : <Moon className="w-4 h-4 text-accent" />}
        </IconButton>
      </div>

      {/* Centered Login Card */}
      <div className="w-full max-w-md mx-auto my-8">
        <div className="text-center mb-6">
          <div className="w-11 h-11 mx-auto rounded-[var(--radius-lg)] bg-[var(--accent-tint)] border border-[var(--accent-border)] flex items-center justify-center text-accent mb-3">
            <Shield className="w-5 h-5" aria-hidden="true" />
          </div>
          <h1 className="text-2xl font-semibold tracking-[-0.025em] leading-[1.2] text-fg-primary">
            Sentinel<span className="text-accent">AI</span> Operations Console
          </h1>
          <p className="text-xs text-fg-secondary mt-1">
            Behavioral Threat Intelligence &amp; Insider Risk Analytics
          </p>
        </div>

        <Card padding="lg">
          <div className="mb-5">
            <h2 className="text-base font-semibold text-fg-primary">Operator Sign In</h2>
            <p className="text-xs text-fg-secondary mt-0.5">
              Enter your authorized credentials to access SOC workflows.
            </p>
          </div>

          {noticeMessage && <Toast variant="success" message={noticeMessage} className="mb-4" />}
          {error && <Toast variant="error" message={error} className="mb-4" />}
          {needsVerification && (
            <div className="mb-4 rounded-[var(--radius-md)] border border-[var(--accent-border)] bg-[var(--accent-tint)] px-3 py-2.5 text-xs flex items-center justify-between gap-3">
              <span className="text-fg-primary">Complete your 6-digit email OTP verification to sign in.</span>
              <Link
                to="/verify-email"
                state={{ email }}
                className="font-semibold text-accent hover:text-accent-hover underline underline-offset-4 shrink-0"
              >
                Verify Email
              </Link>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <Input
              label="Workstation Email"
              type="email"
              icon={Mail}
              mono
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
              autoComplete="email"
              placeholder="analyst@sentinel.ai"
            />

            <Input
              label="Access Password"
              type="password"
              icon={Lock}
              mono
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              autoComplete="current-password"
              placeholder="••••••••••••"
            />

            <Button
              type="submit"
              variant="primary"
              size="lg"
              loading={isLoading}
              className="w-full mt-2"
            >
              <span>{isLoading ? 'Authenticating...' : 'Sign In to Console'}</span>
              {!isLoading && <ArrowRight className="w-4 h-4" aria-hidden="true" />}
            </Button>
          </form>

          <div className="mt-5 pt-4 border-t border-border-subtle text-center text-xs text-fg-secondary">
            Need an analyst account?{' '}
            <Link
              to="/register"
              className="text-accent hover:text-accent-hover font-medium underline underline-offset-4"
            >
              Register here
            </Link>
          </div>
        </Card>
      </div>

      {/* Footer Security Notice */}
      <div className="text-center text-[11px] font-mono text-fg-muted">
        SECURE MONITORING ENVIRONMENT &bull; AUTHORIZED USE ONLY
      </div>
    </div>
  );
};

export default LoginPage;
