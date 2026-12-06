import React, { useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { Shield, Lock, Mail, User, ArrowRight, Sun, Moon } from 'lucide-react';
import { useAuth } from '../context/useAuth';
import { useTheme } from '../context/useTheme';
import { Card } from '../components/ui/Card';
import { Input } from '../components/ui/Input';
import { Button, IconButton } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { Toast } from '../components/ui/Toast';

const RegisterPage = () => {
  const { register } = useAuth();
  const { isDark, toggleTheme } = useTheme();
  const navigate = useNavigate();

  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState(null);
  const [isLoading, setIsLoading] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!name || !email || !password) {
      setError('Please complete all required fields.');
      return;
    }

    if (password.length < 8) {
      setError('Password must be at least 8 characters long.');
      return;
    }

    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    setIsLoading(true);
    setError(null);

    try {
      const result = await register(name, email, password);
      if (result?.verificationRequired) {
        navigate('/verify-email', {
          replace: true,
          state: {
            email: result.email || email,
            message: result.message,
            resendCooldownSeconds: result.resendCooldownSeconds ?? 60,
            expiresInSeconds: result.expiresInSeconds ?? 300,
            fromRegistration: true,
          },
        });
      } else {
        navigate('/', { replace: true });
      }
    } catch (err) {
      setError(err.message || 'Registration failed. Email may already be in use.');
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-app text-fg-primary flex flex-col justify-between p-4 sm:p-6">
      {/* Top Bar */}
      <div className="flex items-center justify-between max-w-5xl w-full mx-auto">
        <div className="flex items-center gap-2 text-xs font-sans text-fg-secondary">
          <Shield className="w-4 h-4 text-accent" aria-hidden="true" />
          <span className="font-semibold text-fg-primary">SentinelAI</span>
          <span className="text-fg-muted">/</span>
          <span>Account Provisioning</span>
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

      {/* Centered Registration Card */}
      <div className="w-full max-w-md mx-auto my-8">
        <div className="text-center mb-6">
          <div className="w-11 h-11 mx-auto rounded-[var(--radius-lg)] bg-[var(--accent-tint)] border border-[var(--accent-border)] flex items-center justify-center text-accent mb-3">
            <Shield className="w-5 h-5" aria-hidden="true" />
          </div>
          <h1 className="text-2xl font-semibold tracking-[-0.025em] leading-[1.2] text-fg-primary">
            Sentinel<span className="text-accent">AI</span> Operator Onboarding
          </h1>
          <p className="text-xs text-fg-secondary mt-1">
            Provision a Security Operations Center analyst account
          </p>
        </div>

        <Card padding="lg">
          <div className="mb-5">
            <h2 className="text-base font-semibold text-fg-primary">Register SOC Analyst</h2>
            <p className="text-xs text-fg-secondary mt-1 flex flex-wrap items-center gap-1.5">
              <span>New accounts default to the</span>
              <Badge variant="info" size="sm" mono>
                ANALYST
              </Badge>
              <span>role.</span>
            </p>
          </div>

          {error && <Toast variant="error" message={error} className="mb-4" />}

          <form onSubmit={handleSubmit} className="space-y-4">
            <Input
              label="Full Name"
              type="text"
              icon={User}
              value={name}
              onChange={(e) => setName(e.target.value)}
              required
              autoComplete="name"
              placeholder="Security Analyst"
            />

            <Input
              label="Corporate Email"
              type="email"
              icon={Mail}
              mono
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
              autoComplete="email"
              placeholder="analyst@domain.com"
            />

            <Input
              label="Password (min. 8 characters)"
              type="password"
              icon={Lock}
              mono
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              minLength={8}
              autoComplete="new-password"
              placeholder="••••••••••••"
            />

            <Input
              label="Confirm Password"
              type="password"
              icon={Lock}
              mono
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              required
              minLength={8}
              autoComplete="new-password"
              placeholder="••••••••••••"
            />

            <Button
              type="submit"
              variant="primary"
              size="lg"
              loading={isLoading}
              className="w-full mt-2"
            >
              <span>{isLoading ? 'Provisioning Account...' : 'Create Analyst Account'}</span>
              {!isLoading && <ArrowRight className="w-4 h-4" aria-hidden="true" />}
            </Button>
          </form>

          <div className="mt-5 pt-4 border-t border-border-subtle text-center text-xs text-fg-secondary">
            Already have an operator account?{' '}
            <Link
              to="/login"
              className="text-accent hover:text-accent-hover font-medium underline underline-offset-4"
            >
              Sign in
            </Link>
          </div>
        </Card>
      </div>

      <div className="text-center text-[11px] font-mono text-fg-muted">
        SENTINEL AI &bull; BEHAVIORAL CYBERSECURITY SUITE
      </div>
    </div>
  );
};

export default RegisterPage;
