import React, { useState, useEffect } from 'react';
import { useNavigate, useLocation, Link } from 'react-router-dom';
import { Shield, Mail, KeyRound, ArrowRight, RotateCw, Sun, Moon } from 'lucide-react';
import { useAuth } from '../context/useAuth';
import { useTheme } from '../context/useTheme';
import { Card } from '../components/ui/Card';
import { Input } from '../components/ui/Input';
import { Button, IconButton } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { Toast } from '../components/ui/Toast';

const VerifyEmailPage = () => {
  const { verifyEmail, resendOtp } = useAuth();
  const { isDark, toggleTheme } = useTheme();
  const navigate = useNavigate();
  const location = useLocation();

  const searchParams = new URLSearchParams(location.search);
  const initialEmail = location.state?.email || searchParams.get('email') || '';
  const initialNotice = location.state?.message || null;
  const initialCooldown =
    typeof location.state?.resendCooldownSeconds === 'number'
      ? location.state.resendCooldownSeconds
      : initialEmail && location.state?.fromRegistration
      ? 60
      : 0;

  const [email, setEmail] = useState(initialEmail);
  const [otp, setOtp] = useState('');
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(initialNotice);
  const [isVerifying, setIsVerifying] = useState(false);
  const [isResending, setIsResending] = useState(false);
  const [cooldownSeconds, setCooldownSeconds] = useState(initialCooldown);

  useEffect(() => {
    if (cooldownSeconds <= 0) return undefined;
    const timer = setInterval(() => {
      setCooldownSeconds((prev) => (prev > 1 ? prev - 1 : 0));
    }, 1000);
    return () => clearInterval(timer);
  }, [cooldownSeconds]);

  const handleOtpChange = (e) => {
    const digitsOnly = e.target.value.replace(/\D/g, '').slice(0, 6);
    setOtp(digitsOnly);
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    const cleanEmail = email.trim();
    if (!cleanEmail) {
      setError('Please enter the email address you registered with.');
      return;
    }
    if (!/^\d{6}$/.test(otp)) {
      setError('Please enter a valid 6-digit verification code.');
      return;
    }

    setIsVerifying(true);
    setError(null);
    setNotice(null);

    try {
      await verifyEmail(cleanEmail, otp);
      navigate('/', { replace: true });
    } catch (err) {
      setError(err.message || 'Verification failed. Please check your code and try again.');
    } finally {
      setIsVerifying(false);
    }
  };

  const handleResend = async () => {
    const cleanEmail = email.trim();
    if (!cleanEmail) {
      setError('Please enter your email address before requesting a new code.');
      return;
    }

    setIsResending(true);
    setError(null);
    setNotice(null);

    try {
      const res = await resendOtp(cleanEmail);
      setNotice(res.message || `A new verification code has been sent to ${cleanEmail}.`);
      setCooldownSeconds(res.resend_cooldown_seconds ?? 60);
    } catch (err) {
      setError(err.message || 'Could not resend verification code.');
      const match = String(err.message || '').match(/wait\s+(\d+)\s+seconds/i);
      if (match) {
        setCooldownSeconds(Number(match[1]));
      }
    } finally {
      setIsResending(false);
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
          <span>Email Verification</span>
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

      {/* Centered OTP Verification Card */}
      <div className="w-full max-w-md mx-auto my-8">
        <div className="text-center mb-6">
          <div className="w-11 h-11 mx-auto rounded-[var(--radius-lg)] bg-[var(--accent-tint)] border border-[var(--accent-border)] flex items-center justify-center text-accent mb-3">
            <KeyRound className="w-5 h-5" aria-hidden="true" />
          </div>
          <h1 className="text-2xl font-semibold tracking-[-0.025em] leading-[1.2] text-fg-primary">
            Verify Your Identity
          </h1>
          <p className="text-xs text-fg-secondary mt-1">
            Enter the 6-digit verification code sent to your corporate email
          </p>
        </div>

        <Card padding="lg">
          <div className="mb-5 flex items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-fg-primary">Email OTP Challenge</h2>
              <p className="text-xs text-fg-secondary mt-0.5">
                Codes expire after 5 minutes (max 5 attempts).
              </p>
            </div>
            <Badge variant="teal" size="sm" mono>
              6-DIGIT OTP
            </Badge>
          </div>

          {notice && <Toast variant="success" message={notice} className="mb-4" />}
          {error && <Toast variant="error" message={error} className="mb-4" />}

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
              placeholder="analyst@domain.com"
            />

            <Input
              label="Verification Code"
              type="text"
              inputMode="numeric"
              pattern="\d{6}"
              maxLength={6}
              icon={KeyRound}
              mono
              value={otp}
              onChange={handleOtpChange}
              required
              autoComplete="one-time-code"
              placeholder="000000"
              className="tracking-[0.35em] text-center text-base font-semibold"
            />

            <Button
              type="submit"
              variant="primary"
              size="lg"
              loading={isVerifying}
              className="w-full mt-2"
            >
              <span>{isVerifying ? 'Verifying Code...' : 'Verify & Access Console'}</span>
              {!isVerifying && <ArrowRight className="w-4 h-4" aria-hidden="true" />}
            </Button>
          </form>

          <div className="mt-4 flex items-center justify-between gap-3">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              icon={RotateCw}
              loading={isResending}
              disabled={cooldownSeconds > 0 || isResending}
              onClick={handleResend}
              className="w-full"
            >
              {cooldownSeconds > 0
                ? `Resend Code in ${cooldownSeconds}s`
                : isResending
                ? 'Sending Code...'
                : 'Resend Verification Code'}
            </Button>
          </div>

          <div className="mt-5 pt-4 border-t border-border-subtle text-center text-xs text-fg-secondary">
            Already verified?{' '}
            <Link
              to="/login"
              className="text-accent hover:text-accent-hover font-medium underline underline-offset-4"
            >
              Return to sign in
            </Link>
          </div>
        </Card>
      </div>

      <div className="text-center text-[11px] font-mono text-fg-muted">
        SENTINEL AI &bull; ZERO-TRUST IDENTITY VERIFICATION
      </div>
    </div>
  );
};

export default VerifyEmailPage;
