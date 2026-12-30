import React, { useEffect, useState } from 'react';
import { Lock, X, AlertCircle, Info, ShieldCheck, Eye, EyeOff } from 'lucide-react';
import { notifyAuthLogin } from '../../utils/apiClient';

interface LoginModalProps {
  isOpen: boolean;
  notice?: string | null;
  onClose: () => void;
  onSuccess: () => void;
}

interface EligibleSession {
  session_id: string;
  client_type: string;
  created_at: string;
  last_rotated_at: string;
  expires_at: string;
  ip_address?: string | null;
  user_agent?: string | null;
}

export const LoginModal: React.FC<LoginModalProps> = ({
  isOpen,
  notice,
  onClose,
  onSuccess,
}) => {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [recoveryToken, setRecoveryToken] = useState<string | null>(null);
  const [eligibleSessions, setEligibleSessions] = useState<EligibleSession[]>([]);
  const [selectedSessionId, setSelectedSessionId] = useState<string | null>(null);
  const [confirmingRevoke, setConfirmingRevoke] = useState(false);

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !submitting) {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isOpen, submitting, onClose]);

  if (!isOpen) return null;

  const performLogin = async () => {
    setError(null);
    setSubmitting(true);
    try {
      const res = await fetch('/api/v1/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ email: email.trim(), password }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (res.status === 429) {
          if (data.recovery_challenge_token && Array.isArray(data.eligible_sessions)) {
            setRecoveryToken(data.recovery_challenge_token);
            setEligibleSessions(data.eligible_sessions);
            setSelectedSessionId(null);
            setConfirmingRevoke(false);
          }
          setError(
            data.detail ||
              'Maximum active sessions (5) reached. Select an active session to revoke before signing in again. No sessions were automatically revoked.'
          );
          return;
        }
        setError(data.detail || `Authentication failed (HTTP ${res.status})`);
        return;
      }
      if (!data.access_token) {
        setError('Login response did not include an access token.');
        return;
      }
      setRecoveryToken(null);
      setEligibleSessions([]);
      setSelectedSessionId(null);
      setConfirmingRevoke(false);
      notifyAuthLogin(data.access_token);
      setPassword('');
      onSuccess();
      onClose();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Network error while contacting /api/v1/auth/login');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    await performLogin();
  };

  const handleRecoveryRevoke = async () => {
    if (!recoveryToken || !selectedSessionId) return;
    setError(null);
    setSubmitting(true);
    try {
      const res = await fetch('/api/v1/auth/session-recovery/revoke', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          challenge_token: recoveryToken,
          session_id: selectedSessionId,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.detail || `Failed to revoke session (HTTP ${res.status})`);
        setConfirmingRevoke(false);
        return;
      }
      setRecoveryToken(null);
      setEligibleSessions([]);
      setSelectedSessionId(null);
      setConfirmingRevoke(false);
      // Retry login only after explicit revocation succeeded
      await performLogin();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Network error during session recovery.');
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="aegis-signin-title"
    >
      <div className="w-full max-w-md bg-slate-900 border border-slate-800 rounded-2xl shadow-2xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center space-x-2.5">
            <div className="w-8 h-8 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
              <ShieldCheck className="w-4 h-4" />
            </div>
            <div>
              <h2 id="aegis-signin-title" className="text-sm font-semibold text-slate-100">Operator Sign In</h2>
              <p className="text-[11px] text-slate-400">AEGIS ONE Central Management Plane</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors"
            aria-label="Close sign in dialog"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          {notice && !error && (
            <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 flex items-start space-x-2 text-xs text-amber-200">
              <Info className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              <span>{notice}</span>
            </div>
          )}

          {error && (
            <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 flex items-start space-x-2 text-xs text-rose-200">
              <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          <div>
            <label htmlFor="aegis-login-email" className="block text-xs font-medium text-slate-300 mb-1.5">
              Operator Email
            </label>
            <input
              id="aegis-login-email"
              type="email"
              required
              autoFocus
              autoComplete="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="operator@organization.local"
              className="w-full px-3.5 py-2 rounded-lg bg-slate-950 border border-slate-800 focus:border-cyan-500 focus:outline-none text-sm text-slate-100 placeholder-slate-600"
            />
          </div>

          <div>
            <label htmlFor="aegis-login-password" className="block text-xs font-medium text-slate-300 mb-1.5">
              Password
            </label>
            <div className="relative">
              <input
                id="aegis-login-password"
                type={showPassword ? 'text' : 'password'}
                required
                minLength={8}
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter password"
                className="w-full px-3.5 py-2 pr-10 rounded-lg bg-slate-950 border border-slate-800 focus:border-cyan-500 focus:outline-none text-sm text-slate-100 placeholder-slate-600"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                className="absolute inset-y-0 right-0 px-3 flex items-center text-slate-400 hover:text-slate-200 transition-colors"
              >
                {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </div>

          {recoveryToken && eligibleSessions.length > 0 && (
            <div className="p-3 rounded-lg bg-slate-950 border border-amber-500/40 space-y-2.5">
              <p className="text-[11px] font-medium text-amber-200">
                Select one active session to revoke (max 5 active sessions enforced):
              </p>
              <div className="max-h-40 overflow-y-auto space-y-1.5 pr-1">
                {eligibleSessions.map((s) => (
                  <label
                    key={s.session_id}
                    className={`flex items-start space-x-2 p-2 rounded-md border text-[11px] cursor-pointer transition-colors ${
                      selectedSessionId === s.session_id
                        ? 'border-cyan-500 bg-cyan-500/10 text-slate-100'
                        : 'border-slate-800 bg-slate-900 text-slate-300 hover:border-slate-700'
                    }`}
                  >
                    <input
                      type="radio"
                      name="recovery-session"
                      value={s.session_id}
                      checked={selectedSessionId === s.session_id}
                      onChange={() => {
                        setSelectedSessionId(s.session_id);
                        setConfirmingRevoke(false);
                      }}
                      className="mt-0.5"
                    />
                    <div className="min-w-0">
                      <div className="font-medium truncate">
                        {s.client_type.toUpperCase()} {s.ip_address ? `• ${s.ip_address}` : ''}
                      </div>
                      {s.user_agent && (
                        <div className="text-slate-400 truncate" title={s.user_agent}>
                          {s.user_agent}
                        </div>
                      )}
                      <div className="text-slate-400 truncate">
                        Created: {new Date(s.created_at).toLocaleString()}
                      </div>
                      <div className="text-slate-400 truncate">
                        Last active: {new Date(s.last_rotated_at).toLocaleString()}
                      </div>
                    </div>
                  </label>
                ))}
              </div>
              {selectedSessionId && confirmingRevoke && (
                <p className="text-[11px] text-amber-200/90">
                  Revoking this session will immediately sign out that device.
                </p>
              )}
              {selectedSessionId && (
                <div className="flex items-center justify-end gap-2 pt-1">
                  {!confirmingRevoke ? (
                    <button
                      type="button"
                      disabled={submitting}
                      onClick={() => setConfirmingRevoke(true)}
                      className="px-3 py-1.5 rounded-md bg-amber-500 hover:bg-amber-400 text-slate-950 text-[11px] font-semibold"
                    >
                      Revoke Selected Session
                    </button>
                  ) : (
                    <>
                      <button
                        type="button"
                        disabled={submitting}
                        onClick={() => setConfirmingRevoke(false)}
                        className="px-2.5 py-1.5 rounded-md bg-slate-800 text-slate-200 text-[11px]"
                      >
                        Cancel
                      </button>
                      <button
                        type="button"
                        disabled={submitting}
                        onClick={handleRecoveryRevoke}
                        className="px-3 py-1.5 rounded-md bg-rose-500 hover:bg-rose-400 text-white text-[11px] font-semibold"
                      >
                        Confirm Revoke &amp; Sign In
                      </button>
                    </>
                  )}
                </div>
              )}
            </div>
          )}

          <div className="pt-2 flex items-center justify-between gap-3">
            <span className="flex items-center space-x-1.5 text-[11px] text-slate-500">
              <Lock className="w-3 h-3" />
              <span>In-memory JWT + HttpOnly refresh</span>
            </span>
            <button
              type="submit"
              disabled={submitting}
              className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 text-xs font-semibold transition-colors"
            >
              {submitting ? 'Signing in...' : 'Sign In'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
