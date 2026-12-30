import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Clock,
  Globe,
  KeyRound,
  Laptop,
  RefreshCw,
  ShieldCheck,
  Terminal,
  Trash2,
} from 'lucide-react';
import { apiFetch, notifyAuthLogout } from '../../utils/apiClient';
import { EmptyState } from '../common/StateBanner';

export interface AuthSessionItem {
  session_id: string;
  client_type: string;
  created_at: string;
  last_rotated_at: string;
  expires_at: string;
  ip_address?: string | null;
  user_agent?: string | null;
  is_current?: boolean;
}

interface SessionManagementPanelProps {
  sessions?: AuthSessionItem[];
  onSessionsChange?: (sessions: AuthSessionItem[]) => void;
  onCurrentSessionRevoked?: () => void;
}

function describeDevice(clientType: string, userAgent?: string | null): string {
  if (clientType !== 'browser') {
    return `${clientType.toUpperCase()} Client`;
  }
  const ua = userAgent || '';
  if (!ua) return 'Browser Session';

  let browser = 'Browser';
  if (ua.includes('Edg/')) browser = 'Microsoft Edge';
  else if (ua.includes('OPR/') || ua.includes('Opera')) browser = 'Opera';
  else if (ua.includes('Firefox/')) browser = 'Firefox';
  else if (ua.includes('Chrome/') && !ua.includes('Chromium')) browser = 'Chrome';
  else if (ua.includes('Safari/') && !ua.includes('Chrome/')) browser = 'Safari';
  else if (ua.includes('Playwright') || ua.includes('HeadlessChrome')) browser = 'Headless Browser';

  let os = '';
  if (ua.includes('Windows')) os = 'Windows';
  else if (ua.includes('Mac OS X') || ua.includes('Macintosh')) os = 'macOS';
  else if (ua.includes('Linux')) os = 'Linux';
  else if (ua.includes('Android')) os = 'Android';
  else if (ua.includes('iPhone') || ua.includes('iPad')) os = 'iOS';

  return os ? `${browser} on ${os}` : browser;
}

function formatDateTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function formatRelativeExpiry(iso: string): string {
  const target = new Date(iso).getTime();
  if (Number.isNaN(target)) return '';
  const diffMs = target - Date.now();
  if (diffMs <= 0) return 'Expired';
  const totalHours = Math.floor(diffMs / 3_600_000);
  const days = Math.floor(totalHours / 24);
  const hours = totalHours % 24;
  if (days > 0) return `in ${days}d ${hours}h`;
  if (totalHours > 0) return `in ${totalHours}h`;
  const mins = Math.max(1, Math.floor(diffMs / 60_000));
  return `in ${mins}m`;
}

export const SessionManagementPanel: React.FC<SessionManagementPanelProps> = ({
  sessions: externalSessions,
  onSessionsChange,
  onCurrentSessionRevoked,
}) => {
  const [internalSessions, setInternalSessions] = useState<AuthSessionItem[]>(externalSessions ?? []);
  const [loading, setLoading] = useState(externalSessions === undefined);
  const [refreshing, setRefreshing] = useState(false);
  const [confirmTarget, setConfirmTarget] = useState<AuthSessionItem | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<{ tone: 'success' | 'error'; text: string } | null>(
    null
  );

  useEffect(() => {
    if (externalSessions !== undefined) {
      setInternalSessions(externalSessions);
      setLoading(false);
    }
  }, [externalSessions]);

  const fetchSessions = useCallback(async () => {
    setRefreshing(true);
    try {
      const res = await apiFetch('/api/v1/auth/sessions');
      if (res.ok) {
        const data = (await res.json()) as { sessions?: AuthSessionItem[] };
        const list = data.sessions ?? [];
        setInternalSessions(list);
        onSessionsChange?.(list);
      } else {
        const errData = (await res.json().catch(() => ({}))) as { detail?: string };
        setStatusMessage({
          tone: 'error',
          text: errData.detail || `Failed to load active sessions (HTTP ${res.status}).`,
        });
      }
    } catch {
      setStatusMessage({ tone: 'error', text: 'Network error while loading active sessions.' });
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [onSessionsChange]);

  useEffect(() => {
    if (externalSessions === undefined) {
      fetchSessions();
    }
  }, [externalSessions, fetchSessions]);

  const handleConfirmRevoke = async () => {
    if (!confirmTarget) return;
    const target = confirmTarget;
    setRevokingId(target.session_id);
    setStatusMessage(null);
    try {
      const res = await apiFetch(`/api/v1/auth/sessions/${encodeURIComponent(target.session_id)}`, {
        method: 'DELETE',
      });
      const data = (await res.json().catch(() => ({}))) as { message?: string; detail?: string };
      if (!res.ok) {
        setStatusMessage({
          tone: 'error',
          text: data.detail || `Failed to revoke session (HTTP ${res.status}).`,
        });
        return;
      }

      setConfirmTarget(null);
      if (target.is_current) {
        notifyAuthLogout();
        onCurrentSessionRevoked?.();
        return;
      }

      const nextList = internalSessions.filter((s) => s.session_id !== target.session_id);
      setInternalSessions(nextList);
      onSessionsChange?.(nextList);
      setStatusMessage({
        tone: 'success',
        text: data.message || 'Selected session revoked successfully.',
      });
    } catch {
      setStatusMessage({ tone: 'error', text: 'Network error while revoking session.' });
    } finally {
      setRevokingId(null);
    }
  };

  return (
    <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
      <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center space-x-2.5">
          <KeyRound className="w-4 h-4 text-cyan-400" />
          <div>
            <h2 className="text-sm font-semibold text-slate-100">Active Operator Sessions</h2>
            <p className="text-[11px] text-slate-400">
              Persistent sessions enforce a maximum of 5 concurrent slots per operator.
            </p>
          </div>
        </div>
        <div className="flex items-center space-x-3">
          <span
            className={`text-xs font-mono px-2 py-0.5 rounded border ${
              internalSessions.length >= 5
                ? 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                : 'bg-slate-950 border-slate-800 text-slate-300'
            }`}
          >
            {internalSessions.length} / 5 active
          </span>
          <button
            onClick={fetchSessions}
            disabled={refreshing}
            className="flex items-center space-x-1.5 px-2.5 py-1 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-[11px] text-slate-300 disabled:opacity-50 transition-colors"
          >
            <RefreshCw className={`w-3 h-3 ${refreshing ? 'animate-spin' : ''}`} />
            <span>Reload</span>
          </button>
        </div>
      </div>

      {statusMessage && (
        <div
          className={`mx-5 mt-4 p-3 rounded-lg border text-xs flex items-center justify-between ${
            statusMessage.tone === 'success'
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-200'
              : 'bg-rose-500/10 border-rose-500/30 text-rose-200'
          }`}
        >
          <span>{statusMessage.text}</span>
          <button
            onClick={() => setStatusMessage(null)}
            className="text-[11px] opacity-75 hover:opacity-100 ml-3"
          >
            Dismiss
          </button>
        </div>
      )}

      {confirmTarget && (
        <div
          role="alertdialog"
          aria-labelledby="revoke-session-title"
          className="mx-5 mt-4 p-4 rounded-xl bg-amber-500/10 border border-amber-500/40 space-y-3"
        >
          <div className="flex items-start space-x-2.5">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <div className="space-y-1 text-xs">
              <h3 id="revoke-session-title" className="font-semibold text-amber-200">
                Confirm Session Revocation
              </h3>
              <p className="text-slate-300">
                Revoke session for{' '}
                <span className="font-semibold text-slate-100">
                  {describeDevice(confirmTarget.client_type, confirmTarget.user_agent)}
                </span>{' '}
                ({confirmTarget.ip_address || 'unknown IP'}, created{' '}
                {formatDateTime(confirmTarget.created_at)})?
              </p>
              {confirmTarget.is_current ? (
                <p className="text-rose-300 font-medium">
                  This is your current browser session. Revoking it will sign you out immediately.
                </p>
              ) : (
                <p className="text-slate-400">
                  That device will require a fresh login and 1 active session slot will be freed.
                </p>
              )}
            </div>
          </div>
          <div className="flex items-center justify-end space-x-2">
            <button
              type="button"
              onClick={() => setConfirmTarget(null)}
              disabled={revokingId !== null}
              className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 transition-colors"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={handleConfirmRevoke}
              disabled={revokingId !== null}
              className="px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 disabled:opacity-50 text-xs font-semibold text-white transition-colors"
            >
              {revokingId === confirmTarget.session_id ? 'Revoking...' : 'Confirm Revoke'}
            </button>
          </div>
        </div>
      )}

      {loading ? (
        <div className="p-6 text-xs text-slate-400">Loading active sessions...</div>
      ) : internalSessions.length === 0 ? (
        <div className="p-6">
          <EmptyState
            title="No active sessions returned"
            description="Active persistent sessions appear here."
          />
        </div>
      ) : (
        <div className="overflow-x-auto mt-2">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/60 text-slate-400 font-mono border-y border-slate-800">
              <tr>
                <th className="px-4 py-3">Device / Client</th>
                <th className="px-4 py-3">IP Address</th>
                <th className="px-4 py-3">Created</th>
                <th className="px-4 py-3">Last Activity</th>
                <th className="px-4 py-3">Expires</th>
                <th className="px-4 py-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {internalSessions.map((s) => {
                const deviceLabel = describeDevice(s.client_type, s.user_agent);
                const isBrowser = s.client_type === 'browser';
                return (
                  <tr key={s.session_id} className="hover:bg-slate-900/50">
                    <td className="px-4 py-3">
                      <div className="flex items-start space-x-2.5">
                        <span className="mt-0.5 text-cyan-400">
                          {isBrowser ? <Laptop className="w-4 h-4" /> : <Terminal className="w-4 h-4" />}
                        </span>
                        <div className="min-w-0">
                          <div className="flex items-center space-x-2">
                            <span className="font-medium text-slate-100">{deviceLabel}</span>
                            {s.is_current && (
                              <span className="inline-flex items-center space-x-1 px-1.5 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/30 text-[10px] font-mono text-emerald-300">
                                <ShieldCheck className="w-2.5 h-2.5" />
                                <span>Current</span>
                              </span>
                            )}
                          </div>
                          <div
                            className="text-[11px] font-mono text-slate-500 truncate max-w-xs"
                            title={s.user_agent || s.session_id}
                          >
                            {s.client_type} • {s.session_id.slice(0, 8)}…
                          </div>
                        </div>
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      <span className="inline-flex items-center space-x-1">
                        <Globe className="w-3 h-3 text-slate-500" />
                        <span>{s.ip_address || '—'}</span>
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">{formatDateTime(s.created_at)}</td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      {formatDateTime(s.last_rotated_at)}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-400">
                      <div className="flex items-center space-x-1">
                        <Clock className="w-3 h-3 text-slate-500" />
                        <span>{formatDateTime(s.expires_at)}</span>
                      </div>
                      <div className="text-[10px] text-slate-500">{formatRelativeExpiry(s.expires_at)}</div>
                    </td>
                    <td className="px-4 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => setConfirmTarget(s)}
                        className="inline-flex items-center space-x-1 px-2.5 py-1.5 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 text-rose-300 text-[11px] font-medium transition-colors"
                      >
                        <Trash2 className="w-3 h-3" />
                        <span>Revoke</span>
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
