import React, { useEffect, useState } from 'react';
import { CheckCircle2, FileSearch, RefreshCw, ShieldAlert } from 'lucide-react';
import { apiFetch } from '../../utils/apiClient';
import { AuthSessionItem, SessionManagementPanel } from '../auth/SessionManagementPanel';
import { AuthRequiredState, EmptyState, ErrorState, LoadingState } from '../common/StateBanner';

interface AuditLogEntry {
  entry_id?: string;
  timestamp: string;
  actor_email: string;
  action: string;
  entity_type: string;
  entity_id: string;
  outcome: string;
}

export const AuditGovernanceDashboard: React.FC<{
  onOpenLogin: () => void;
  onCurrentSessionRevoked?: () => void;
}> = ({ onOpenLogin, onCurrentSessionRevoked }) => {
  const [entries, setEntries] = useState<AuditLogEntry[]>([]);
  const [chainStatus, setChainStatus] = useState<{ is_valid: boolean; message: string; verified_count: number } | null>(null);
  const [sessions, setSessions] = useState<AuthSessionItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [authRequired, setAuthRequired] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = async () => {
    setLoading(true);
    setAuthRequired(false);
    setError(null);
    try {
      const [logsRes, chainRes, sessRes] = await Promise.all([
        apiFetch('/api/v1/admin/audit-logs'),
        apiFetch('/api/v1/admin/audit-logs/verify-chain'),
        apiFetch('/api/v1/auth/sessions'),
      ]);

      if ([logsRes, chainRes, sessRes].some((r) => r.status === 401)) {
        setAuthRequired(true);
        return;
      }

      if (logsRes.ok) {
        const d = await logsRes.json();
        setEntries(d.entries || []);
      }
      if (chainRes.ok) {
        setChainStatus(await chainRes.json());
      }
      if (sessRes.ok) {
        const s = await sessRes.json();
        setSessions(s.sessions || []);
      }
      if (!logsRes.ok && !sessRes.ok) {
        throw new Error(`Audit/IAM APIs returned HTTP ${logsRes.status}`);
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to load audit ledger and sessions');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  if (loading) return <LoadingState label="Verifying HMAC audit ledger and active sessions..." />;
  if (authRequired) return <AuthRequiredState moduleName="Audit Logs & IAM Sessions" onSignIn={onOpenLogin} />;
  if (error) return <ErrorState message={error} onRetry={loadData} />;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div className="text-xs text-slate-400">
          Live data from <span className="font-mono text-slate-300">/api/v1/admin/audit-logs*</span> &{' '}
          <span className="font-mono text-slate-300">/api/v1/auth/sessions</span>
        </div>
        <button
          onClick={loadData}
          className="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs text-slate-200 transition-colors"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Verify & Refresh</span>
        </button>
      </div>

      {/* HMAC Chain Integrity Banner */}
      {chainStatus && (
        <div
          className={`rounded-xl p-5 border flex items-start space-x-3 ${
            chainStatus.is_valid
              ? 'bg-emerald-500/10 border-emerald-500/30'
              : 'bg-rose-500/10 border-rose-500/30'
          }`}
        >
          {chainStatus.is_valid ? (
            <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
          ) : (
            <ShieldAlert className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
          )}
          <div>
            <div className="text-sm font-semibold text-slate-100">
              HMAC-SHA256 Audit Chain: {chainStatus.is_valid ? 'VERIFIED INTACT' : 'INTEGRITY FAILURE'}
            </div>
            <p className="text-xs text-slate-300 mt-1">
              {chainStatus.message} ({chainStatus.verified_count} entries verified)
            </p>
          </div>
        </div>
      )}

      {/* Active Sessions */}
      <SessionManagementPanel
        sessions={sessions}
        onSessionsChange={setSessions}
        onCurrentSessionRevoked={onCurrentSessionRevoked}
      />

      {/* Audit Entries */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <FileSearch className="w-4 h-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-slate-100">Tenant-Scoped Audit Ledger</h2>
          </div>
          <span className="text-xs font-mono text-slate-400">{entries.length} entries</span>
        </div>
        {entries.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No audit events recorded"
              description="Administrative actions, authorizations, and security decisions are logged here."
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/60 text-slate-400 font-mono border-b border-slate-800">
                <tr>
                  <th className="px-4 py-3">Timestamp</th>
                  <th className="px-4 py-3">Actor</th>
                  <th className="px-4 py-3">Action</th>
                  <th className="px-4 py-3">Entity</th>
                  <th className="px-4 py-3">Outcome</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {entries.slice(0, 50).map((e, i) => (
                  <tr key={e.entry_id || i} className="hover:bg-slate-900/50">
                    <td className="px-4 py-3 font-mono text-slate-400">{e.timestamp}</td>
                    <td className="px-4 py-3 text-slate-200">{e.actor_email}</td>
                    <td className="px-4 py-3 font-mono text-cyan-300">{e.action}</td>
                    <td className="px-4 py-3 font-mono text-slate-400">{e.entity_type}: {e.entity_id}</td>
                    <td className="px-4 py-3 font-mono text-emerald-300">{e.outcome}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
