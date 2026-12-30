import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Lock,
  Play,
  RefreshCw,
  Server,
  ShieldAlert,
} from 'lucide-react';
import { apiFetch } from '../../utils/apiClient';
import { AuthUser } from '../layout/SidebarShell';

interface FleetNodeRecord {
  node_id: string;
  tenant_id: string;
  hostname: string;
  platform: string;
  agent_version: string;
  posture_status: string;
  approval_gate: string;
  notes: string;
  last_seen_at: string;
}

interface FleetSummary {
  tenant_id: string;
  total_nodes: number;
  by_platform: Record<string, number>;
  by_posture: Record<string, number>;
}

interface FleetHealthResponse {
  status: string;
  domain: string;
  mode: string;
  tenant_id: string;
}

interface FleetDashboardProps {
  user: AuthUser | null;
  onOpenLogin: () => void;
}

export const FleetDashboard: React.FC<FleetDashboardProps> = ({
  user,
  onOpenLogin,
}) => {
  const [health, setHealth] = useState<FleetHealthResponse | null>(null);
  const [nodes, setNodes] = useState<FleetNodeRecord[]>([]);
  const [summary, setSummary] = useState<FleetSummary | null>(null);
  const [hostname, setHostname] = useState<string>('sensor-node-01');
  const [platform, setPlatform] = useState<string>('linux');

  const [loading, setLoading] = useState<boolean>(true);
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [authRequired, setAuthRequired] = useState<boolean>(false);
  const [permissionDenied, setPermissionDenied] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [validationError, setValidationError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    setAuthRequired(false);
    setPermissionDenied(false);
    try {
      const [hRes, nRes, sRes] = await Promise.all([
        apiFetch('/api/v1/fleet/health'),
        apiFetch('/api/v1/fleet/nodes'),
        apiFetch('/api/v1/fleet/summary'),
      ]);
      if (hRes.status === 401 || nRes.status === 401 || sRes.status === 401) {
        setAuthRequired(true);
        setNodes([]);
        return;
      }
      if (hRes.status === 403 || nRes.status === 403 || sRes.status === 403) {
        setPermissionDenied(true);
        setNodes([]);
        return;
      }
      if (!hRes.ok || !nRes.ok || !sRes.ok) {
        throw new Error('Failed to load DOM-N fleet data');
      }
      setHealth(await hRes.json());
      setNodes(await nRes.json());
      setSummary(await sRes.json());
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to load DOM-N fleet data');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleRegisterNode = async (e: React.FormEvent) => {
    e.preventDefault();
    setValidationError(null);
    setError(null);

    if (!hostname.trim()) {
      setValidationError('Hostname is required.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await apiFetch('/api/v1/fleet/nodes', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          hostname: hostname.trim(),
          platform,
          agent_version: '1.0.0',
          posture_status: 'healthy',
        }),
      });
      if (res.status === 401) {
        setAuthRequired(true);
        return;
      }
      if (res.status === 403) {
        setPermissionDenied(true);
        return;
      }
      if (res.status === 400 || res.status === 422) {
        const body = await res.json().catch(() => ({}));
        setValidationError(body.detail ? String(body.detail) : `Validation failed (HTTP ${res.status})`);
        return;
      }
      if (!res.ok) {
        throw new Error(`Registration failed (HTTP ${res.status})`);
      }
      await loadData();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Registration failed');
    } finally {
      setSubmitting(false);
    }
  };

  if (authRequired) {
    return (
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-8 text-center space-y-4">
        <Lock className="w-10 h-10 text-cyan-400 mx-auto" />
        <h2 className="text-lg font-semibold text-slate-100">Authentication Required</h2>
        <p className="text-sm text-slate-400 max-w-md mx-auto">
          Sign in to access DOM-N Enterprise &amp; Fleet Management.
        </p>
        <button
          onClick={onOpenLogin}
          className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-medium rounded-lg"
        >
          Sign In
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <Server className="w-6 h-6 text-cyan-400" />
            <h1 className="text-xl font-bold text-slate-100">DOM-N: Enterprise &amp; Fleet Management</h1>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Advisory central-plane fleet inventory. Consequential control-plane actions require explicit human approval.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          {health && (
            <span className="px-2.5 py-1 rounded-full text-xs font-mono bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 break-all max-w-full">
              {health.mode} | tenant: {health.tenant_id}
            </span>
          )}
          <button
            onClick={loadData}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {permissionDenied && (
        <div className="bg-amber-500/10 border border-amber-500/30 rounded-xl p-4 flex items-start gap-3">
          <ShieldAlert className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
          <div className="text-sm text-amber-200">
            Permission denied for role ({user?.roles?.join(', ') || 'unknown'}).
          </div>
        </div>
      )}

      {error && (
        <div className="bg-rose-500/10 border border-rose-500/30 rounded-xl p-4 flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
          <div className="text-sm text-rose-200">{error}</div>
        </div>
      )}

      <form onSubmit={handleRegisterNode} className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-200">Register Fleet Node Snapshot</h2>
          {summary && (
            <span className="text-xs font-mono text-cyan-300">
              Total Nodes: {summary.total_nodes}
            </span>
          )}
        </div>
        {validationError && (
          <div className="bg-rose-500/10 border border-rose-500/30 rounded-lg p-3 text-xs text-rose-200">
            {validationError}
          </div>
        )}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <input
            type="text"
            value={hostname}
            onChange={(e) => setHostname(e.target.value)}
            placeholder="Hostname"
            className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono"
          />
          <select
            value={platform}
            onChange={(e) => setPlatform(e.target.value)}
            className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200"
          >
            <option value="linux">Linux</option>
            <option value="windows">Windows</option>
            <option value="macos">macOS</option>
            <option value="cloud">Cloud</option>
            <option value="container">Container</option>
          </select>
        </div>
        <button
          type="submit"
          disabled={submitting}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold disabled:opacity-50"
        >
          <Play className="w-3.5 h-3.5" />
          {submitting ? 'Registering...' : 'Register Fleet Node'}
        </button>
      </form>

      <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-3">
        <h2 className="text-sm font-semibold text-slate-200">Registered Fleet Nodes ({nodes.length})</h2>
        {loading ? (
          <p className="text-xs text-slate-400 py-4 text-center">Loading DOM-N fleet nodes...</p>
        ) : nodes.length === 0 ? (
          <div className="py-6 text-center space-y-2">
            <CheckCircle2 className="w-8 h-8 text-emerald-400 mx-auto" />
            <p className="text-sm text-slate-300">No fleet nodes registered for this tenant.</p>
          </div>
        ) : (
          <div className="divide-y divide-slate-800">
            {nodes.map((n) => (
              <div key={n.node_id} className="py-3 flex items-center justify-between">
                <div>
                  <p className="text-xs font-mono text-cyan-300">
                    {n.hostname} ({n.platform})
                  </p>
                  <p className="text-xs text-slate-400">
                    {n.node_id} | gate: {n.approval_gate}
                  </p>
                </div>
                <span className="px-2 py-0.5 rounded border text-[11px] font-mono uppercase bg-emerald-500/15 text-emerald-300 border-emerald-500/30">
                  {n.posture_status}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
