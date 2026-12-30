import React, { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, Lock, Plus, RefreshCw, ShieldAlert, Workflow } from 'lucide-react';
import { apiFetch } from '../../utils/apiClient';
import { AuthUser } from '../layout/SidebarShell';

interface IRIncident {
  incident_id: string;
  title: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  state: string;
  affected_assets: string[];
  hitl_approval_required: boolean;
  hitl_approved: boolean;
  updated_at: string;
}

interface IrLabDashboardProps {
  user: AuthUser | null;
  onOpenLogin: () => void;
}

export const IrLabDashboard: React.FC<IrLabDashboardProps> = ({ user, onOpenLogin }) => {
  const [incidents, setIncidents] = useState<IRIncident[]>([]);
  const [title, setTitle] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(true);
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [authRequired, setAuthRequired] = useState<boolean>(false);
  const [permissionDenied, setPermissionDenied] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const loadIncidents = useCallback(async () => {
    setLoading(true);
    setError(null);
    setAuthRequired(false);
    setPermissionDenied(false);
    try {
      const res = await apiFetch('/api/v1/ir-lab/incidents');
      if (res.status === 401) {
        setAuthRequired(true);
        return;
      }
      if (res.status === 403) {
        setPermissionDenied(true);
        return;
      }
      if (!res.ok) throw new Error(`Failed to load IR incidents (HTTP ${res.status})`);
      setIncidents(await res.json());
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Unable to reach IR Lab API.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadIncidents();
  }, [loadIncidents, user?.id]);

  const createIncident = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim()) return;
    setSubmitting(true);
    setError(null);
    try {
      const res = await apiFetch('/api/v1/ir-lab/incidents', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ title: title.trim(), severity: 'high' }),
      });
      if (res.status === 401) {
        setAuthRequired(true);
        return;
      }
      if (res.status === 403) {
        setPermissionDenied(true);
        return;
      }
      if (!res.ok) throw new Error(`Failed to create incident (HTTP ${res.status})`);
      setTitle('');
      await loadIncidents();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Error creating incident.');
    } finally {
      setSubmitting(false);
    }
  };

  if (authRequired) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center space-y-3">
        <Lock className="w-8 h-8 text-amber-400 mx-auto" />
        <h2 className="text-base font-semibold text-slate-100">Authentication Required</h2>
        <p className="text-xs text-slate-400">
          Sign in with <span className="font-mono">alerts:read</span> permission to access the Incident Response Lab.
        </p>
        <button onClick={onOpenLogin} className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold">
          Sign In
        </button>
      </div>
    );
  }

  if (permissionDenied) {
    return (
      <div className="bg-slate-900 border border-rose-500/30 rounded-xl p-8 text-center space-y-2">
        <ShieldAlert className="w-8 h-8 text-rose-400 mx-auto" />
        <h2 className="text-base font-semibold text-slate-100">Access Denied (HTTP 403)</h2>
        <p className="text-xs text-slate-400">Your role lacks permission to access the Incident Response Lab.</p>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <Workflow className="w-6 h-6 text-cyan-400" />
            <h1 className="text-xl font-bold text-slate-100">Incident Response Lab</h1>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Structured lifecycle (<span className="font-mono">NEW → TRIAGED → INVESTIGATING → CONTAINMENT_PENDING → CONTAINED → RECOVERY → CLOSED</span>). Containment requires HITL approval.
          </p>
        </div>
        <button
          onClick={loadIncidents}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700 disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {error && (
        <div className="p-4 rounded-lg bg-rose-500/10 border border-rose-500/30 flex items-center gap-2 text-xs text-rose-200">
          <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <form onSubmit={createIncident} className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col sm:flex-row gap-3">
        <input
          type="text"
          value={title}
          onChange={(e) => setTitle(e.target.value)}
          placeholder="New lab incident title (e.g., Suspicious login burst)"
          className="flex-1 px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 focus:border-cyan-500 focus:outline-none text-xs text-slate-100"
        />
        <button
          type="submit"
          disabled={submitting || !title.trim()}
          className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold disabled:opacity-50"
        >
          <Plus className="w-3.5 h-3.5" />
          Create Incident
        </button>
      </form>

      {loading ? (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center text-xs text-slate-400">
          Loading IR Lab incidents...
        </div>
      ) : incidents.length === 0 ? (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center text-xs text-slate-400">
          No IR Lab incidents yet. Create a lab incident above to begin the HITL-gated lifecycle.
        </div>
      ) : (
        <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/60 border-b border-slate-800 text-slate-400 uppercase text-[11px]">
              <tr>
                <th className="px-4 py-3">Title</th>
                <th className="px-4 py-3">State</th>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">HITL Gate</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {incidents.map((inc) => (
                <tr key={inc.incident_id} className="hover:bg-slate-800/40">
                  <td className="px-4 py-3 font-medium text-slate-200">{inc.title}</td>
                  <td className="px-4 py-3 font-mono text-cyan-300">{inc.state}</td>
                  <td className="px-4 py-3 font-mono text-amber-300">{inc.severity.toUpperCase()}</td>
                  <td className="px-4 py-3 text-slate-300">{inc.hitl_approved ? 'Approved' : 'Approval Required'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
