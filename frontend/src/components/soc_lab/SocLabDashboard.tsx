import React, { useCallback, useEffect, useState } from 'react';
import { Activity, AlertTriangle, Lock, Play, RefreshCw, ShieldAlert } from 'lucide-react';
import { apiFetch } from '../../utils/apiClient';
import { AuthUser } from '../layout/SidebarShell';

interface NormalizedSOCEvent {
  event_id: string;
  source: string;
  asset: string;
  event_type: string;
  message: string;
  src_ip?: string | null;
  user?: string | null;
  severity: 'low' | 'medium' | 'high' | 'critical';
  mitre_technique: string;
  mitre_tactic: string;
  recommendation: string;
  timestamp: string;
  is_sample: boolean;
}

interface SOCLabSummary {
  tenant_id: string;
  total_events: number;
  by_severity: Record<string, number>;
  by_source: Record<string, number>;
  mitre_techniques: string[];
  external_engines_status: Record<string, string>;
}

interface SocLabDashboardProps {
  user: AuthUser | null;
  onOpenLogin: () => void;
}

const SEV_STYLE: Record<string, string> = {
  critical: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
  high: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
  medium: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  low: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
};

export const SocLabDashboard: React.FC<SocLabDashboardProps> = ({ user, onOpenLogin }) => {
  const [summary, setSummary] = useState<SOCLabSummary | null>(null);
  const [events, setEvents] = useState<NormalizedSOCEvent[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [authRequired, setAuthRequired] = useState<boolean>(false);
  const [permissionDenied, setPermissionDenied] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    setAuthRequired(false);
    setPermissionDenied(false);
    try {
      const [sRes, eRes] = await Promise.all([
        apiFetch('/api/v1/soc-lab/summary'),
        apiFetch('/api/v1/soc-lab/events'),
      ]);
      if (sRes.status === 401 || eRes.status === 401) {
        setAuthRequired(true);
        return;
      }
      if (sRes.status === 403 || eRes.status === 403) {
        setPermissionDenied(true);
        return;
      }
      if (!sRes.ok || !eRes.ok) {
        throw new Error(`Failed to load SOC Lab data (HTTP ${sRes.status}/${eRes.status})`);
      }
      setSummary(await sRes.json());
      setEvents(await eRes.json());
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Unable to reach SOC Lab API.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData, user?.id]);

  const loadSamples = async () => {
    setSubmitting(true);
    setError(null);
    try {
      const res = await apiFetch('/api/v1/soc-lab/samples/load', { method: 'POST' });
      if (res.status === 401) {
        setAuthRequired(true);
        return;
      }
      if (res.status === 403) {
        setPermissionDenied(true);
        return;
      }
      if (!res.ok) {
        throw new Error(`Failed to load sample events (HTTP ${res.status})`);
      }
      await loadData();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Error loading sample events.');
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
          Sign in with an authorized account (<span className="font-mono">alerts:read</span>) to access the Advanced SOC Home Lab.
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
        <p className="text-xs text-slate-400">Your role lacks permission to access Advanced SOC Home Lab endpoints.</p>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <Activity className="w-6 h-6 text-cyan-400" />
            <h1 className="text-xl font-bold text-slate-100">Advanced SOC Home Lab</h1>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Normalized telemetry, MITRE ATT&amp;CK mapping, and offline sample scenarios. External engines remain explicitly marked offline until configured.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={loadSamples}
            disabled={submitting || loading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold disabled:opacity-50"
          >
            <Play className="w-3.5 h-3.5" />
            Load Sample Events
          </button>
          <button
            onClick={loadData}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-lg bg-rose-500/10 border border-rose-500/30 flex items-center gap-2 text-xs text-rose-200">
          <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {summary && (
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400 uppercase">Total Events</div>
            <div className="text-2xl font-bold font-mono text-slate-100 mt-1">{summary.total_events}</div>
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-orange-400 uppercase">High</div>
            <div className="text-2xl font-bold font-mono text-orange-300 mt-1">{summary.by_severity.high || 0}</div>
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-amber-400 uppercase">Medium</div>
            <div className="text-2xl font-bold font-mono text-amber-300 mt-1">{summary.by_severity.medium || 0}</div>
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-cyan-400 uppercase">MITRE Techniques</div>
            <div className="text-2xl font-bold font-mono text-cyan-300 mt-1">{summary.mitre_techniques.length}</div>
          </div>
        </div>
      )}

      {loading ? (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center text-xs text-slate-400">
          Loading SOC Lab events...
        </div>
      ) : events.length === 0 ? (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center text-xs text-slate-400">
          No SOC Lab events ingested yet. Click <span className="text-slate-200 font-medium">Load Sample Events</span> to run harmless offline telemetry.
        </div>
      ) : (
        <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/60 border-b border-slate-800 text-slate-400 uppercase text-[11px]">
                <tr>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">MITRE</th>
                  <th className="px-4 py-3">Asset</th>
                  <th className="px-4 py-3">Message</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {events.map((ev) => (
                  <tr key={ev.event_id} className="hover:bg-slate-800/40">
                    <td className="px-4 py-3">
                      <span className={`px-2 py-0.5 rounded-full border text-[11px] font-mono ${SEV_STYLE[ev.severity] || ''}`}>
                        {ev.severity.toUpperCase()}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-cyan-300">{ev.mitre_technique}</td>
                    <td className="px-4 py-3 font-mono text-slate-200">{ev.asset}</td>
                    <td className="px-4 py-3 text-slate-300">{ev.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
