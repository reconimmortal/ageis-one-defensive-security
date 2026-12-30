import React, { useEffect, useState } from 'react';
import { Eye, Key, RefreshCw, ShieldAlert } from 'lucide-react';
import { apiFetch } from '../../utils/apiClient';
import { AuthRequiredState, EmptyState, ErrorState, LoadingState } from '../common/StateBanner';

interface DeceptionOverview {
  active_decoys?: number;
  active_honeytokens?: number;
  total_interactions?: number;
}

interface DecoyItem {
  decoy_id?: string;
  name?: string;
  decoy_type?: string;
  ip_address?: string;
  status?: string;
}

interface DeceptionEvent {
  event_id?: string;
  event_type?: string;
  timestamp?: string;
  source_ip?: string;
  target_id?: string;
}

export const DeceptionDashboard: React.FC<{ onOpenLogin: () => void }> = ({ onOpenLogin }) => {
  const [overview, setOverview] = useState<DeceptionOverview | null>(null);
  const [decoys, setDecoys] = useState<DecoyItem[]>([]);
  const [honeytokens, setHoneytokens] = useState<Array<Record<string, unknown>>>([]);
  const [events, setEvents] = useState<DeceptionEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [authRequired, setAuthRequired] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = async () => {
    setLoading(true);
    setAuthRequired(false);
    setError(null);
    try {
      const [ovRes, decRes, htRes, evRes] = await Promise.all([
        apiFetch('/api/v1/deception/overview'),
        apiFetch('/api/v1/deception/decoys'),
        apiFetch('/api/v1/deception/honeytokens'),
        apiFetch('/api/v1/deception/events?limit=50'),
      ]);

      if ([ovRes, decRes, htRes, evRes].some((r) => r.status === 401)) {
        setAuthRequired(true);
        return;
      }

      if (!ovRes.ok) {
        const d = await ovRes.json().catch(() => ({}));
        throw new Error(d.detail || `Deception overview returned HTTP ${ovRes.status}`);
      }

      setOverview(await ovRes.json());
      if (decRes.ok) setDecoys(await decRes.json());
      if (htRes.ok) setHoneytokens(await htRes.json());
      if (evRes.ok) setEvents(await evRes.json());
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to load deception telemetry');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  if (loading) return <LoadingState label="Querying deception decoys and honeytoken telemetry..." />;
  if (authRequired) return <AuthRequiredState moduleName="Deception & Honeypots" onSignIn={onOpenLogin} />;
  if (error) return <ErrorState message={error} onRetry={loadData} />;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div className="text-xs text-slate-400">
          Live data from <span className="font-mono text-slate-300">/api/v1/deception/*</span>
        </div>
        <button
          onClick={loadData}
          className="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs text-slate-200 transition-colors"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Refresh</span>
        </button>
      </div>

      {/* KPI Row */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Active Decoys</span>
            <Eye className="w-4 h-4 text-amber-400" />
          </div>
          <div className="mt-2 text-2xl font-bold font-mono text-slate-100">
            {overview?.active_decoys ?? decoys.length}
          </div>
        </div>
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Honeytokens Deployed</span>
            <Key className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="mt-2 text-2xl font-bold font-mono text-slate-100">
            {overview?.active_honeytokens ?? honeytokens.length}
          </div>
        </div>
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Triggered Interactions</span>
            <ShieldAlert className="w-4 h-4 text-rose-400" />
          </div>
          <div className="mt-2 text-2xl font-bold font-mono text-slate-100">
            {overview?.total_interactions ?? events.length}
          </div>
        </div>
      </div>

      {/* Decoys & Events */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-3">
          <h2 className="text-sm font-semibold text-slate-100">Registered Decoys ({decoys.length})</h2>
          {decoys.length === 0 ? (
            <EmptyState
              title="No decoys configured"
              description="Register isolated low-interaction decoys via POST /api/v1/deception/decoys."
            />
          ) : (
            <div className="space-y-2">
              {decoys.map((d, i) => (
                <div key={d.decoy_id || i} className="p-3 rounded-lg bg-slate-950/70 border border-slate-800 flex items-center justify-between text-xs">
                  <div>
                    <div className="font-semibold text-slate-200">{d.name || d.decoy_id}</div>
                    <div className="font-mono text-slate-400">{d.decoy_type} • {d.ip_address || 'Virtual'}</div>
                  </div>
                  <span className="px-2 py-0.5 rounded font-mono bg-emerald-500/10 text-emerald-300 border border-emerald-500/30">
                    {d.status || 'ACTIVE'}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-3">
          <h2 className="text-sm font-semibold text-slate-100">Interaction Events ({events.length})</h2>
          {events.length === 0 ? (
            <EmptyState
              title="No deception interactions observed"
              description="Any access to decoys or canary honeytokens will generate signed RULE-015 alerts here."
            />
          ) : (
            <div className="space-y-2">
              {events.map((ev, i) => (
                <div key={ev.event_id || i} className="p-3 rounded-lg bg-slate-950/70 border border-slate-800 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-rose-300">{ev.event_type || 'DECEPTION_HIT'}</span>
                    <span className="font-mono text-slate-500">{ev.timestamp}</span>
                  </div>
                  <div className="text-slate-400 font-mono mt-1">
                    Source: {ev.source_ip || 'Unknown'} → Target: {ev.target_id || 'Decoy'}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
