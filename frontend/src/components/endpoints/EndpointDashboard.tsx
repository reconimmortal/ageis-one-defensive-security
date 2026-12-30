import React, { useEffect, useState } from 'react';
import { Cpu, FileCheck, RefreshCw } from 'lucide-react';
import { apiFetch } from '../../utils/apiClient';
import { AuthRequiredState, EmptyState, ErrorState, LoadingState } from '../common/StateBanner';

interface EndpointSummary {
  id: string;
  device_id: string;
  hostname: string;
  platform_name: string;
  sensor_version: string;
  registered_at: string;
  last_seen_at: string;
  status: string;
}

interface FIMEventSummary {
  event_id: string;
  event_type: string;
  severity: string;
  timestamp: string;
  device_id: string;
  hostname: string;
  path?: string | null;
  sha256_after?: string | null;
  received_at: string;
}

export const EndpointDashboard: React.FC<{ onOpenLogin: () => void }> = ({ onOpenLogin }) => {
  const [endpoints, setEndpoints] = useState<EndpointSummary[]>([]);
  const [fimEvents, setFimEvents] = useState<FIMEventSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [authRequired, setAuthRequired] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = async () => {
    setLoading(true);
    setAuthRequired(false);
    setError(null);
    try {
      const [epRes, fimRes] = await Promise.all([
        apiFetch('/api/v1/endpoints'),
        apiFetch('/api/v1/endpoints/events/fim?limit=50'),
      ]);

      if (epRes.status === 401 || fimRes.status === 401) {
        setAuthRequired(true);
        return;
      }

      if (!epRes.ok) {
        const d = await epRes.json().catch(() => ({}));
        throw new Error(d.detail || `Endpoints API returned HTTP ${epRes.status}`);
      }
      const epData = await epRes.json();
      setEndpoints(epData.endpoints || []);

      if (fimRes.ok) {
        const fimData = await fimRes.json();
        setFimEvents(fimData.events || []);
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to load endpoint telemetry');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  if (loading) return <LoadingState label="Querying endpoint inventory and FIM ledger..." />;
  if (authRequired) return <AuthRequiredState moduleName="Endpoint & FIM" onSignIn={onOpenLogin} />;
  if (error) return <ErrorState message={error} onRetry={loadData} />;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div className="text-xs text-slate-400">
          Live data from <span className="font-mono text-slate-300">/api/v1/endpoints</span>
        </div>
        <button
          onClick={loadData}
          className="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs text-slate-200 transition-colors"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Refresh</span>
        </button>
      </div>

      {/* Registered Endpoints */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <Cpu className="w-4 h-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-slate-100">Registered Endpoint Sensors</h2>
          </div>
          <span className="text-xs font-mono text-slate-400">{endpoints.length} total</span>
        </div>

        {endpoints.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No endpoint sensors registered"
              description="No host sensors have enrolled via /api/v1/endpoints/register for this tenant."
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/60 text-slate-400 font-mono border-b border-slate-800">
                <tr>
                  <th className="px-4 py-3">Hostname</th>
                  <th className="px-4 py-3">Device ID</th>
                  <th className="px-4 py-3">Platform</th>
                  <th className="px-4 py-3">Sensor</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Last Seen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {endpoints.map((ep) => (
                  <tr key={ep.device_id} className="hover:bg-slate-900/50">
                    <td className="px-4 py-3 font-medium text-slate-100">{ep.hostname}</td>
                    <td className="px-4 py-3 font-mono text-slate-400">{ep.device_id}</td>
                    <td className="px-4 py-3 text-slate-300">{ep.platform_name}</td>
                    <td className="px-4 py-3 font-mono text-slate-400">{ep.sensor_version}</td>
                    <td className="px-4 py-3">
                      <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-emerald-500/10 text-emerald-300 border border-emerald-500/30">
                        {ep.status}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-400">{ep.last_seen_at}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* FIM Events */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <FileCheck className="w-4 h-4 text-indigo-400" />
            <h2 className="text-sm font-semibold text-slate-100">File Integrity Monitoring (FIM) Events</h2>
          </div>
          <span className="text-xs font-mono text-slate-400">{fimEvents.length} events</span>
        </div>

        {fimEvents.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No FIM events recorded"
              description="File integrity events will appear here when enrolled endpoint sensors submit change batches."
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/60 text-slate-400 font-mono border-b border-slate-800">
                <tr>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Type</th>
                  <th className="px-4 py-3">Host</th>
                  <th className="px-4 py-3">Path</th>
                  <th className="px-4 py-3">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {fimEvents.map((ev) => (
                  <tr key={ev.event_id} className="hover:bg-slate-900/50">
                    <td className="px-4 py-3 font-mono text-amber-300">{ev.severity}</td>
                    <td className="px-4 py-3 font-mono text-slate-200">{ev.event_type}</td>
                    <td className="px-4 py-3 text-slate-300">{ev.hostname}</td>
                    <td className="px-4 py-3 font-mono text-slate-400 truncate max-w-xs">{ev.path || '—'}</td>
                    <td className="px-4 py-3 font-mono text-slate-400">{ev.timestamp}</td>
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
