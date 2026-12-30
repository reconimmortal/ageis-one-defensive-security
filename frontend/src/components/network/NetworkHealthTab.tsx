import React from 'react';
import { NetworkHealthResponse } from './types';
import { EpistemicBadge } from './EpistemicBadge';
import { Wifi } from 'lucide-react';

interface NetworkHealthTabProps {
  health: NetworkHealthResponse;
}

export const NetworkHealthTab: React.FC<NetworkHealthTabProps> = ({ health }) => {
  const formatBytes = (b: number) => {
    if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(1)} MB`;
    if (b >= 1024) return `${(b / 1024).toFixed(0)} KB`;
    return `${b} B`;
  };

  const statusTone =
    health.health_status === 'HEALTHY'
      ? 'text-emerald-400'
      : health.health_status === 'DEGRADED'
      ? 'text-amber-400'
      : 'text-slate-300';

  const dotTone =
    health.health_status === 'HEALTHY'
      ? 'bg-emerald-400'
      : health.health_status === 'DEGRADED'
      ? 'bg-amber-400'
      : 'bg-slate-400';

  return (
    <div className="space-y-6">
      {/* Pipeline Status Cards Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4">
          <div className="text-xs font-medium uppercase tracking-wider text-slate-400">Pipeline Status</div>
          <div className={`text-xl font-bold font-mono mt-1.5 flex items-center space-x-2 ${statusTone}`}>
            <span className={`w-2.5 h-2.5 rounded-full ${dotTone}`}></span>
            <span>{health.health_status}</span>
          </div>
          <div className="text-xs text-slate-400 font-mono mt-1">
            {health.active_adapters_count} active taps
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4">
          <div className="text-xs font-medium uppercase tracking-wider text-slate-400">Ingestion Velocity</div>
          <div className="text-xl font-bold font-mono text-cyan-400 mt-1.5">
            {health.current_eps} EPS
          </div>
          <div className="text-xs text-slate-400 font-mono mt-1">
            {health.current_mbps} MB/s throughput
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4">
          <div className="text-xs font-medium uppercase tracking-wider text-slate-400">Queue Saturation</div>
          <div className="text-xl font-bold font-mono text-slate-100 mt-1.5">
            {health.queue_utilization_pct}%
          </div>
          <div className="text-xs text-slate-400 font-mono mt-1">
            Fair-share limit 50K events
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4">
          <div className="text-xs font-medium uppercase tracking-wider text-slate-400">Backpressure Shed</div>
          <div className="text-xl font-bold font-mono text-slate-100 mt-1.5">
            {health.dropped_backpressure_events}
          </div>
          <div className="text-xs text-slate-400 font-mono mt-1">
            {health.dropped_backpressure_events === 0 ? 'No events shed' : 'Events shed under ceiling'}
          </div>
        </div>
      </div>

      {/* Latency and Ceilings Summary */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-sm font-semibold text-slate-100">
            Pipeline Ceilings & Resource Accounting
          </h2>
          <EpistemicBadge category="FACT" label="PIPELINE METRICS" />
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
          <div className="p-3.5 bg-slate-950 rounded-md border border-slate-800">
            <span className="text-slate-400 block mb-1">Average Processing Latency</span>
            <span className="text-slate-100 font-mono font-semibold text-sm">{health.processing_latency_ms} ms</span>
            <p className="text-xs text-slate-500 mt-1">SHA-256 auth and confidence engine</p>
          </div>
          <div className="p-3.5 bg-slate-950 rounded-md border border-slate-800">
            <span className="text-slate-400 block mb-1">Adapter Memory Ceiling</span>
            <span className="text-slate-100 font-mono font-semibold text-sm">50 MB / Adapter</span>
            <p className="text-xs text-slate-500 mt-1">200 MB tenant aggregate cap</p>
          </div>
          <div className="p-3.5 bg-slate-950 rounded-md border border-slate-800">
            <span className="text-xs text-slate-400 block mb-1">Tenant Spoof Rejections</span>
            <span className="text-slate-100 font-mono font-semibold text-sm">{health.rejected_spoof_attempts} Rejected</span>
            <p className="text-xs text-slate-500 mt-1">HTTP 403 server-side derivation</p>
          </div>
        </div>
      </div>

      {/* Registered Telemetry Adapters Grid */}
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-100">
            Registered Network Telemetry Adapters ({health.adapters.length})
          </h2>
          <span className="text-xs text-slate-400 font-mono">
            SHA-256 hashed adapter credentials
          </span>
        </div>

        {health.adapters.length === 0 ? (
          <div className="p-8 text-center bg-slate-900 rounded-lg border border-slate-800 text-slate-400 text-xs">
            No network adapters registered. Register an adapter via{' '}
            <span className="font-mono text-slate-300">/api/v1/network/adapters/register</span>.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {health.adapters.map((ad) => (
              <div
                key={ad.adapter_id}
                className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3 text-xs"
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center space-x-2">
                    <Wifi className="w-4 h-4 text-cyan-400" />
                    <span className="font-semibold text-slate-100">{ad.adapter_name}</span>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded text-xs font-mono font-medium ${
                      ad.status === 'ONLINE'
                        ? 'bg-emerald-500/10 text-emerald-300 border border-emerald-500/30'
                        : 'bg-slate-800 text-slate-400 border border-slate-700'
                    }`}
                  >
                    {ad.status}
                  </span>
                </div>

                <div className="space-y-1.5 text-slate-400 pt-2 border-t border-slate-800 font-mono">
                  <div className="flex justify-between">
                    <span>Type:</span>
                    <span className="text-slate-200">{ad.adapter_type}</span>
                  </div>
                  <div className="flex justify-between">
                    <span>Scope:</span>
                    <span className="text-cyan-400">{ad.telemetry_scope}</span>
                  </div>
                  <div className="flex justify-between">
                    <span>Queue Depth:</span>
                    <span className="text-slate-200">{ad.queue_depth} events</span>
                  </div>
                  <div className="flex justify-between">
                    <span>Queue Memory:</span>
                    <span className="text-slate-200">{formatBytes(ad.queue_bytes)}</span>
                  </div>
                  <div className="flex justify-between">
                    <span>Last Heartbeat:</span>
                    <span className="text-slate-300">
                      {ad.last_heartbeat ? new Date(ad.last_heartbeat).toLocaleTimeString() : 'Not recorded'}
                    </span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
