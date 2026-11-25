import React from 'react';
import { NetworkHealthResponse } from './types';
import { EpistemicBadge } from './EpistemicBadge';
import { Wifi, Activity, Cpu, ShieldCheck, AlertTriangle, Layers, Clock } from 'lucide-react';

interface NetworkHealthTabProps {
  health: NetworkHealthResponse;
}

export const NetworkHealthTab: React.FC<NetworkHealthTabProps> = ({ health }) => {
  const formatBytes = (b: number) => {
    if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(1)} MB`;
    if (b >= 1024) return `${(b / 1024).toFixed(0)} KB`;
    return `${b} B`;
  };

  return (
    <div className="space-y-6">
      {/* Pipeline Status Cards Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4">
          <div className="text-[11px] font-mono uppercase text-slate-400">Pipeline Status</div>
          <div className="text-xl font-bold font-mono text-emerald-400 mt-1 flex items-center space-x-2">
            <span className="w-2.5 h-2.5 rounded-full bg-emerald-400 animate-pulse"></span>
            <span>{health.health_status}</span>
          </div>
          <div className="text-[10px] text-slate-500 font-mono mt-1">
            {health.active_adapters_count} Active Taps
          </div>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4">
          <div className="text-[11px] font-mono uppercase text-slate-400">Ingestion Velocity</div>
          <div className="text-xl font-bold font-mono text-cyan-400 mt-1">
            {health.current_eps} EPS
          </div>
          <div className="text-[10px] text-slate-500 font-mono mt-1">
            {health.current_mbps} MB/s Throughput
          </div>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4">
          <div className="text-[11px] font-mono uppercase text-slate-400">Queue Saturation</div>
          <div className="text-xl font-bold font-mono text-slate-100 mt-1">
            {health.queue_utilization_pct}%
          </div>
          <div className="text-[10px] text-slate-500 font-mono mt-1">
            Fair-share limit 50K events
          </div>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4">
          <div className="text-[11px] font-mono uppercase text-slate-400">Backpressure Shed</div>
          <div className="text-xl font-bold font-mono text-emerald-400 mt-1">
            {health.dropped_backpressure_events}
          </div>
          <div className="text-[10px] text-slate-500 font-mono mt-1">
            0% Drop (Under Ceilings)
          </div>
        </div>
      </div>

      {/* Latency and Ceilings Summary */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-sm font-semibold text-slate-200">
            Pipeline Ceilings & Resource Accounting
          </h2>
          <EpistemicBadge category="FACT" label="OS METRICS" />
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs font-mono">
          <div className="p-3 bg-slate-950/60 rounded-lg border border-slate-800">
            <span className="text-slate-400 block mb-1">Average Processing Latency</span>
            <span className="text-slate-200 font-bold text-sm">{health.processing_latency_ms} ms</span>
            <p className="text-[10px] text-slate-500 mt-0.5">SHA-256 Auth & Confidence Engine</p>
          </div>
          <div className="p-3 bg-slate-950/60 rounded-lg border border-slate-800">
            <span className="text-slate-400 block mb-1">Adapter Memory Ceiling</span>
            <span className="text-slate-200 font-bold text-sm">50 MB / Adapter</span>
            <p className="text-[10px] text-slate-500 mt-0.5">200 MB Tenant Aggregate Cap</p>
          </div>
          <div className="p-3 bg-slate-950/60 rounded-lg border border-slate-800">
            <span className="text-slate-400 block mb-1">Tenant Spoof Rejections</span>
            <span className="text-slate-200 font-bold text-sm">{health.rejected_spoof_attempts} Rejected</span>
            <p className="text-[10px] text-slate-500 mt-0.5">HTTP 403 Server-Side Derivation</p>
          </div>
        </div>
      </div>

      {/* Registered Telemetry Adapters Grid */}
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-200">
            Registered Network Telemetry Adapters ({health.adapters.length})
          </h2>
          <span className="text-xs text-slate-400 font-mono">
            Encrypted API Keys (SHA-256 Hashed)
          </span>
        </div>

        {health.adapters.length === 0 ? (
          <div className="p-8 text-center bg-slate-900/40 rounded-xl border border-slate-800 text-slate-500 font-mono text-xs">
            No network adapters registered. Register an adapter via /api/v1/network/adapters/register.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {health.adapters.map((ad) => (
              <div
                key={ad.adapter_id}
                className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 space-y-3 font-mono text-xs"
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center space-x-2">
                    <Wifi className="w-4 h-4 text-cyan-400" />
                    <span className="font-semibold text-slate-200">{ad.adapter_name}</span>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                      ad.status === 'ONLINE'
                        ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30'
                        : 'bg-slate-800 text-slate-400'
                    }`}
                  >
                    {ad.status}
                  </span>
                </div>

                <div className="space-y-1.5 text-slate-400 text-[11px] pt-2 border-t border-slate-800/80">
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
                    <span>Last Seen:</span>
                    <span className="text-slate-300">
                      {ad.last_heartbeat ? new Date(ad.last_heartbeat).toLocaleTimeString() : 'Active'}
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
