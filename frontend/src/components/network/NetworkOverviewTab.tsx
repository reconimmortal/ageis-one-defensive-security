import React from 'react';
import { NetworkDashboardOverview } from './types';
import { SvgTimeSeriesChart } from './SvgTimeSeriesChart';
import { SvgDonutChart } from './SvgDonutChart';
import { EpistemicBadge } from './EpistemicBadge';
import { Shield, Activity, Wifi, Layers, AlertCircle, ArrowUpRight, ArrowDownLeft } from 'lucide-react';

interface NetworkOverviewTabProps {
  overview: NetworkDashboardOverview;
  onSelectTab: (tab: 'overview' | 'threats' | 'investigation' | 'health') => void;
}

export const NetworkOverviewTab: React.FC<NetworkOverviewTabProps> = ({
  overview,
  onSelectTab,
}) => {
  const formatBytes = (b: number) => {
    if (b >= 1024 * 1024 * 1024) return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GB`;
    if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(1)} MB`;
    if (b >= 1024) return `${(b / 1024).toFixed(0)} KB`;
    return `${b} B`;
  };

  const totalVolume = overview.total_bytes_inbound + overview.total_bytes_outbound + overview.total_bytes_internal;
  const telemetryStatus = overview.telemetry_health?.status || 'UNAVAILABLE';
  const statusColor =
    telemetryStatus === 'OPTIMAL' || telemetryStatus === 'HEALTHY'
      ? 'text-emerald-400'
      : telemetryStatus === 'DEGRADED' || telemetryStatus === 'NO_ADAPTERS'
      ? 'text-amber-400'
      : 'text-slate-300';

  return (
    <div className="space-y-6">
      {/* Coverage Disclaimer Banner */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 flex items-start space-x-3 text-xs">
        <AlertCircle className="w-5 h-5 text-cyan-400 shrink-0 mt-0.5" />
        <div className="flex-1">
          <div className="flex items-center space-x-2">
            <span className="font-semibold text-slate-200">Passive Telemetry Observation Boundary</span>
            <EpistemicBadge category="FACT" label="PASSIVE NDR" />
          </div>
          <p className="text-slate-400 mt-1 leading-relaxed">
            Data reflects observed Layer 2/3/4/7 network flows across {overview.active_adapters} authenticated adapter taps.
            Unsensored segments or unrouted direct VLANs are omitted to prevent misleading visibility assumptions.
            Zero raw payload bytes are persisted per AEGIS ONE defensive policy.
          </p>
        </div>
      </div>

      {telemetryStatus === 'NO_ADAPTERS' && (
        <div
          role="status"
          className="bg-amber-950/20 border border-amber-500/30 rounded-lg p-4 flex items-start justify-between gap-4 text-xs"
        >
          <div className="flex items-start space-x-3">
            <AlertCircle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <div>
              <span className="font-semibold text-amber-200">No passive adapters connected (NO_ADAPTERS)</span>
              <p className="text-amber-300/80 mt-1 leading-relaxed">
                No telemetry taps are registered for this tenant yet. Register an authenticated adapter in Pipeline Health to begin ingesting passive flow rollups. Zero synthetic traffic is shown.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => onSelectTab('health')}
            className="px-3 py-1.5 rounded-md bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/30 text-amber-200 font-medium shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-400"
          >
            Open Pipeline Health
          </button>
        </div>
      )}

      {/* Primary KPI Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Discovered Assets Card */}
        <button
          type="button"
          onClick={() => onSelectTab('investigation')}
          title="Total network assets observed across authenticated passive adapters. Click to open Investigation."
          className="text-left bg-slate-900 border border-slate-800 hover:border-slate-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 rounded-lg p-5 transition-colors"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">Network Assets</span>
            <div className="w-8 h-8 rounded-md bg-slate-950 border border-slate-800 flex items-center justify-center text-cyan-400">
              <Layers className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-3 flex items-baseline space-x-2">
            <span className="text-2xl font-bold font-mono text-slate-100">{overview.total_assets}</span>
            <span className="text-xs text-slate-400">discovered</span>
          </div>
          <div className="mt-3 pt-3 border-t border-slate-800 flex items-center justify-between text-xs font-mono">
            <span className="text-emerald-400">{overview.authorized_assets} Authorized</span>
            <span className="text-amber-400">{overview.unauthorized_flagged_assets} Flagged</span>
          </div>
        </button>

        {/* Active Adapters Card */}
        <button
          type="button"
          onClick={() => onSelectTab('health')}
          title="Authenticated passive sensor/adapter taps currently reporting telemetry. Click to open Pipeline Health."
          className="text-left bg-slate-900 border border-slate-800 hover:border-slate-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 rounded-lg p-5 transition-colors"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">Active Adapters</span>
            <div className="w-8 h-8 rounded-md bg-slate-950 border border-slate-800 flex items-center justify-center text-cyan-400">
              <Wifi className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-3 flex items-baseline space-x-2">
            <span className="text-2xl font-bold font-mono text-slate-100">{overview.active_adapters}</span>
            <span className={`text-xs font-mono ${overview.active_adapters > 0 ? 'text-emerald-400' : 'text-slate-400'}`}>
              {overview.active_adapters > 0 ? 'Taps Ingesting' : 'No Taps Connected'}
            </span>
          </div>
          <div className="mt-3 pt-3 border-t border-slate-800 flex items-center justify-between text-xs font-mono">
            <span className="text-slate-400">Queue Memory</span>
            <span className="text-slate-200">{overview.telemetry_health?.memory_utilization_mb ?? 0} MB</span>
          </div>
        </button>

        {/* Flow Volume Card */}
        <div
          title="Observed inbound, outbound, and internal east-west flow volume from authenticated passive adapters. Zero raw payloads are stored."
          className="bg-slate-900 border border-slate-800 rounded-lg p-5"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">Observed Volume</span>
            <div className="w-8 h-8 rounded-md bg-slate-950 border border-slate-800 flex items-center justify-center text-cyan-400">
              <Activity className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-3 flex items-baseline space-x-2">
            <span className="text-2xl font-bold font-mono text-slate-100">{formatBytes(totalVolume)}</span>
            <span className="text-xs text-slate-400 font-mono">({overview.total_flow_count} flows)</span>
          </div>
          <div className="mt-3 pt-3 border-t border-slate-800 flex items-center justify-between text-xs font-mono">
            <span className="flex items-center text-cyan-400">
              <ArrowUpRight className="w-3.5 h-3.5 mr-0.5" />
              {formatBytes(overview.total_bytes_outbound)}
            </span>
            <span className="flex items-center text-emerald-400">
              <ArrowDownLeft className="w-3.5 h-3.5 mr-0.5" />
              {formatBytes(overview.total_bytes_inbound)}
            </span>
          </div>
        </div>

        {/* Telemetry Health Card */}
        <button
          type="button"
          onClick={() => onSelectTab('health')}
          title="Passive telemetry pipeline health and backpressure status. Click to open Pipeline Health."
          className="text-left bg-slate-900 border border-slate-800 hover:border-slate-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 rounded-lg p-5 transition-colors"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">Telemetry Health</span>
            <div className="w-8 h-8 rounded-md bg-slate-950 border border-slate-800 flex items-center justify-center text-cyan-400">
              <Shield className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-3 flex items-baseline space-x-2">
            <span className={`text-2xl font-bold font-mono ${statusColor}`}>
              {telemetryStatus}
            </span>
            <span className="text-xs text-slate-400">status</span>
          </div>
          <div className="mt-3 pt-3 border-t border-slate-800 flex items-center justify-between text-xs font-mono">
            <span className="text-slate-400">Backpressure Shed</span>
            <span className="text-slate-200">
              {overview.telemetry_health?.dropped_backpressure_events ?? 0} events
            </span>
          </div>
        </button>
      </div>

      {/* Visualizations Grid: Time-Series & Donut */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Traffic Time-Series Chart */}
        <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-lg p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Network Traffic Flow Volume</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Inbound, outbound, and internal east-west traffic histogram
              </p>
            </div>
            <EpistemicBadge category="FACT" label="MEASURED BYTES" />
          </div>
          <SvgTimeSeriesChart data={overview.time_series} height={220} />
        </div>

        {/* Protocol Distribution Donut Chart */}
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-5 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">Protocol Breakdown</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  L4/L7 protocol distribution
                </p>
              </div>
              <EpistemicBadge category="INFERENCE" label="PORT/HEADER" />
            </div>
            <SvgDonutChart data={overview.protocol_distribution} size={170} />
          </div>
          <div className="mt-4 pt-4 border-t border-slate-800 text-xs text-slate-400">
            TLS and DNS traffic profiles evaluated for anomalous tunneling behaviors.
          </div>
        </div>
      </div>
    </div>
  );
};
