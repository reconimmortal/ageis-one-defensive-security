import React, { useState } from 'react';
import { NetworkThreatMonitoring, NetworkRuleDetection } from './types';
import { EpistemicBadge } from './EpistemicBadge';
import { AlertTriangle, ShieldAlert, Globe, Server, ExternalLink, Filter } from 'lucide-react';

interface NetworkThreatsTabProps {
  threats: NetworkThreatMonitoring;
  onDrilldownAsset?: (assetIp: string) => void;
}

export const NetworkThreatsTab: React.FC<NetworkThreatsTabProps> = ({
  threats,
  onDrilldownAsset,
}) => {
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');

  const filteredDetections = threats.rule_detections.filter((d) => {
    if (severityFilter === 'ALL') return true;
    return d.severity.toUpperCase() === severityFilter.toUpperCase();
  });

  const getSeverityBadge = (sev: string) => {
    switch (sev.toUpperCase()) {
      case 'CRITICAL':
        return 'bg-red-500/20 text-red-400 border border-red-500/30';
      case 'HIGH':
        return 'bg-orange-500/20 text-orange-400 border border-orange-500/30';
      case 'MEDIUM':
        return 'bg-amber-500/20 text-amber-400 border border-amber-500/30';
      default:
        return 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/30';
    }
  };

  return (
    <div className="space-y-6">
      {/* Threat Summary KPI Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4">
          <div className="text-[11px] font-mono uppercase text-slate-400">Total Alerts</div>
          <div className="text-2xl font-bold font-mono text-slate-100 mt-1">{threats.total_network_alerts}</div>
          <div className="text-[10px] text-slate-500 font-mono mt-1">RULE-009–014</div>
        </div>
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4">
          <div className="text-[11px] font-mono uppercase text-red-400">Critical</div>
          <div className="text-2xl font-bold font-mono text-red-400 mt-1">
            {threats.severity_breakdown?.CRITICAL || 0}
          </div>
          <div className="text-[10px] text-slate-500 font-mono mt-1">Exfiltration / C2</div>
        </div>
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4">
          <div className="text-[11px] font-mono uppercase text-orange-400">High</div>
          <div className="text-2xl font-bold font-mono text-orange-400 mt-1">
            {threats.severity_breakdown?.HIGH || 0}
          </div>
          <div className="text-[10px] text-slate-500 font-mono mt-1">Port Scans / Lateral</div>
        </div>
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4">
          <div className="text-[11px] font-mono uppercase text-amber-400">Medium</div>
          <div className="text-2xl font-bold font-mono text-amber-400 mt-1">
            {threats.severity_breakdown?.MEDIUM || 0}
          </div>
          <div className="text-[10px] text-slate-500 font-mono mt-1">Protocol Anomalies</div>
        </div>
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 col-span-2 sm:col-span-1">
          <div className="text-[11px] font-mono uppercase text-cyan-400">IoC Matches</div>
          <div className="text-2xl font-bold font-mono text-cyan-400 mt-1">
            {threats.threat_intel_matches?.length || 0}
          </div>
          <div className="text-[10px] text-slate-500 font-mono mt-1">Threat Intel Hits</div>
        </div>
      </div>

      {/* Main Threat Detections Table */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-200">Network Detection Stream (RULE-009 to RULE-014)</h2>
            <p className="text-xs text-slate-400 font-mono mt-0.5">
              Deterministic protocol anomaly, reconnaissance, DNS tunnel, and lateral traversal rules
            </p>
          </div>

          {/* Filter Pills */}
          <div className="flex items-center space-x-1.5 bg-slate-950 p-1 rounded-lg border border-slate-800 text-xs font-mono">
            {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM'].map((sev) => (
              <button
                key={sev}
                onClick={() => setSeverityFilter(sev)}
                className={`px-2.5 py-1 rounded text-[11px] font-semibold transition-colors ${
                  severityFilter === sev
                    ? 'bg-cyan-500 text-slate-950 shadow-sm'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {sev}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950/60 text-slate-400 uppercase text-[10px] border-b border-slate-800">
              <tr>
                <th className="px-5 py-3">Rule & Severity</th>
                <th className="px-5 py-3">Technique ID</th>
                <th className="px-5 py-3">Source Asset</th>
                <th className="px-5 py-3">Target Endpoint</th>
                <th className="px-5 py-3">Confidence</th>
                <th className="px-5 py-3">Description</th>
                <th className="px-5 py-3 text-right">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {filteredDetections.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-5 py-8 text-center text-slate-500 font-mono text-xs">
                    No detections match current severity filter
                  </td>
                </tr>
              ) : (
                filteredDetections.map((det) => (
                  <tr key={det.alert_id} className="hover:bg-slate-800/40 transition-colors">
                    <td className="px-5 py-3.5">
                      <div className="flex items-center space-x-2">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-semibold font-mono ${getSeverityBadge(det.severity)}`}>
                          {det.severity}
                        </span>
                        <span className="font-semibold text-slate-200">{det.rule_id}</span>
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5">{det.title}</div>
                    </td>
                    <td className="px-5 py-3.5">
                      <span className="text-cyan-400 bg-cyan-500/10 px-1.5 py-0.5 rounded border border-cyan-500/20 text-[10px]">
                        {det.technique_id || 'N/A'}
                      </span>
                    </td>
                    <td className="px-5 py-3.5">
                      <span
                        onClick={() => det.src_ip && onDrilldownAsset && onDrilldownAsset(det.src_ip)}
                        className={`text-slate-200 ${det.src_ip ? 'cursor-pointer hover:text-cyan-400 underline decoration-dotted' : ''}`}
                      >
                        {det.src_ip || 'Internal Host'}
                      </span>
                    </td>
                    <td className="px-5 py-3.5">
                      <span className="text-slate-300">{det.dst_ip || 'External'}</span>
                    </td>
                    <td className="px-5 py-3.5">
                      <div className="flex items-center space-x-1.5">
                        <div className="w-12 bg-slate-800 h-1.5 rounded-full overflow-hidden">
                          <div
                            className="bg-cyan-400 h-full rounded-full"
                            style={{ width: `${Math.round(det.confidence * 100)}%` }}
                          ></div>
                        </div>
                        <span className="text-[11px] text-slate-400">{Math.round(det.confidence * 100)}%</span>
                      </div>
                    </td>
                    <td className="px-5 py-3.5 text-slate-300 max-w-xs truncate" title={det.description}>
                      {det.description}
                    </td>
                    <td className="px-5 py-3.5 text-right text-slate-400 text-[11px]">
                      {new Date(det.timestamp).toLocaleTimeString()}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Two-Column Suspicious Entities & DNS Anomalies */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Top Suspicious Sources */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-slate-200">Top Suspicious Sources</h2>
            <EpistemicBadge category="INFERENCE" label="CORRELATION" />
          </div>
          <div className="space-y-2.5">
            {threats.top_suspicious_sources.length === 0 ? (
              <div className="text-xs text-slate-500 font-mono py-4 text-center">No anomalous sources identified</div>
            ) : (
              threats.top_suspicious_sources.map((src, idx) => (
                <div
                  key={idx}
                  className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950/60 border border-slate-800/80 font-mono text-xs"
                >
                  <div className="flex items-center space-x-2">
                    <span className="w-5 h-5 rounded bg-slate-800 flex items-center justify-center text-[10px] text-slate-400">
                      #{idx + 1}
                    </span>
                    <span className="font-semibold text-slate-200">{src.ip}</span>
                  </div>
                  <div className="flex items-center space-x-3">
                    <span className="text-slate-400">{src.alert_count} alert triggers</span>
                    <span className="text-red-400 font-bold bg-red-500/10 px-2 py-0.5 rounded border border-red-500/20 text-[11px]">
                      Risk {src.risk_score}
                    </span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* DNS Security Anomalies */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-slate-200">DNS Security Anomalies</h2>
            <EpistemicBadge category="FACT" label="DNS QUERIES" />
          </div>
          <div className="space-y-2.5">
            {threats.dns_security_events.length === 0 ? (
              <div className="text-xs text-slate-500 font-mono py-4 text-center">No anomalous DNS events</div>
            ) : (
              threats.dns_security_events.map((dns, idx) => (
                <div
                  key={idx}
                  className="p-2.5 rounded-lg bg-slate-950/60 border border-slate-800/80 font-mono text-xs space-y-1"
                >
                  <div className="flex items-center justify-between">
                    <span className="text-purple-400 font-semibold truncate max-w-[260px]" title={dns.query}>
                      {dns.query}
                    </span>
                    <span className="text-[10px] text-slate-400">{dns.response_code}</span>
                  </div>
                  <div className="flex items-center justify-between text-[11px] text-slate-400">
                    <span>Src: {dns.src_ip}</span>
                    <span>Resolved: {dns.resolved_ip}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
