import React, { useState } from 'react';
import { NetworkInvestigation, NetworkAssetRecord } from './types';
import { EpistemicBadge } from './EpistemicBadge';
import { ShieldCheck, ShieldAlert, Cpu, Network, ArrowUpRight, ArrowDownLeft, Terminal, CheckCircle2, XCircle, Search } from 'lucide-react';

interface NetworkInvestigationTabProps {
  investigation: NetworkInvestigation | null;
  assets: NetworkAssetRecord[];
  onSelectAsset: (assetId: string) => void;
  onAuthorizeAsset: (assetId: string, note?: string) => Promise<void>;
  onFlagUnauthorized: (assetId: string, reason: string) => Promise<void>;
}

export const NetworkInvestigationTab: React.FC<NetworkInvestigationTabProps> = ({
  investigation,
  assets,
  onSelectAsset,
  onAuthorizeAsset,
  onFlagUnauthorized,
}) => {
  const [searchQuery, setSearchQuery] = useState('');
  const [actionNote, setActionNote] = useState('');
  const [submittingAction, setSubmittingAction] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const filteredAssets = assets.filter(
    (a) =>
      a.ip_address.includes(searchQuery) ||
      (a.hostname && a.hostname.toLowerCase().includes(searchQuery.toLowerCase())) ||
      (a.mac_address && a.mac_address.toLowerCase().includes(searchQuery.toLowerCase()))
  );

  const handleAuthorize = async () => {
    if (!investigation) return;
    setSubmittingAction(true);
    setActionError(null);
    try {
      await onAuthorizeAsset(investigation.asset.asset_id, actionNote);
      setActionNote('');
    } catch (err: any) {
      setActionError(err.message || 'Authorization failed.');
    } finally {
      setSubmittingAction(false);
    }
  };

  const handleFlag = async () => {
    if (!investigation) return;
    if (!actionNote.trim()) {
      setActionError('Reason is required to flag asset as unauthorized.');
      return;
    }
    setSubmittingAction(true);
    setActionError(null);
    try {
      await onFlagUnauthorized(investigation.asset.asset_id, actionNote);
      setActionNote('');
    } catch (err: any) {
      setActionError(err.message || 'Flagging failed.');
    } finally {
      setSubmittingAction(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Top Asset Search & Selection Bar */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 flex flex-col md:flex-row items-center justify-between gap-4">
        <div className="flex items-center space-x-3 w-full md:w-auto">
          <div className="relative flex-1 md:w-80">
            <Search className="w-4 h-4 absolute left-3 top-2.5 text-slate-500" />
            <input
              type="text"
              placeholder="Search asset by IP, MAC or hostname..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-2 text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </div>
          <span className="text-xs text-slate-400 font-mono shrink-0">
            ({filteredAssets.length} assets)
          </span>
        </div>

        {/* Quick Asset Selector Dropdown */}
        <div className="flex items-center space-x-2 w-full md:w-auto">
          <label className="text-xs text-slate-400 font-mono shrink-0">Active Target:</label>
          <select
            value={investigation?.asset.asset_id || ''}
            onChange={(e) => onSelectAsset(e.target.value)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500 w-full md:w-72"
          >
            {assets.map((a) => (
              <option key={a.asset_id} value={a.asset_id}>
                {a.ip_address} — {a.hostname || 'Unresolved'} [{a.lifecycle_status}]
              </option>
            ))}
          </select>
        </div>
      </div>

      {!investigation ? (
        <div className="p-12 text-center bg-slate-900/40 rounded-xl border border-slate-800 text-slate-400 font-mono text-xs">
          Select a network asset above to begin forensic investigation.
        </div>
      ) : (
        <div className="space-y-6">
          {/* Asset Forensic Dossier Card */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5">
            <div className="flex flex-col lg:flex-row items-start lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
              <div>
                <div className="flex items-center space-x-3">
                  <h2 className="text-lg font-bold font-mono text-slate-100">
                    {investigation.asset.ip_address}
                  </h2>
                  <span className="text-xs px-2.5 py-0.5 rounded font-mono font-semibold bg-cyan-500/15 text-cyan-400 border border-cyan-500/30">
                    {investigation.asset.lifecycle_status}
                  </span>
                  <EpistemicBadge category="FACT" label="L2/L3 AUDIT" />
                </div>
                <p className="text-xs text-slate-400 font-mono mt-1">
                  Hostname: <strong className="text-slate-200">{investigation.asset.hostname || 'Unresolved'}</strong> |
                  MAC: <strong className="text-slate-200">{investigation.asset.mac_address || 'Unobserved'}</strong> |
                  Asset ID: <span className="text-slate-500">{investigation.asset.asset_id}</span>
                </p>
              </div>

              {/* Technical Confidence Gauges */}
              <div className="flex items-center space-x-6 text-xs font-mono">
                <div>
                  <div className="text-[10px] text-slate-400 uppercase">Device Conf</div>
                  <div className="text-base font-bold text-cyan-400">
                    {Math.round(investigation.asset.confidence_device * 100)}%
                  </div>
                </div>
                <div>
                  <div className="text-[10px] text-slate-400 uppercase">OS Conf (Capped)</div>
                  <div className="text-base font-bold text-amber-400">
                    {Math.round(investigation.asset.confidence_os * 100)}%
                  </div>
                  <div className="text-[9px] text-slate-500">&le;75% without sensor</div>
                </div>
                <div>
                  <div className="text-[10px] text-slate-400 uppercase">Service Conf</div>
                  <div className="text-base font-bold text-emerald-400">
                    {Math.round(investigation.asset.confidence_service * 100)}%
                  </div>
                </div>
              </div>
            </div>

            {/* Asset Open Ports & Fingerprint Details */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-4 text-xs font-mono">
              <div className="bg-slate-950/60 p-3 rounded-lg border border-slate-800/80">
                <span className="text-slate-400 block mb-1">Observed Open Ports</span>
                <div className="flex flex-wrap gap-1.5">
                  {investigation.asset.open_ports.length === 0 ? (
                    <span className="text-slate-500">None observed</span>
                  ) : (
                    investigation.asset.open_ports.map((p) => (
                      <span key={p} className="px-2 py-0.5 rounded bg-slate-800 text-slate-200 text-[11px]">
                        TCP/{p}
                      </span>
                    ))
                  )}
                </div>
              </div>

              <div className="bg-slate-950/60 p-3 rounded-lg border border-slate-800/80">
                <span className="text-slate-400 block mb-1">OS Fingerprint</span>
                <span className="text-slate-200">{investigation.asset.os_fingerprint || 'Generic Network Endpoint'}</span>
              </div>

              <div className="bg-slate-950/60 p-3 rounded-lg border border-slate-800/80">
                <span className="text-slate-400 block mb-1">First / Last Seen</span>
                <span className="text-slate-300">
                  {investigation.asset.first_seen_at ? new Date(investigation.asset.first_seen_at).toLocaleDateString() : 'N/A'} - {investigation.asset.last_seen_at ? new Date(investigation.asset.last_seen_at).toLocaleTimeString() : 'N/A'}
                </span>
              </div>
            </div>

            {/* HITL Asset Governance Actions */}
            <div className="mt-5 pt-4 border-t border-slate-800">
              <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
                <div className="text-xs text-slate-400 font-mono">
                  <span className="font-semibold text-slate-300">Administrative Governance (HITL Required):</span>
                  <p className="text-[11px] text-slate-500 mt-0.5">
                    Actions append an immutable entry to the HMAC-SHA256 audit ledger. Zero automated isolation.
                  </p>
                </div>

                <div className="flex items-center space-x-2 w-full sm:w-auto">
                  <input
                    type="text"
                    placeholder="Analyst note or reason..."
                    value={actionNote}
                    onChange={(e) => setActionNote(e.target.value)}
                    className="bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 w-full sm:w-64"
                  />
                  <button
                    onClick={handleAuthorize}
                    disabled={submittingAction}
                    className="px-3 py-1.5 rounded bg-emerald-500 hover:bg-emerald-600 text-slate-950 font-semibold text-xs transition-colors shrink-0 flex items-center space-x-1"
                  >
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    <span>Authorize</span>
                  </button>
                  <button
                    onClick={handleFlag}
                    disabled={submittingAction}
                    className="px-3 py-1.5 rounded bg-amber-500 hover:bg-amber-600 text-slate-950 font-semibold text-xs transition-colors shrink-0 flex items-center space-x-1"
                  >
                    <XCircle className="w-3.5 h-3.5" />
                    <span>Flag Rogue</span>
                  </button>
                </div>
              </div>
              {actionError && (
                <div className="mt-2 text-xs text-red-400 font-mono">{actionError}</div>
              )}
            </div>
          </div>

          {/* AI Investigation Summary (Strictly labeled as Hypothesis) */}
          {investigation.ai_summary && (
            <div className="bg-purple-950/20 border border-purple-500/30 rounded-xl p-5 space-y-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center space-x-2">
                  <Cpu className="w-4 h-4 text-purple-400" />
                  <span className="text-sm font-semibold text-purple-200">
                    AI Specialist Investigation Narrative
                  </span>
                </div>
                <EpistemicBadge category="HYPOTHESIS" label={investigation.ai_summary.hypothesis_badge} />
              </div>
              <p className="text-xs text-purple-100/90 leading-relaxed font-mono">
                {investigation.ai_summary.summary}
              </p>
              <div className="pt-2 border-t border-purple-500/20">
                <span className="text-[11px] uppercase font-mono text-purple-300 font-semibold">
                  Recommended Investigative Inquiries:
                </span>
                <ul className="list-disc list-inside text-xs text-purple-200/80 font-mono mt-1 space-y-0.5">
                  {investigation.ai_summary.recommended_actions.map((act, i) => (
                    <li key={i}>{act}</li>
                  ))}
                </ul>
              </div>
            </div>
          )}

          {/* Two-Column Observed Flows & Correlated DNS */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Observed Flow Telemetry */}
            <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-sm font-semibold text-slate-200">Observed Network Flows</h3>
                <EpistemicBadge category="FACT" label="SOCKET/NETFLOW" />
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead className="bg-slate-950/60 text-slate-400 uppercase text-[10px] border-b border-slate-800">
                    <tr>
                      <th className="px-3 py-2">Peer Endpoint</th>
                      <th className="px-3 py-2">Proto</th>
                      <th className="px-3 py-2">Direction</th>
                      <th className="px-3 py-2 text-right">Volume</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {investigation.observed_flows.map((flow, i) => (
                      <tr key={i} className="hover:bg-slate-800/40">
                        <td className="px-3 py-2 text-slate-300">
                          {flow.dst_ip}:{flow.dst_port}
                        </td>
                        <td className="px-3 py-2 text-cyan-400">
                          {flow.app_protocol || flow.protocol}
                        </td>
                        <td className="px-3 py-2 text-slate-400">
                          {flow.direction}
                        </td>
                        <td className="px-3 py-2 text-right text-slate-300">
                          {flow.bytes_sent + flow.bytes_received} B
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Correlated DNS Resolutions */}
            <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-sm font-semibold text-slate-200">DNS Correlation Timeline</h3>
                <EpistemicBadge category="INFERENCE" label="DNS-TO-IP LINK" />
              </div>
              <div className="space-y-2 font-mono text-xs">
                {investigation.dns_correlations.map((dns, i) => (
                  <div key={i} className="p-2.5 rounded bg-slate-950/60 border border-slate-800/80 space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="text-cyan-400 font-semibold">{dns.query}</span>
                      <span className="text-[10px] text-slate-400">{dns.response_code}</span>
                    </div>
                    <div className="flex items-center justify-between text-[11px] text-slate-400">
                      <span>Resolved: {dns.resolved_ip}</span>
                      <span>{new Date(dns.timestamp).toLocaleTimeString()}</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
