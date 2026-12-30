import React, { useEffect, useState } from 'react';
import { GitBranch, Radar, RefreshCw, ShieldCheck } from 'lucide-react';
import { apiFetch } from '../../utils/apiClient';
import { AuthRequiredState, EmptyState, ErrorState, LoadingState } from '../common/StateBanner';

interface ThreatIntelMatch {
  match_id?: string;
  matched_value?: string;
  indicator_type?: string;
  confidence?: string | number;
}

interface HitlProposal {
  proposal_id?: string;
  action_type?: string;
  status?: string;
  rationale?: string;
}

export const ThreatIntelDashboard: React.FC<{ onOpenLogin: () => void }> = ({ onOpenLogin }) => {
  const [sources, setSources] = useState<Array<Record<string, unknown>>>([]);
  const [indicatorsTotal, setIndicatorsTotal] = useState<number>(0);
  const [matches, setMatches] = useState<ThreatIntelMatch[]>([]);
  const [graphStats, setGraphStats] = useState<{ nodes: number; edges: number }>({ nodes: 0, edges: 0 });
  const [proposals, setProposals] = useState<HitlProposal[]>([]);
  const [loading, setLoading] = useState(true);
  const [authRequired, setAuthRequired] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = async () => {
    setLoading(true);
    setAuthRequired(false);
    setError(null);
    try {
      const [srcRes, indRes, matRes, grRes, hitlRes] = await Promise.all([
        apiFetch('/api/v1/threat-intel/sources'),
        apiFetch('/api/v1/threat-intel/indicators?limit=50'),
        apiFetch('/api/v1/threat-intel/matches?limit=50'),
        apiFetch('/api/v1/threat-intel/graph'),
        apiFetch('/api/v1/threat-intel/hitl/proposals?limit=50'),
      ]);

      if ([srcRes, indRes, matRes, grRes].some((r) => r.status === 401)) {
        setAuthRequired(true);
        return;
      }

      if (!srcRes.ok) {
        const d = await srcRes.json().catch(() => ({}));
        throw new Error(d.detail || `Threat Intel API returned HTTP ${srcRes.status}`);
      }

      const srcData = await srcRes.json();
      setSources(srcData.sources || []);

      if (indRes.ok) {
        const indData = await indRes.json();
        setIndicatorsTotal(indData.total ?? 0);
      }
      if (matRes.ok) {
        const matData = await matRes.json();
        setMatches(matData.matches || []);
      }
      if (grRes.ok) {
        const grData = await grRes.json();
        setGraphStats({
          nodes: Array.isArray(grData.nodes) ? grData.nodes.length : grData.node_count ?? 0,
          edges: Array.isArray(grData.edges) ? grData.edges.length : grData.edge_count ?? 0,
        });
      }
      if (hitlRes.ok) {
        const hitlData = await hitlRes.json();
        setProposals(hitlData.proposals || []);
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to load threat intelligence data');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  if (loading) return <LoadingState label="Querying Threat Intelligence, Graph & HITL queues..." />;
  if (authRequired) return <AuthRequiredState moduleName="Threat Intelligence & Security Graph" onSignIn={onOpenLogin} />;
  if (error) return <ErrorState message={error} onRetry={loadData} />;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div className="text-xs text-slate-400">
          Live data from <span className="font-mono text-slate-300">/api/v1/threat-intel/*</span>
        </div>
        <button
          onClick={loadData}
          className="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs text-slate-200 transition-colors"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Refresh</span>
        </button>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Feed Sources</span>
            <Radar className="w-4 h-4 text-purple-400" />
          </div>
          <div className="mt-2 text-2xl font-bold font-mono text-slate-100">{sources.length}</div>
        </div>
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
          <div className="text-xs text-slate-400">Active IoC Indicators</div>
          <div className="mt-2 text-2xl font-bold font-mono text-slate-100">{indicatorsTotal}</div>
        </div>
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Context Graph</span>
            <GitBranch className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="mt-2 text-lg font-bold font-mono text-slate-100">
            {graphStats.nodes} nodes / {graphStats.edges} edges
          </div>
        </div>
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>HITL Proposals</span>
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-2xl font-bold font-mono text-slate-100">{proposals.length}</div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-3">
          <h2 className="text-sm font-semibold text-slate-100">IoC Matches ({matches.length})</h2>
          {matches.length === 0 ? (
            <EmptyState
              title="No IoC matches recorded"
              description="Ingest STIX/TAXII/MISP indicators or run a retroactive scan to correlate against SIEM events."
            />
          ) : (
            <div className="space-y-2">
              {matches.map((m, idx) => (
                <div key={m.match_id || idx} className="p-3 rounded-lg bg-slate-950/70 border border-slate-800 text-xs">
                  <div className="font-mono font-semibold text-rose-300">{m.matched_value}</div>
                  <div className="text-slate-400 mt-0.5">Type: {m.indicator_type} • Confidence: {m.confidence ?? 'N/A'}</div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-3">
          <h2 className="text-sm font-semibold text-slate-100">HITL Action Proposals ({proposals.length})</h2>
          {proposals.length === 0 ? (
            <EmptyState
              title="No HITL proposals pending"
              description="Advisory response proposals generated by analysis workflows appear here for human review."
            />
          ) : (
            <div className="space-y-2">
              {proposals.map((p, idx) => (
                <div key={p.proposal_id || idx} className="p-3 rounded-lg bg-slate-950/70 border border-slate-800 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-slate-200">{p.action_type || p.proposal_id}</span>
                    <span className="font-mono text-amber-300">{p.status}</span>
                  </div>
                  <div className="text-slate-400 mt-1">{p.rationale || 'Advisory only — requires human review'}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
