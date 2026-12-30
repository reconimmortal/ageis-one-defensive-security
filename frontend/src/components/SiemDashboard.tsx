import { useState, useEffect, useCallback } from 'react';
import { apiFetch } from '../utils/apiClient';
import {
  AuthRequiredState,
  DemoModeBanner,
  ErrorState,
  LoadingState,
} from './common/StateBanner';

export interface DashboardMetrics {
  total_events: number;
  total_alerts: number;
  total_incidents: number;
  open_incidents: number;
  severity_distribution: Record<string, number>;
  incident_status_distribution: Record<string, number>;
  top_incidents: Array<{
    incident_id: string;
    title: string;
    severity: string;
    risk_score: number;
    status: string;
  }>;
  top_targeted_assets: Array<{ asset_id: string; alert_count: number }>;
  active_rules_count: number;
}

export interface SecurityIncidentDetail {
  incident_id: string;
  title: string;
  status: string;
  severity: string;
  risk_score: number;
  risk_explanation: {
    base_severity: string;
    base_severity_weight: number;
    confidence_factor: number;
    asset_criticality_factor: number;
    frequency_factor: number;
    correlation_bonus: number;
    final_score: number;
    rationale: string;
  };
  affected_assets: string[];
  affected_users: string[];
  timeline: Array<{
    timestamp: string;
    type: string;
    id: string;
    summary: string;
    severity: string;
  }>;
  context_graph: {
    nodes: Array<{ id: string; type: string; label: string }>;
    edges: Array<{ source: string; target: string; relationship: string }>;
  };
  mitre_attack_techniques: string[];
  summary_findings: string[];
}

interface SiemIncidentItem {
  incident_id: string;
  title: string;
  severity: string;
  risk_score: number;
  status: string;
  category?: string;
  created_at?: string;
  event_count?: number;
  [key: string]: unknown;
}

interface SiemRuleItem {
  rule_id: string;
  name: string;
  category: string;
  severity: string;
  mitre_attack_technique: string;
  enabled: boolean;
}

export default function SiemDashboard({ onOpenLogin }: { onOpenLogin?: () => void }) {
  const [activeTab, setActiveTab] = useState<'overview' | 'incidents' | 'rules'>('overview');
  const [metrics, setMetrics] = useState<DashboardMetrics | null>(null);
  const [incidents, setIncidents] = useState<SiemIncidentItem[]>([]);
  const [rules, setRules] = useState<SiemRuleItem[]>([]);
  const [selectedIncident, setSelectedIncident] = useState<SecurityIncidentDetail | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [authRequired, setAuthRequired] = useState<boolean>(false);
  const [demoMode, setDemoMode] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const loadDemoMetrics = () => {
    setMetrics({
      total_events: 1248,
      total_alerts: 14,
      total_incidents: 3,
      open_incidents: 2,
      severity_distribution: {
        CRITICAL: 1,
        HIGH: 4,
        MEDIUM: 6,
        LOW: 3,
        INFORMATIONAL: 0,
      },
      incident_status_distribution: {
        OPEN: 2,
        TRIAGED: 1,
        INVESTIGATING: 0,
        CONTAINED: 0,
        CLOSED: 0,
      },
      top_incidents: [
        {
          incident_id: 'inc-001',
          title: 'Coordinated Threat Chain: Auth Anomaly + FIM Tamper',
          severity: 'CRITICAL',
          risk_score: 92.5,
          status: 'OPEN',
        },
        {
          incident_id: 'inc-002',
          title: 'Brute Force Authentication Against admin@aegis-one.com',
          severity: 'HIGH',
          risk_score: 75.0,
          status: 'OPEN',
        },
      ],
      top_targeted_assets: [
        { asset_id: 'sensor-win-server-01', alert_count: 5 },
        { asset_id: 'sensor-gateway-primary', alert_count: 3 },
      ],
      active_rules_count: 7,
    });
    setLoading(false);
  };

  const fetchDashboard = useCallback(async () => {
    if (demoMode) {
      loadDemoMetrics();
      return;
    }
    setLoading(true);
    setAuthRequired(false);
    setError(null);
    try {
      const res = await apiFetch('/api/v1/siem/dashboard');
      if (res.status === 401) {
        setAuthRequired(true);
        setLoading(false);
        return;
      }
      if (!res.ok) {
        const d = await res.json().catch(() => ({}));
        throw new Error(d.detail || `SIEM dashboard API returned HTTP ${res.status}`);
      }
      const data = await res.json();
      setMetrics(data);

      // Fetch incidents
      const incRes = await apiFetch('/api/v1/siem/incidents');
      if (incRes.ok) {
        const incData = await incRes.json();
        setIncidents(incData.incidents || []);
      }

      // Fetch rules
      const rulesRes = await apiFetch('/api/v1/siem/rules');
      if (rulesRes.ok) {
        const rulesData = await rulesRes.json();
        setRules(rulesData.rules || []);
      }

      setLoading(false);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Unable to load SIEM telemetry from backend.');
      setLoading(false);
    }
  }, [demoMode]);

  useEffect(() => {
    fetchDashboard();
  }, [fetchDashboard]);

  const inspectIncident = async (incidentId: string) => {
    try {
      const res = await apiFetch(`/api/v1/siem/incidents/${incidentId}`);
      if (res.ok) {
        const data = await res.json();
        setSelectedIncident(data);
      }
    } catch (e) {
      console.error(e);
    }
  };

  const getSeverityBadge = (severity: string) => {
    switch (severity.toUpperCase()) {
      case 'CRITICAL':
        return 'bg-rose-500/10 text-rose-400 border border-rose-500/30';
      case 'HIGH':
        return 'bg-orange-500/10 text-orange-400 border border-orange-500/30';
      case 'MEDIUM':
        return 'bg-amber-500/10 text-amber-400 border border-amber-500/30';
      case 'LOW':
        return 'bg-blue-500/10 text-blue-400 border border-blue-500/30';
      default:
        return 'bg-slate-500/10 text-slate-400 border border-slate-500/30';
    }
  };

  if (loading && !metrics) {
    return <LoadingState label="Querying SIEM & Threat Engine..." />;
  }

  if (authRequired && !demoMode) {
    return (
      <AuthRequiredState
        moduleName="SIEM & Threat Detection Engine"
        onSignIn={() => onOpenLogin?.()}
        onEnableDemo={() => setDemoMode(true)}
      />
    );
  }

  if (error && !demoMode) {
    return <ErrorState message={error} onRetry={fetchDashboard} />;
  }

  return (
    <div className="space-y-6">
      {demoMode && (
        <DemoModeBanner
          onExitDemo={() => {
            setDemoMode(false);
            setMetrics(null);
          }}
          onSignIn={() => onOpenLogin?.()}
        />
      )}
      {/* Sub-navigation tabs */}
      <div className="flex items-center space-x-2 border-b border-slate-800 pb-3">
        <button
          onClick={() => setActiveTab('overview')}
          className={`px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
            activeTab === 'overview'
              ? 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/30'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          SIEM Overview
        </button>
        <button
          onClick={() => setActiveTab('incidents')}
          className={`px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
            activeTab === 'incidents'
              ? 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/30'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          Security Incidents ({metrics?.total_incidents ?? 0})
        </button>
        <button
          onClick={() => setActiveTab('rules')}
          className={`px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
            activeTab === 'rules'
              ? 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/30'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          Detection Rules ({metrics?.active_rules_count ?? 7})
        </button>
      </div>

      {/* OVERVIEW TAB */}
      {activeTab === 'overview' && (
        <div className="space-y-6">
          {/* Key Metric Tiles */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div className="bg-slate-900/40 border border-slate-800 rounded-xl p-5">
              <p className="text-xs uppercase text-slate-400 font-semibold tracking-wider">Total Ingested Events</p>
              <p className="text-3xl font-bold text-slate-100 mt-2 font-mono">
                {metrics?.total_events.toLocaleString() ?? 0}
              </p>
              <p className="text-xs text-slate-500 mt-1">Multi-domain normalized telemetry</p>
            </div>

            <div className="bg-slate-900/40 border border-slate-800 rounded-xl p-5">
              <p className="text-xs uppercase text-slate-400 font-semibold tracking-wider">Triggered Alerts</p>
              <p className="text-3xl font-bold text-amber-400 mt-2 font-mono">
                {metrics?.total_alerts ?? 0}
              </p>
              <p className="text-xs text-slate-500 mt-1">Rule-based detection indicators</p>
            </div>

            <div className="bg-slate-900/40 border border-slate-800 rounded-xl p-5">
              <p className="text-xs uppercase text-slate-400 font-semibold tracking-wider">Active Incidents</p>
              <p className="text-3xl font-bold text-rose-400 mt-2 font-mono">
                {metrics?.open_incidents ?? 0}
              </p>
              <p className="text-xs text-slate-500 mt-1">Correlated multi-entity clusters</p>
            </div>

            <div className="bg-slate-900/40 border border-slate-800 rounded-xl p-5">
              <p className="text-xs uppercase text-slate-400 font-semibold tracking-wider">Active Detection Rules</p>
              <p className="text-3xl font-bold text-cyan-400 mt-2 font-mono">
                {metrics?.active_rules_count ?? 7}
              </p>
              <p className="text-xs text-slate-500 mt-1">MITRE ATT&CK aligned</p>
            </div>
          </div>

          {/* Severity Distribution & Top Targeted Assets */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="bg-slate-900/40 border border-slate-800 rounded-xl p-6">
              <h3 className="text-sm font-semibold text-slate-200 uppercase tracking-wider mb-4">
                Alert Severity Distribution
              </h3>
              <div className="space-y-3">
                {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL'].map((sev) => {
                  const count = metrics?.severity_distribution[sev] ?? 0;
                  const total = metrics?.total_alerts || 1;
                  const pct = Math.round((count / total) * 100);
                  return (
                    <div key={sev} className="flex items-center justify-between text-xs font-mono">
                      <span className={`px-2 py-0.5 rounded text-[10px] ${getSeverityBadge(sev)}`}>
                        {sev}
                      </span>
                      <div className="flex-1 mx-4 bg-slate-950 rounded-full h-2 overflow-hidden border border-slate-800">
                        <div
                          className={`h-full ${
                            sev === 'CRITICAL' ? 'bg-rose-500' :
                            sev === 'HIGH' ? 'bg-orange-500' :
                            sev === 'MEDIUM' ? 'bg-amber-500' : 'bg-cyan-500'
                          }`}
                          style={{ width: `${pct}%` }}
                        ></div>
                      </div>
                      <span className="text-slate-400">{count} ({pct}%)</span>
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="bg-slate-900/40 border border-slate-800 rounded-xl p-6">
              <h3 className="text-sm font-semibold text-slate-200 uppercase tracking-wider mb-4">
                Top Targeted Assets
              </h3>
              <div className="space-y-2">
                {metrics?.top_targeted_assets && metrics.top_targeted_assets.length > 0 ? (
                  metrics.top_targeted_assets.map((item) => (
                    <div
                      key={item.asset_id}
                      className="flex items-center justify-between bg-slate-950 p-3 rounded-lg border border-slate-800 text-xs font-mono"
                    >
                      <span className="text-slate-300">{item.asset_id}</span>
                      <span className="text-amber-400 font-bold">{item.alert_count} alerts</span>
                    </div>
                  ))
                ) : (
                  <p className="text-xs text-slate-500">No targeted assets reported.</p>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* INCIDENTS TAB */}
      {activeTab === 'incidents' && (
        <div className="space-y-6">
          <div className="bg-slate-900/40 border border-slate-800 rounded-xl overflow-hidden">
            <div className="p-4 border-b border-slate-800 flex justify-between items-center">
              <h3 className="text-sm font-semibold text-slate-200 uppercase tracking-wider">
                Correlated Security Incidents
              </h3>
              <span className="text-xs text-slate-400">Ranked by Mathematical Risk Score</span>
            </div>
            <div className="divide-y divide-slate-800/60">
              {(incidents.length > 0 ? incidents : (metrics?.top_incidents || [])).map((inc: SiemIncidentItem) => (
                <div
                  key={inc.incident_id}
                  className="p-4 hover:bg-slate-800/20 transition-colors flex items-center justify-between"
                >
                  <div className="space-y-1">
                    <div className="flex items-center space-x-2">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-semibold ${getSeverityBadge(inc.severity)}`}>
                        {inc.severity}
                      </span>
                      <span className="font-semibold text-sm text-slate-200">{inc.title}</span>
                    </div>
                    <p className="text-xs text-slate-400 font-mono">
                      ID: {inc.incident_id} • Status: <span className="text-emerald-400">{inc.status}</span>
                    </p>
                  </div>
                  <div className="flex items-center space-x-4">
                    <div className="text-right">
                      <span className="text-xs text-slate-500 uppercase font-mono block">Risk Score</span>
                      <span className="text-lg font-bold font-mono text-rose-400">{inc.risk_score}/100</span>
                    </div>
                    <button
                      onClick={() => inspectIncident(inc.incident_id)}
                      className="px-3 py-1.5 bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-400 border border-cyan-500/30 rounded-lg text-xs font-medium transition-colors"
                    >
                      Investigate
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* INCIDENT INVESTIGATION MODAL */}
          {selectedIncident && (
            <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
              <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-4xl w-full max-h-[85vh] overflow-y-auto p-6 space-y-6 shadow-2xl">
                <div className="flex items-start justify-between border-b border-slate-800 pb-4">
                  <div>
                    <div className="flex items-center space-x-2">
                      <span className={`px-2 py-0.5 rounded text-xs font-mono ${getSeverityBadge(selectedIncident.severity)}`}>
                        {selectedIncident.severity}
                      </span>
                      <h2 className="text-lg font-bold text-slate-100">{selectedIncident.title}</h2>
                    </div>
                    <p className="text-xs text-slate-400 font-mono mt-1">Incident ID: {selectedIncident.incident_id}</p>
                  </div>
                  <button
                    onClick={() => setSelectedIncident(null)}
                    className="text-slate-400 hover:text-slate-100 text-sm font-mono px-3 py-1 bg-slate-800 rounded-lg"
                  >
                    Close [ESC]
                  </button>
                </div>

                {/* Risk Explanation */}
                <div className="bg-slate-950 p-4 rounded-xl border border-slate-800">
                  <h4 className="text-xs uppercase font-semibold text-cyan-400 tracking-wider mb-2">
                    Explainable Risk Breakdown
                  </h4>
                  <p className="text-xs text-slate-300 font-mono">{selectedIncident.risk_explanation?.rationale}</p>
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-2 mt-3 pt-3 border-t border-slate-900 text-xs font-mono">
                    <div>
                      <span className="text-slate-500">Base Weight:</span>{' '}
                      <span className="text-slate-200">{selectedIncident.risk_explanation?.base_severity_weight}</span>
                    </div>
                    <div>
                      <span className="text-slate-500">Confidence:</span>{' '}
                      <span className="text-slate-200">{selectedIncident.risk_explanation?.confidence_factor}</span>
                    </div>
                    <div>
                      <span className="text-slate-500">Asset Factor:</span>{' '}
                      <span className="text-slate-200">{selectedIncident.risk_explanation?.asset_criticality_factor}</span>
                    </div>
                    <div>
                      <span className="text-slate-500">Correlation Bonus:</span>{' '}
                      <span className="text-emerald-400">+{selectedIncident.risk_explanation?.correlation_bonus}</span>
                    </div>
                  </div>
                </div>

                {/* Security Context Graph */}
                <div className="bg-slate-950 p-4 rounded-xl border border-slate-800">
                  <h4 className="text-xs uppercase font-semibold text-slate-300 tracking-wider mb-3">
                    Security Context Graph (Entity Linkages)
                  </h4>
                  <div className="space-y-2">
                    {selectedIncident.context_graph?.edges?.map((edge, idx) => (
                      <div key={idx} className="flex items-center space-x-2 text-xs font-mono bg-slate-900/60 p-2 rounded border border-slate-900">
                        <span className="text-cyan-400">{edge.source}</span>
                        <span className="text-amber-400 font-bold">──[{edge.relationship}]──►</span>
                        <span className="text-slate-200">{edge.target}</span>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Event Timeline */}
                <div className="bg-slate-950 p-4 rounded-xl border border-slate-800">
                  <h4 className="text-xs uppercase font-semibold text-slate-300 tracking-wider mb-3">
                    Chronological Event Timeline
                  </h4>
                  <div className="space-y-2">
                    {selectedIncident.timeline?.map((item, idx) => (
                      <div key={idx} className="flex items-start space-x-3 text-xs font-mono border-l-2 border-slate-800 pl-3 py-1">
                        <span className="text-slate-500">{item.timestamp?.slice(11, 19)}</span>
                        <span className={`px-1.5 py-0.2 rounded text-[10px] ${getSeverityBadge(item.severity)}`}>
                          {item.type}
                        </span>
                        <span className="text-slate-300">{item.summary}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* RULES TAB */}
      {activeTab === 'rules' && (
        <div className="bg-slate-900/40 border border-slate-800 rounded-xl overflow-hidden">
          <div className="p-4 border-b border-slate-800">
            <h3 className="text-sm font-semibold text-slate-200 uppercase tracking-wider">
              Threat Detection Rules Engine (Version 1.0.0)
            </h3>
          </div>
          <div className="divide-y divide-slate-800/60">
            {(rules.length > 0
              ? rules
              : [
                  { rule_id: 'RULE-001', name: 'Brute Force Authentication Attempt', category: 'AUTHENTICATION', severity: 'HIGH', mitre_attack_technique: 'T1110', enabled: true },
                  { rule_id: 'RULE-002', name: 'Suspicious Authentication Anomaly', category: 'AUTHENTICATION', severity: 'MEDIUM', mitre_attack_technique: 'T1078', enabled: true },
                  { rule_id: 'RULE-003', name: 'Privilege Escalation Detected', category: 'PRIVILEGE', severity: 'HIGH', mitre_attack_technique: 'T1098', enabled: true },
                  { rule_id: 'RULE-004', name: 'Endpoint File Integrity Violation', category: 'ENDPOINT_FIM', severity: 'HIGH', mitre_attack_technique: 'T1565.001', enabled: true },
                  { rule_id: 'RULE-005', name: 'Unusual Endpoint Activity Storm', category: 'ENDPOINT_FIM', severity: 'HIGH', mitre_attack_technique: 'T1485', enabled: true },
                  { rule_id: 'RULE-006', name: 'Compound Multi-Stage Threat Chain', category: 'CORRELATION', severity: 'CRITICAL', mitre_attack_technique: 'T1078.004', enabled: true },
                  { rule_id: 'RULE-007', name: 'Session Token Compromise Indicator', category: 'IDENTITY', severity: 'CRITICAL', mitre_attack_technique: 'T1539', enabled: true },
                ]
            ).map((rule: SiemRuleItem) => (
              <div key={rule.rule_id} className="p-4 flex items-center justify-between hover:bg-slate-800/20">
                <div className="space-y-1">
                  <div className="flex items-center space-x-2">
                    <span className="font-mono text-xs text-cyan-400 font-bold">{rule.rule_id}</span>
                    <span className="font-semibold text-sm text-slate-200">{rule.name}</span>
                    <span className={`px-2 py-0.5 rounded text-[10px] font-mono ${getSeverityBadge(rule.severity)}`}>
                      {rule.severity}
                    </span>
                  </div>
                  <p className="text-xs text-slate-400 font-mono">
                    Category: {rule.category} • MITRE ATT&CK: <span className="text-amber-400">{rule.mitre_attack_technique}</span>
                  </p>
                </div>
                <div className="flex items-center space-x-3">
                  <span className={`text-xs font-mono px-2 py-1 rounded ${rule.enabled ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30' : 'bg-slate-800 text-slate-500'}`}>
                    {rule.enabled ? 'ENABLED' : 'DISABLED'}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
