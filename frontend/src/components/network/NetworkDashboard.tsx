import { useState, useEffect, useCallback } from 'react';
import { apiFetch } from '../../utils/apiClient';
import {
  NetworkDashboardOverview,
  NetworkThreatMonitoring,
  NetworkInvestigation,
  NetworkHealthResponse,
  NetworkAssetRecord,
} from './types';
import { NetworkOverviewTab } from './NetworkOverviewTab';
import { NetworkThreatsTab } from './NetworkThreatsTab';
import { NetworkInvestigationTab } from './NetworkInvestigationTab';
import { NetworkHealthTab } from './NetworkHealthTab';
import { ReportExportModal } from './ReportExportModal';
import {
  Shield,
  Activity,
  Search,
  Wifi,
  FileText,
  RefreshCw,
  Clock,
} from 'lucide-react';
import {
  AuthRequiredState,
  DemoModeBanner,
  ErrorState,
  LoadingState,
} from '../common/StateBanner';

export default function NetworkDashboard({ onOpenLogin }: { onOpenLogin?: () => void }) {
  const [activeTab, setActiveTab] = useState<'overview' | 'threats' | 'investigation' | 'health'>('overview');
  const [windowFilter, setWindowFilter] = useState<'24h' | '7d' | '30d'>('24h');
  const [isExportModalOpen, setIsExportModalOpen] = useState(false);

  const [overview, setOverview] = useState<NetworkDashboardOverview | null>(null);
  const [threats, setThreats] = useState<NetworkThreatMonitoring | null>(null);
  const [health, setHealth] = useState<NetworkHealthResponse | null>(null);
  const [assets, setAssets] = useState<NetworkAssetRecord[]>([]);
  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);
  const [investigation, setInvestigation] = useState<NetworkInvestigation | null>(null);

  const [loading, setLoading] = useState(true);
  const [authRequired, setAuthRequired] = useState(false);
  const [demoMode, setDemoMode] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadDemoData = useCallback(() => {
    setOverview(getMockOverview(windowFilter));
    setThreats(getMockThreats());
    setHealth(getMockHealth());
    const mockAssets = getMockAssets();
    setAssets(mockAssets);
    if (mockAssets.length > 0 && !selectedAssetId) {
      setSelectedAssetId(mockAssets[0].asset_id);
      setInvestigation(getMockInvestigation(mockAssets[0].asset_id));
    }
    setLoading(false);
  }, [windowFilter, selectedAssetId]);

  const fetchInvestigation = useCallback(async (assetId: string) => {
    setSelectedAssetId(assetId);
    if (demoMode) {
      setInvestigation(getMockInvestigation(assetId));
      return;
    }
    try {
      const res = await apiFetch(`/api/v1/network/dashboard/investigation/${assetId}`);
      if (res.ok) {
        setInvestigation(await res.json());
      } else {
        setInvestigation(null);
      }
    } catch {
      setInvestigation(null);
    }
  }, [demoMode]);

  const fetchAllData = useCallback(async () => {
    if (demoMode) {
      loadDemoData();
      return;
    }

    setLoading(true);
    setAuthRequired(false);
    setError(null);
    try {
      const ovRes = await apiFetch(`/api/v1/network/dashboard/overview?window=${windowFilter}`);
      if (ovRes.status === 401) {
        setAuthRequired(true);
        return;
      }
      if (!ovRes.ok) {
        const d = await ovRes.json().catch(() => ({}));
        throw new Error(d.detail || `Network overview API returned HTTP ${ovRes.status}`);
      }
      setOverview(await ovRes.json());

      const [thRes, hlRes, asRes] = await Promise.all([
        apiFetch('/api/v1/network/dashboard/threats?limit=50'),
        apiFetch('/api/v1/network/dashboard/health'),
        apiFetch('/api/v1/network/assets'),
      ]);

      if (thRes.ok) setThreats(await thRes.json());
      if (hlRes.ok) setHealth(await hlRes.json());
      if (asRes.ok) {
        const asData = await asRes.json();
        const list = asData.items || asData.assets || [];
        setAssets(list);
        if (list.length > 0 && !selectedAssetId) {
          setSelectedAssetId(list[0].asset_id);
          fetchInvestigation(list[0].asset_id);
        }
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Unable to load Network & NDR telemetry from backend.');
    } finally {
      setLoading(false);
    }
  }, [windowFilter, demoMode, selectedAssetId, loadDemoData, fetchInvestigation]);

  useEffect(() => {
    fetchAllData();
  }, [fetchAllData]);

  const handleAuthorizeAsset = async (assetId: string, note?: string) => {
    const res = await apiFetch(`/api/v1/network/assets/${assetId}/authorize`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ note }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || 'Authorization failed.');
    }
    // Refresh asset
    await fetchInvestigation(assetId);
    await fetchAllData();
  };

  const handleFlagUnauthorized = async (assetId: string, reason: string) => {
    const res = await apiFetch(`/api/v1/network/assets/${assetId}/flag-unauthorized`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || 'Flagging failed.');
    }
    // Refresh asset
    await fetchInvestigation(assetId);
    await fetchAllData();
  };

  const handleDrilldownFromThreat = (ip: string) => {
    const match = assets.find((a) => a.ip_address === ip);
    if (match) {
      fetchInvestigation(match.asset_id);
      setActiveTab('investigation');
    } else {
      setActiveTab('investigation');
    }
  };

  if (loading && !overview) {
    return <LoadingState label="Aggregating passive NDR telemetry..." />;
  }

  if (authRequired && !demoMode) {
    return (
      <AuthRequiredState
        moduleName="Network Security & Passive NDR"
        onSignIn={() => onOpenLogin?.()}
        onEnableDemo={() => setDemoMode(true)}
      />
    );
  }

  if (error && !demoMode) {
    return <ErrorState message={error} onRetry={fetchAllData} />;
  }

  return (
    <div className="space-y-6">
      {demoMode && (
        <DemoModeBanner
          onExitDemo={() => {
            setDemoMode(false);
            setOverview(null);
            setThreats(null);
            setHealth(null);
            setAssets([]);
            setInvestigation(null);
          }}
          onSignIn={() => onOpenLogin?.()}
        />
      )}
      {/* Module Sub-Header & Actions Bar */}
      <div className="flex flex-col lg:flex-row items-start lg:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        {/* Navigation Tabs */}
        <div className="flex flex-wrap items-center gap-1 bg-slate-950 p-1 rounded-xl border border-slate-800 max-w-full">
          <button
            onClick={() => setActiveTab('overview')}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold font-mono transition-colors flex items-center space-x-1.5 ${
              activeTab === 'overview'
                ? 'bg-cyan-500 text-slate-950 shadow-sm'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Activity className="w-3.5 h-3.5" />
            <span>Overview</span>
          </button>
          <button
            onClick={() => setActiveTab('threats')}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold font-mono transition-colors flex items-center space-x-1.5 ${
              activeTab === 'threats'
                ? 'bg-cyan-500 text-slate-950 shadow-sm'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Shield className="w-3.5 h-3.5" />
            <span>Threat Monitoring</span>
          </button>
          <button
            onClick={() => setActiveTab('investigation')}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold font-mono transition-colors flex items-center space-x-1.5 ${
              activeTab === 'investigation'
                ? 'bg-cyan-500 text-slate-950 shadow-sm'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Search className="w-3.5 h-3.5" />
            <span>Investigation</span>
          </button>
          <button
            onClick={() => setActiveTab('health')}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold font-mono transition-colors flex items-center space-x-1.5 ${
              activeTab === 'health'
                ? 'bg-cyan-500 text-slate-950 shadow-sm'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Wifi className="w-3.5 h-3.5" />
            <span>Pipeline Health</span>
          </button>
        </div>

        {/* Global Toolbar Controls */}
        <div className="flex flex-wrap items-center gap-2.5">
          {/* Time Window Selector */}
          <div className="flex items-center space-x-1 bg-slate-950 px-2 py-1 rounded-lg border border-slate-800 text-xs font-mono text-slate-400">
            <Clock className="w-3 h-3 text-slate-500 mr-1" />
            {(['24h', '7d', '30d'] as const).map((w) => (
              <button
                key={w}
                onClick={() => setWindowFilter(w)}
                className={`px-2 py-0.5 rounded text-[11px] ${
                  windowFilter === w
                    ? 'bg-slate-800 text-cyan-400 font-bold'
                    : 'hover:text-slate-200'
                }`}
              >
                {w}
              </button>
            ))}
          </div>

          {/* Export Report Modal Trigger */}
          <button
            onClick={() => setIsExportModalOpen(true)}
            className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-semibold text-slate-200 transition-colors flex items-center space-x-1.5"
          >
            <FileText className="w-3.5 h-3.5 text-cyan-400" />
            <span>Export Report</span>
          </button>

          {/* Refresh Action */}
          <button
            onClick={fetchAllData}
            title="Refresh NDR Metrics"
            className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 hover:text-slate-100 transition-colors"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
          </button>
        </div>
      </div>

      {/* Main Tab Panels */}
      {activeTab === 'overview' && overview && (
        <NetworkOverviewTab overview={overview} onSelectTab={setActiveTab} />
      )}

      {activeTab === 'threats' && threats && (
        <NetworkThreatsTab threats={threats} onDrilldownAsset={handleDrilldownFromThreat} />
      )}

      {activeTab === 'investigation' && (
        <NetworkInvestigationTab
          investigation={investigation}
          assets={assets}
          onSelectAsset={fetchInvestigation}
          onAuthorizeAsset={handleAuthorizeAsset}
          onFlagUnauthorized={handleFlagUnauthorized}
        />
      )}

      {activeTab === 'health' && health && <NetworkHealthTab health={health} />}

      {/* Report Export Dialog */}
      <ReportExportModal
        isOpen={isExportModalOpen}
        onClose={() => setIsExportModalOpen(false)}
      />
    </div>
  );
}

// ==============================================================================
// Fallback Mock Telemetry Generators for Zero-Setup Preview
// ==============================================================================

function getMockOverview(window: string): NetworkDashboardOverview {
  return {
    tenant_id: 'system',
    window,
    total_assets: 142,
    authorized_assets: 128,
    unauthorized_flagged_assets: 14,
    discovered_assets: 48,
    active_adapters: 6,
    total_flow_count: 24180,
    total_bytes_inbound: 184500000,
    total_bytes_outbound: 342100000,
    total_bytes_internal: 84200000,
    protocol_distribution: {
      TLS: 342000000,
      HTTP: 98000000,
      DNS: 54000000,
      SSH: 32000000,
      SMB: 24000000,
      OTHER: 14000000,
    },
    telemetry_health: {
      status: 'CHECKING',
      coverage_pct: 0,
      monitored_adapters: 0,
      dropped_backpressure_events: 0,
      memory_utilization_mb: 0,
    },
    time_series: Array.from({ length: 24 }).map((_, i) => ({
      timestamp: `${String(i).padStart(2, '0')}:00`,
      inbound_bytes: Math.floor(600000 + Math.sin(i) * 200000),
      outbound_bytes: Math.floor(1200000 + Math.cos(i) * 350000),
      internal_bytes: Math.floor(300000 + Math.sin(i / 2) * 100000),
      flow_count: Math.floor(800 + Math.sin(i) * 150),
    })),
    generated_at: new Date().toISOString(),
  };
}

function getMockThreats(): NetworkThreatMonitoring {
  return {
    tenant_id: 'system',
    total_network_alerts: 5,
    severity_breakdown: {
      CRITICAL: 1,
      HIGH: 2,
      MEDIUM: 2,
      LOW: 0,
      INFORMATIONAL: 0,
    },
    rule_detections: [
      {
        alert_id: 'alt-net-001',
        rule_id: 'RULE-011',
        title: 'DNS Tunneling & High-Entropy Exfiltration',
        severity: 'CRITICAL',
        confidence: 0.92,
        timestamp: new Date().toISOString(),
        src_ip: '192.168.1.105',
        dst_ip: '8.8.8.8',
        description: 'Anomalous high-entropy base64 subdomain queries exceeding 52 characters.',
        technique_id: 'T1071.004',
      },
      {
        alert_id: 'alt-net-002',
        rule_id: 'RULE-010',
        title: 'Port Scan & Reconnaissance Sweep',
        severity: 'HIGH',
        confidence: 0.85,
        timestamp: new Date(Date.now() - 15 * 60000).toISOString(),
        src_ip: '192.168.1.42',
        dst_ip: '192.168.1.1',
        description: 'Horizontal port scan traversing 12 ports in 3 seconds.',
        technique_id: 'T1046',
      },
      {
        alert_id: 'alt-net-003',
        rule_id: 'RULE-013',
        title: 'Suspected Lateral Movement / SMB Reconnaissance',
        severity: 'HIGH',
        confidence: 0.88,
        timestamp: new Date(Date.now() - 60 * 60000).toISOString(),
        src_ip: '192.168.1.88',
        dst_ip: '192.168.1.10',
        description: 'East-west administrative SMB session negotiation on port 445.',
        technique_id: 'T1021.002',
      },
    ],
    top_suspicious_sources: [
      { ip: '192.168.1.105', alert_count: 3, risk_score: 92.0 },
      { ip: '192.168.1.42', alert_count: 2, risk_score: 75.0 },
    ],
    top_suspicious_destinations: [
      { ip: '8.8.8.8', alert_count: 3, risk_score: 65.0 },
      { ip: '192.168.1.1', alert_count: 2, risk_score: 60.0 },
    ],
    threat_intel_matches: [],
    dns_security_events: [
      {
        query: 'exfil.v1.subdomain.tunnel-attacker.com',
        resolved_ip: '185.220.101.5',
        src_ip: '192.168.1.105',
        timestamp: new Date().toISOString(),
        response_code: 'NOERROR',
      },
    ],
    correlated_network_incidents: [],
    generated_at: new Date().toISOString(),
  };
}

function getMockAssets(): NetworkAssetRecord[] {
  return [
    {
      asset_id: 'asset-net-001',
      tenant_id: 'system',
      ip_address: '192.168.1.105',
      mac_address: '00:1A:2B:3C:4D:5E',
      hostname: 'sec-dev-workstation-01',
      asset_type: 'WORKSTATION',
      os_fingerprint: 'Windows 11 Enterprise (Passive Heuristic)',
      confidence_device: 1.0,
      confidence_os: 0.75,
      confidence_service: 0.85,
      lifecycle_status: 'FLAGGED_UNAUTHORIZED',
      is_authorized: false,
      open_ports: [135, 445, 3389],
      metadata: {},
    },
    {
      asset_id: 'asset-net-002',
      tenant_id: 'system',
      ip_address: '192.168.1.1',
      mac_address: 'CC:46:D6:11:22:33',
      hostname: 'core-edge-gateway-01',
      asset_type: 'GATEWAY',
      os_fingerprint: 'Linux 6.1 (pfSense / FreeBSDRouter)',
      confidence_device: 1.0,
      confidence_os: 0.70,
      confidence_service: 0.90,
      lifecycle_status: 'AUTHORIZED',
      is_authorized: true,
      open_ports: [53, 80, 443],
      metadata: {},
    },
    {
      asset_id: 'asset-net-003',
      tenant_id: 'system',
      ip_address: '192.168.1.10',
      mac_address: '70:85:C2:55:66:77',
      hostname: 'internal-dc-primary',
      asset_type: 'SERVER',
      os_fingerprint: 'Windows Server 2022',
      confidence_device: 1.0,
      confidence_os: 0.75,
      confidence_service: 0.95,
      lifecycle_status: 'AUTHORIZED',
      is_authorized: true,
      open_ports: [53, 88, 135, 389, 445, 636],
      metadata: {},
    },
  ];
}

function getMockInvestigation(assetId: string): NetworkInvestigation {
  const assets = getMockAssets();
  const asset = assets.find((a) => a.asset_id === assetId) || assets[0];

  return {
    tenant_id: 'system',
    asset,
    observed_flows: [
      {
        flow_id: 'flow-001',
        src_ip: asset.ip_address,
        dst_ip: '8.8.8.8',
        src_port: 54312,
        dst_port: 53,
        protocol: 'UDP',
        app_protocol: 'DNS',
        bytes_sent: 248,
        bytes_received: 512,
        direction: 'OUTBOUND',
        timestamp: new Date().toISOString(),
      },
      {
        flow_id: 'flow-002',
        src_ip: asset.ip_address,
        dst_ip: '104.244.42.1',
        src_port: 54314,
        dst_port: 443,
        protocol: 'TCP',
        app_protocol: 'TLS',
        bytes_sent: 4210,
        bytes_received: 18450,
        direction: 'OUTBOUND',
        timestamp: new Date().toISOString(),
      },
    ],
    dns_correlations: [
      {
        query: 'api.threat-intelligence-cloud.net',
        resolved_ip: '104.244.42.1',
        src_ip: asset.ip_address,
        timestamp: new Date().toISOString(),
        response_code: 'NOERROR',
      },
    ],
    ioc_matches: [],
    incident_timelines: [],
    ai_summary: {
      hypothesis_badge: 'AI HYPOTHESIS - REQUIRES VERIFICATION',
      summary: `Asset ${asset.ip_address} (${asset.hostname || 'Unresolved'}) demonstrates outbound DNS queries with high frequency. Device confidence is verified at ${Math.round(asset.confidence_device * 100)}%. OS confidence is held at ${Math.round(asset.confidence_os * 100)}% pending endpoint sensor corroboration.`,
      recommended_actions: [
        'Inspect outbound DNS query frequency for non-standard TTLs.',
        'Verify host certificate bindings on port 443.',
      ],
      confidence_assessment: 'MEDIUM',
    },
    analyst_notes: [],
    generated_at: new Date().toISOString(),
  };
}

function getMockHealth(): NetworkHealthResponse {
  return {
    tenant_id: 'system',
    health_status: 'HEALTHY',
    active_adapters_count: 6,
    adapters: [
      {
        adapter_id: 'ad-suricata-01',
        adapter_name: 'Perimeter Suricata Tap #1',
        adapter_type: 'SURICATA_EVE',
        telemetry_scope: 'TELEMETRY_NETWORK_WIDE',
        is_active: true,
        last_heartbeat: new Date().toISOString(),
        status: 'ONLINE',
        queue_depth: 142,
        queue_bytes: 84200,
      },
      {
        adapter_id: 'ad-zeek-core',
        adapter_name: 'Core Switch Zeek Bro Monitor',
        adapter_type: 'ZEEK_LOG',
        telemetry_scope: 'TELEMETRY_NETWORK_WIDE',
        is_active: true,
        last_heartbeat: new Date().toISOString(),
        status: 'ONLINE',
        queue_depth: 310,
        queue_bytes: 184000,
      },
      {
        adapter_id: 'ad-netflow-gw',
        adapter_name: 'Border Router NetFlow v9',
        adapter_type: 'NETFLOW_IPFIX',
        telemetry_scope: 'TELEMETRY_LOCAL',
        is_active: true,
        last_heartbeat: new Date().toISOString(),
        status: 'ONLINE',
        queue_depth: 54,
        queue_bytes: 32000,
      },
    ],
    total_ingested_events: 184200,
    total_ingested_bytes: 642000000,
    current_eps: 742.5,
    current_mbps: 11.2,
    queue_utilization_pct: 12.4,
    dropped_backpressure_events: 0,
    rejected_spoof_attempts: 0,
    processing_latency_ms: 1.25,
    generated_at: new Date().toISOString(),
  };
}
