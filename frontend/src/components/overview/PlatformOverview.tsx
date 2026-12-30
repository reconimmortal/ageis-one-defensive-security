import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  ArrowRight,
  Cpu,
  Database,
  Eye,
  FileSearch,
  Lock,
  Network,
  Radar,
  RefreshCw,
  Server,
  ShieldCheck,
  Workflow,
} from 'lucide-react';
import { apiFetch } from '../../utils/apiClient';
import { AuthUser, GatewayHealthSummary, NavSectionId } from '../layout/SidebarShell';
import { AuthRequiredState } from '../common/StateBanner';

interface PlatformOverviewProps {
  user: AuthUser | null;
  gatewayHealth: GatewayHealthSummary;
  onNavigate: (section: NavSectionId) => void;
  onOpenLogin: () => void;
}

type ProbeState = 'unknown' | 'connected' | 'unauthorized' | 'error';

interface ModuleSummaryMetrics {
  networkAssets: number | null;
  activeAdapters: number | null;
  siemAlerts: number | null;
  siemOpenIncidents: number | null;
  endpointsTotal: number | null;
  deceptionDecoys: number | null;
  orchestrationPlaybooks: number | null;
  orchestrationPendingApprovals: number | null;
  auditEntries: number | null;
  probeStates: {
    network: ProbeState;
    siem: ProbeState;
    endpoints: ProbeState;
    deception: ProbeState;
    orchestration: ProbeState;
    audit: ProbeState;
    intel: ProbeState;
  };
}

const DEFAULT_PROBE_STATES: ModuleSummaryMetrics['probeStates'] = {
  network: 'unknown',
  siem: 'unknown',
  endpoints: 'unknown',
  deception: 'unknown',
  orchestration: 'unknown',
  audit: 'unknown',
  intel: 'unknown',
};

function classifyResponse(res: Response | null): ProbeState {
  if (!res) return 'error';
  if (res.status === 401 || res.status === 403) return 'unauthorized';
  if (res.ok) return 'connected';
  return 'error';
}

export const PlatformOverview: React.FC<PlatformOverviewProps> = ({
  user,
  gatewayHealth,
  onNavigate,
  onOpenLogin,
}) => {
  const [metrics, setMetrics] = useState<ModuleSummaryMetrics>({
    networkAssets: null,
    activeAdapters: null,
    siemAlerts: null,
    siemOpenIncidents: null,
    endpointsTotal: null,
    deceptionDecoys: null,
    orchestrationPlaybooks: null,
    orchestrationPendingApprovals: null,
    auditEntries: null,
    probeStates: DEFAULT_PROBE_STATES,
  });
  const [loading, setLoading] = useState(false);

  const fetchMetrics = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    try {
      const results = await Promise.allSettled([
        apiFetch('/api/v1/network/dashboard/overview?window=24h'),
        apiFetch('/api/v1/siem/dashboard'),
        apiFetch('/api/v1/endpoints'),
        apiFetch('/api/v1/deception/overview'),
        apiFetch('/api/v1/orchestration/dashboard/summary'),
        apiFetch('/api/v1/admin/audit-logs'),
        apiFetch('/api/v1/threat-intel/sources'),
      ]);

      const unwrap = (r: PromiseSettledResult<Response>) =>
        r.status === 'fulfilled' ? r.value : null;

      const [netRes, siemRes, epRes, decRes, orchRes, auditRes, intelRes] =
        results.map(unwrap);

      const next: ModuleSummaryMetrics = {
        networkAssets: null,
        activeAdapters: null,
        siemAlerts: null,
        siemOpenIncidents: null,
        endpointsTotal: null,
        deceptionDecoys: null,
        orchestrationPlaybooks: null,
        orchestrationPendingApprovals: null,
        auditEntries: null,
        probeStates: {
          network: classifyResponse(netRes),
          siem: classifyResponse(siemRes),
          endpoints: classifyResponse(epRes),
          deception: classifyResponse(decRes),
          orchestration: classifyResponse(orchRes),
          audit: classifyResponse(auditRes),
          intel: classifyResponse(intelRes),
        },
      };

      if (netRes?.ok) {
        const d = await netRes.json();
        next.networkAssets = d.total_assets ?? 0;
        next.activeAdapters = d.active_adapters ?? 0;
      }
      if (siemRes?.ok) {
        const d = await siemRes.json();
        next.siemAlerts = d.total_alerts ?? 0;
        next.siemOpenIncidents = d.open_incidents ?? 0;
      }
      if (epRes?.ok) {
        const d = await epRes.json();
        next.endpointsTotal = d.total ?? 0;
      }
      if (decRes?.ok) {
        const d = await decRes.json();
        next.deceptionDecoys = d.active_decoys ?? 0;
      }
      if (orchRes?.ok) {
        const d = await orchRes.json();
        next.orchestrationPlaybooks = d.playbooks_count ?? d.total_playbooks ?? 0;
        next.orchestrationPendingApprovals = d.pending_approvals_count ?? d.pending_approvals ?? 0;
      }
      if (auditRes?.ok) {
        const d = await auditRes.json();
        next.auditEntries = d.total_entries ?? 0;
      }

      setMetrics(next);
    } finally {
      setLoading(false);
    }
  }, [user]);

  useEffect(() => {
    if (user) {
      fetchMetrics();
    } else {
      setMetrics((prev) => ({ ...prev, probeStates: DEFAULT_PROBE_STATES }));
    }
  }, [user, fetchMetrics]);

  const getRuntimeStatus = (
    probe: ProbeState,
    storageNote: string
  ): { label: string; tone: 'emerald' | 'amber' | 'rose' | 'slate'; note: string } => {
    if (!gatewayHealth.reachable) {
      return { label: 'Unreachable', tone: 'rose', note: 'Backend gateway not reachable' };
    }
    if (!user) {
      return { label: 'Auth Required', tone: 'amber', note: `Sign in required • ${storageNote}` };
    }
    if (probe === 'connected') {
      return { label: 'Connected', tone: 'emerald', note: storageNote };
    }
    if (probe === 'unauthorized') {
      return { label: 'Restricted', tone: 'amber', note: 'Insufficient RBAC permission or expired token' };
    }
    if (probe === 'error') {
      return { label: 'Unavailable', tone: 'rose', note: 'API check failed' };
    }
    return { label: 'Checking', tone: 'slate', note: storageNote };
  };

  const moduleDirectory: Array<{
    id: NavSectionId;
    name: string;
    domain: string;
    status: { label: string; tone: 'emerald' | 'amber' | 'rose' | 'slate'; note: string };
    icon: React.ReactNode;
  }> = [
    {
      id: 'core',
      name: 'Core Platform & Health',
      domain: 'Phase 3',
      status: gatewayHealth.reachable
        ? {
            label: gatewayHealth.status === 'healthy' ? 'Healthy' : 'Degraded',
            tone: gatewayHealth.status === 'healthy' ? 'emerald' : 'amber',
            note: `Live /api/v1/health • DB: ${gatewayHealth.database}`,
          }
        : { label: 'Unreachable', tone: 'rose', note: 'Gateway health probe failed' },
      icon: <Server className="w-4 h-4 text-slate-300" />,
    },
    {
      id: 'network',
      name: 'Network Security & NDR',
      domain: 'DOM-B • Phase 8',
      status: getRuntimeStatus(
        metrics.probeStates.network,
        'In-memory store; live adapters required for real flow telemetry'
      ),
      icon: <Network className="w-4 h-4 text-cyan-400" />,
    },
    {
      id: 'siem',
      name: 'SIEM & Threat Engine',
      domain: 'DOM-H • Phase 6',
      status: getRuntimeStatus(
        metrics.probeStates.siem,
        'In-memory store; event normalization and rule engine'
      ),
      icon: <Activity className="w-4 h-4 text-cyan-400" />,
    },
    {
      id: 'endpoints',
      name: 'Endpoint & FIM',
      domain: 'DOM-A • Phase 5',
      status: getRuntimeStatus(
        metrics.probeStates.endpoints,
        'In-memory store; sensor inventory & FIM events'
      ),
      icon: <Cpu className="w-4 h-4 text-cyan-400" />,
    },
    {
      id: 'intel',
      name: 'Threat Intel & Graph',
      domain: 'DOM-H • Phase 7',
      status: getRuntimeStatus(
        metrics.probeStates.intel,
        'In-memory store; IoC feeds, graph paths & HITL queue'
      ),
      icon: <Radar className="w-4 h-4 text-cyan-400" />,
    },
    {
      id: 'deception',
      name: 'Deception & Honeypots',
      domain: 'Phase 8.7',
      status: getRuntimeStatus(
        metrics.probeStates.deception,
        'In-memory store; decoys, honeytokens & RULE-015 alerts'
      ),
      icon: <Eye className="w-4 h-4 text-cyan-400" />,
    },
    {
      id: 'orchestration',
      name: 'Automation & Playbooks',
      domain: 'DOM-H • Phase 9',
      status: getRuntimeStatus(
        metrics.probeStates.orchestration,
        'Dry-run playbooks, SoD approval gates & evidence'
      ),
      icon: <Workflow className="w-4 h-4 text-cyan-400" />,
    },
    {
      id: 'audit',
      name: 'Audit Logs & IAM',
      domain: 'DOM-C • Phase 4 & 10.1B',
      status: getRuntimeStatus(
        metrics.probeStates.audit,
        'SQLite IAM persistence • in-memory HMAC audit ledger'
      ),
      icon: <FileSearch className="w-4 h-4 text-cyan-400" />,
    },
  ];

  const toneBadgeClasses = {
    emerald: 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30',
    amber: 'bg-amber-500/10 text-amber-300 border-amber-500/30',
    rose: 'bg-rose-500/10 text-rose-300 border-rose-500/30',
    slate: 'bg-slate-800 text-slate-300 border-slate-700',
  };

  return (
    <div className="space-y-6">
      {/* Platform Infrastructure Status Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-400">
            <span>API Gateway</span>
            <Server className="w-4 h-4 text-slate-400" />
          </div>
          <div className="mt-2.5 text-xl font-semibold font-mono text-slate-100">
            {gatewayHealth.reachable ? gatewayHealth.status.toUpperCase() : 'UNREACHABLE'}
          </div>
          <p className="mt-1.5 text-xs text-slate-400">
            Version: <span className="font-mono text-slate-300">{gatewayHealth.version || 'Unavailable'}</span>
          </p>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-400">
            <span>Database Readiness</span>
            <Database className="w-4 h-4 text-slate-400" />
          </div>
          <div className="mt-2.5 text-xl font-semibold font-mono text-slate-100">
            {gatewayHealth.database.toUpperCase()}
          </div>
          <p className="mt-1.5 text-xs text-slate-400">
            Source: <span className="font-mono text-slate-300">/healthz/readiness</span>
          </p>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-400">
            <span>Operator Session</span>
            <Lock className="w-4 h-4 text-slate-400" />
          </div>
          <div className="mt-2.5 text-xl font-semibold font-mono text-slate-100 truncate">
            {user ? 'AUTHENTICATED' : 'UNAUTHENTICATED'}
          </div>
          <p className="mt-1.5 text-xs text-slate-400 truncate">
            {user ? `${user.email} (${user.tenant_id})` : 'Sign in required for protected modules'}
          </p>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-400">
            <span>Defensive Safety Gate</span>
            <ShieldCheck className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="mt-2.5 text-xl font-semibold font-mono text-cyan-400">
            HITL ENFORCED
          </div>
          <p className="mt-1.5 text-xs text-slate-400">
            Human approval required for state changes
          </p>
        </div>
      </div>

      {/* Live Cross-Module Telemetry (Auth-Gated) */}
      {!user ? (
        <AuthRequiredState
          moduleName="Live Cross-Module Telemetry"
          onSignIn={onOpenLogin}
        />
      ) : (
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                Live Tenant Telemetry Snapshot
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Queried from authenticated backend APIs for tenant{' '}
                <span className="font-mono text-slate-300">{user.tenant_id}</span>
              </p>
            </div>
            <button
              onClick={fetchMetrics}
              disabled={loading}
              className="flex items-center space-x-1.5 px-3 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200 transition-colors"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </button>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
            <div className="bg-slate-950 border border-slate-800 rounded-md p-3.5">
              <div className="text-xs text-slate-400">Network Assets</div>
              <div className="mt-1.5 text-lg font-semibold font-mono text-slate-100">
                {metrics.networkAssets ?? 'Unavailable'}
              </div>
              <div className="text-xs text-slate-500 mt-0.5">
                {metrics.activeAdapters !== null ? `${metrics.activeAdapters} active taps` : 'No data'}
              </div>
            </div>

            <div className="bg-slate-950 border border-slate-800 rounded-md p-3.5">
              <div className="text-xs text-slate-400">SIEM Alerts</div>
              <div className="mt-1.5 text-lg font-semibold font-mono text-slate-100">
                {metrics.siemAlerts ?? 'Unavailable'}
              </div>
              <div className="text-xs text-slate-500 mt-0.5">
                {metrics.siemOpenIncidents !== null ? `${metrics.siemOpenIncidents} open incidents` : 'No data'}
              </div>
            </div>

            <div className="bg-slate-950 border border-slate-800 rounded-md p-3.5">
              <div className="text-xs text-slate-400">Endpoints</div>
              <div className="mt-1.5 text-lg font-semibold font-mono text-slate-100">
                {metrics.endpointsTotal ?? 'Unavailable'}
              </div>
              <div className="text-xs text-slate-500 mt-0.5">Registered sensors</div>
            </div>

            <div className="bg-slate-950 border border-slate-800 rounded-md p-3.5">
              <div className="text-xs text-slate-400">Active Decoys</div>
              <div className="mt-1.5 text-lg font-semibold font-mono text-slate-100">
                {metrics.deceptionDecoys ?? 'Unavailable'}
              </div>
              <div className="text-xs text-slate-500 mt-0.5">Deception layer</div>
            </div>

            <div className="bg-slate-950 border border-slate-800 rounded-md p-3.5">
              <div className="text-xs text-slate-400">Playbooks</div>
              <div className="mt-1.5 text-lg font-semibold font-mono text-slate-100">
                {metrics.orchestrationPlaybooks ?? 'Unavailable'}
              </div>
              <div className="text-xs text-slate-500 mt-0.5">
                {metrics.orchestrationPendingApprovals !== null
                  ? `${metrics.orchestrationPendingApprovals} pending approvals`
                  : 'No data'}
              </div>
            </div>

            <div className="bg-slate-950 border border-slate-800 rounded-md p-3.5">
              <div className="text-xs text-slate-400">Audit Ledger</div>
              <div className="mt-1.5 text-lg font-semibold font-mono text-slate-100">
                {metrics.auditEntries ?? 'Unavailable'}
              </div>
              <div className="text-xs text-slate-500 mt-0.5">Signed events</div>
            </div>
          </div>
        </div>
      )}

      {/* Implemented Modules Directory */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              Platform Modules & Runtime Connectivity
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Module status reflects verified runtime gateway health and authenticated API availability
            </p>
          </div>
          <button
            onClick={() => onNavigate('roadmap')}
            className="text-xs font-medium text-cyan-400 hover:text-cyan-300 flex items-center space-x-1 shrink-0"
          >
            <span>View Planned Domains</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 divide-y md:divide-y-0 md:gap-px bg-slate-800">
          {moduleDirectory.map((mod) => (
            <button
              key={mod.id}
              onClick={() => onNavigate(mod.id)}
              className="bg-slate-950 hover:bg-slate-900 p-4 text-left flex items-start justify-between gap-4 transition-colors"
            >
              <div className="flex items-start space-x-3">
                <div className="w-8 h-8 rounded-md bg-slate-900 border border-slate-800 flex items-center justify-center shrink-0 mt-0.5">
                  {mod.icon}
                </div>
                <div>
                  <div className="text-sm font-semibold text-slate-100">{mod.name}</div>
                  <div className="text-xs font-mono text-slate-500 mt-0.5">{mod.domain}</div>
                  <p className="text-xs text-slate-400 mt-1 leading-relaxed">{mod.status.note}</p>
                </div>
              </div>
              <span
                className={`px-2 py-0.5 rounded text-xs font-mono font-medium shrink-0 border ${toneBadgeClasses[mod.status.tone]}`}
              >
                {mod.status.label}
              </span>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
};
