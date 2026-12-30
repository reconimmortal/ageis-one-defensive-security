import { useCallback, useEffect, useState } from 'react';
import {
  apiFetch,
  getAccessToken,
  hasBrowserSessionHint,
  notifyAuthLogout,
  refreshSession,
  subscribeAuthEvents,
} from './utils/apiClient';
import { DEMO_SYNTHETIC_USER, isLocalDemoModeEnabled } from './utils/demoMode';
import {
  AuthUser,
  GatewayHealthSummary,
  NavSectionId,
  SidebarShell,
} from './components/layout/SidebarShell';
import { LoginModal } from './components/auth/LoginModal';
import { PlatformOverview } from './components/overview/PlatformOverview';
import NetworkDashboard from './components/network/NetworkDashboard';
import SiemDashboard from './components/SiemDashboard';
import OrchestrationDashboard from './components/orchestration/OrchestrationDashboard';
import { EndpointDashboard } from './components/endpoints/EndpointDashboard';
import { DeceptionDashboard } from './components/deception/DeceptionDashboard';
import { AppSecurityDashboard } from './components/app_security/AppSecurityDashboard';
import { DataSecurityDashboard } from './components/data_security/DataSecurityDashboard';
import { CloudSecurityDashboard } from './components/cloud_security/CloudSecurityDashboard';
import { AiSecurityDashboard } from './components/ai_security/AiSecurityDashboard';
import { ZeroTrustDashboard } from './components/zero_trust/ZeroTrustDashboard';
import { EmailSecurityDashboard } from './components/email_security/EmailSecurityDashboard';
import { IotSecurityDashboard } from './components/iot_security/IotSecurityDashboard';
import { ComplianceDashboard } from './components/compliance/ComplianceDashboard';
import { FleetDashboard } from './components/fleet/FleetDashboard';
import { BackupInventoryDashboard } from './components/backup/BackupInventoryDashboard';
import { SocLabDashboard } from './components/soc_lab/SocLabDashboard';
import { PhishingLabDashboard } from './components/phishing_lab/PhishingLabDashboard';
import { IrLabDashboard } from './components/ir_lab/IrLabDashboard';
import { MobileSecurityDashboard } from './components/mobile_security/MobileSecurityDashboard';
import { ThreatIntelDashboard } from './components/intel/ThreatIntelDashboard';
import { AuditGovernanceDashboard } from './components/admin/AuditGovernanceDashboard';
import { PlannedDomainsView } from './components/roadmap/PlannedDomainsView';

interface HealthData {
  platform: string;
  status: string;
  uptime_seconds: number;
  version: string;
  components: Record<string, string>;
}

export default function App() {
  const [activeSection, setActiveSection] = useState<NavSectionId>('overview');
  const [loginOpen, setLoginOpen] = useState(false);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [authChecking, setAuthChecking] = useState<boolean>(
    () => !isLocalDemoModeEnabled() && (Boolean(getAccessToken()) || hasBrowserSessionHint())
  );
  const [user, setUser] = useState<AuthUser | null>(null);
  const [health, setHealth] = useState<HealthData | null>(null);
  const [readinessDb, setReadinessDb] = useState<string>('unknown');
  const [healthLoading, setHealthLoading] = useState<boolean>(true);
  const [healthError, setHealthError] = useState<string | null>(null);

  const loadGatewayHealth = useCallback(async () => {
    setHealthLoading(true);
    setHealthError(null);
    try {
      const [hRes, rRes] = await Promise.all([
        fetch('/api/v1/health'),
        fetch('/healthz/readiness'),
      ]);
      if (!hRes.ok) {
        throw new Error(`HTTP ${hRes.status}`);
      }
      const hData: HealthData = await hRes.json();
      setHealth(hData);

      if (rRes.ok) {
        const rData = await rRes.json();
        setReadinessDb(rData.database || 'connected');
      } else {
        setReadinessDb('unavailable');
      }
    } catch (err: unknown) {
      setHealthError(err instanceof Error ? err.message : 'Gateway unreachable');
      setReadinessDb('unreachable');
    } finally {
      setHealthLoading(false);
    }
  }, []);

  const loadCurrentUser = useCallback(async () => {
    try {
      const res = await apiFetch('/api/v1/auth/me');
      if (res.ok) {
        const profile: AuthUser = await res.json();
        setUser(profile);
        setAuthNotice(null);
      } else {
        setUser(null);
      }
    } catch {
      setUser(null);
    }
  }, []);

  const demoMode = isLocalDemoModeEnabled();

  useEffect(() => {
    loadGatewayHealth();
    if (demoMode) {
      setUser(DEMO_SYNTHETIC_USER);
      setAuthChecking(false);
      return;
    }

    let cancelled = false;
    const restoreSession = async () => {
      if (!getAccessToken() && !hasBrowserSessionHint()) {
        if (!cancelled) {
          setUser(null);
          setAuthChecking(false);
        }
        return;
      }

      setAuthChecking(true);
      try {
        if (!getAccessToken()) {
          const refreshed = await refreshSession();
          if (!refreshed) {
            if (!cancelled) {
              setUser(null);
            }
            return;
          }
        }
        if (!cancelled) {
          await loadCurrentUser();
        }
      } finally {
        if (!cancelled) {
          setAuthChecking(false);
        }
      }
    };

    restoreSession();
    return () => {
      cancelled = true;
    };
  }, [demoMode, loadGatewayHealth, loadCurrentUser]);

  useEffect(() => {
    if (demoMode) return;
    return subscribeAuthEvents((ev) => {
      if (ev.type === 'AUTH_TOKEN_UPDATED') {
        setAuthNotice(null);
        loadCurrentUser();
      } else if (ev.type === 'AUTH_SESSION_ENDED') {
        setUser(null);
        if (ev.reason !== 'logout') {
          setAuthNotice(
            ev.detail || 'Your session expired or was revoked. Please sign in again.'
          );
        } else {
          setAuthNotice(null);
        }
      }
    });
  }, [demoMode, loadCurrentUser]);

  const handleLogout = async () => {
    try {
      await apiFetch('/api/v1/auth/logout', { method: 'POST' });
    } catch {
      // Ignore network errors on logout cleanup
    } finally {
      notifyAuthLogout();
      setUser(null);
      setAuthNotice(null);
    }
  };

  const gatewaySummary: GatewayHealthSummary = {
    reachable: !healthError && health !== null,
    status: health?.status || (healthError ? 'unreachable' : 'unknown'),
    database: readinessDb,
    version: health?.version,
  };

  return (
    <>
      {demoMode && (
        <div
          role="status"
          className="bg-amber-500/15 border-b border-amber-500/40 text-amber-200 text-xs font-semibold tracking-wider text-center py-1.5 px-4"
        >
          LOCAL DEMO — SYNTHETIC DATA — NO LIVE ACTIONS
        </div>
      )}
      <SidebarShell
        activeSection={activeSection}
        onSelectSection={setActiveSection}
        user={user}
        gatewayHealth={gatewaySummary}
        onOpenLogin={() => setLoginOpen(true)}
        onLogout={handleLogout}
      >
        {authNotice && !user && (
          <div
            role="status"
            className="mb-5 rounded-xl bg-amber-500/10 border border-amber-500/30 px-4 py-3 flex items-center justify-between gap-3 text-xs text-amber-200"
          >
            <span>{authNotice}</span>
            <button
              type="button"
              onClick={() => setLoginOpen(true)}
              className="px-3 py-1 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 font-semibold shrink-0 transition-colors"
            >
              Sign In
            </button>
          </div>
        )}

        {authChecking ? (
          <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-10 text-center text-xs text-slate-300">
            Restoring active browser session...
          </div>
        ) : (
          <>
        {activeSection === 'overview' && (
          <PlatformOverview
            user={user}
            gatewayHealth={gatewaySummary}
            onNavigate={setActiveSection}
            onOpenLogin={() => setLoginOpen(true)}
          />
        )}

        {activeSection === 'network' && (
          <NetworkDashboard onOpenLogin={() => setLoginOpen(true)} />
        )}

        {activeSection === 'siem' && (
          <SiemDashboard onOpenLogin={() => setLoginOpen(true)} />
        )}

        {activeSection === 'endpoints' && (
          <EndpointDashboard onOpenLogin={() => setLoginOpen(true)} />
        )}

        {activeSection === 'deception' && (
          <DeceptionDashboard onOpenLogin={() => setLoginOpen(true)} />
        )}

        {activeSection === 'app_security' && (
          <AppSecurityDashboard user={user} onOpenLogin={() => setLoginOpen(true)} />
        )}

        {activeSection === 'data_security' && (
          <DataSecurityDashboard user={user} onOpenLogin={() => setLoginOpen(true)} />
        )}

        {activeSection === 'cloud_security' && (
          <CloudSecurityDashboard user={user} onOpenLogin={() => setLoginOpen(true)} />
        )}

        {activeSection === 'ai_security' && (
          <AiSecurityDashboard user={user} onOpenLogin={() => setLoginOpen(true)} />
        )}

        {activeSection === 'zero_trust' && (
          <ZeroTrustDashboard user={user} onOpenLogin={() => setLoginOpen(true)} />
        )}

        {activeSection === 'email_security' && (
          <EmailSecurityDashboard user={user} onOpenLogin={() => setLoginOpen(true)} />
        )}

        {activeSection === 'iot_security' && (
          <IotSecurityDashboard user={user} onOpenLogin={() => setLoginOpen(true)} />
        )}

        {activeSection === 'compliance' && (
          <ComplianceDashboard user={user} onOpenLogin={() => setLoginOpen(true)} />
        )}

        {activeSection === 'fleet' && (
          <FleetDashboard user={user} onOpenLogin={() => setLoginOpen(true)} />
        )}

        {activeSection === 'backup' && (
          <BackupInventoryDashboard user={user} onOpenLogin={() => setLoginOpen(true)} />
        )}

        {activeSection === 'soc_lab' && (
          <SocLabDashboard user={user} onOpenLogin={() => setLoginOpen(true)} />
        )}

        {activeSection === 'phishing_lab' && (
          <PhishingLabDashboard user={user} onOpenLogin={() => setLoginOpen(true)} />
        )}

        {activeSection === 'ir_lab' && (
          <IrLabDashboard user={user} onOpenLogin={() => setLoginOpen(true)} />
        )}

        {activeSection === 'mobile_security' && (
          <MobileSecurityDashboard user={user} onOpenLogin={() => setLoginOpen(true)} />
        )}

        {activeSection === 'intel' && (
          <ThreatIntelDashboard onOpenLogin={() => setLoginOpen(true)} />
        )}

        {activeSection === 'orchestration' && (
          <OrchestrationDashboard onOpenLogin={() => setLoginOpen(true)} />
        )}

        {activeSection === 'audit' && (
          <AuditGovernanceDashboard
            onOpenLogin={() => setLoginOpen(true)}
            onCurrentSessionRevoked={() => {
              setUser(null);
              setAuthNotice('Current browser session was revoked. Sign in to continue.');
            }}
          />
        )}

        {activeSection === 'roadmap' && <PlannedDomainsView />}

        {activeSection === 'core' && (
          <div className="space-y-6">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
              <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-6">
                <p className="text-xs font-medium uppercase text-slate-400 tracking-wider">
                  Platform State
                </p>
                <p className="text-2xl font-bold font-mono text-slate-100 mt-2">
                  {healthLoading
                    ? 'Checking...'
                    : healthError
                    ? 'UNREACHABLE'
                    : (health?.status || 'UNKNOWN').toUpperCase()}
                </p>
                <p className="text-xs text-slate-500 mt-1">
                  Uptime: {health ? `${health.uptime_seconds}s` : 'N/A'}
                </p>
              </div>

              <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-6">
                <p className="text-xs font-medium uppercase text-slate-400 tracking-wider">
                  Database Link
                </p>
                <p className="text-2xl font-bold font-mono text-slate-100 mt-2">
                  {healthLoading ? 'Checking...' : readinessDb.toUpperCase()}
                </p>
                <p className="text-xs text-slate-500 mt-1">
                  Source: /healthz/readiness
                </p>
              </div>

              <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-6">
                <p className="text-xs font-medium uppercase text-slate-400 tracking-wider">
                  Safety Policy
                </p>
                <p className="text-2xl font-bold font-mono text-cyan-400 mt-2">
                  {healthLoading
                    ? 'Checking...'
                    : health?.components?.human_in_the_loop_gate || 'Unknown'}
                </p>
                <p className="text-xs text-slate-500 mt-1">
                  Human-in-the-Loop Gate
                </p>
              </div>
            </div>

            <div className="bg-slate-900/40 border border-slate-800 rounded-xl p-6">
              <h2 className="text-sm font-semibold text-slate-200">
                Raw Gateway Health Payload (/api/v1/health)
              </h2>
              <div className="mt-4 font-mono text-xs text-slate-300 bg-slate-950 p-4 rounded-lg border border-slate-900 overflow-x-auto">
                {healthError ? (
                  <span className="text-rose-400">Gateway Unreachable: {healthError}</span>
                ) : (
                  <pre>{JSON.stringify(health ?? { status: 'loading' }, null, 2)}</pre>
                )}
              </div>
            </div>
          </div>
        )}
          </>
        )}
      </SidebarShell>

      <LoginModal
        isOpen={loginOpen}
        notice={authNotice}
        onClose={() => setLoginOpen(false)}
        onSuccess={() => {
          setAuthNotice(null);
          loadCurrentUser();
          loadGatewayHealth();
        }}
      />
    </>
  );
}
