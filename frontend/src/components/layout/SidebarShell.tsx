import React, { useState } from 'react';
import {
  Activity,
  Compass,
  Cpu,
  Eye,
  FileSearch,
  LayoutDashboard,
  Lock,
  LogIn,
  LogOut,
  Menu,
  Network,
  Radar,
  Server,
  Shield,
  Workflow,
  X,
} from 'lucide-react';

export type NavSectionId =
  | 'overview'
  | 'network'
  | 'siem'
  | 'endpoints'
  | 'deception'
  | 'app_security'
  | 'data_security'
  | 'cloud_security'
  | 'ai_security'
  | 'zero_trust'
  | 'email_security'
  | 'iot_security'
  | 'mobile_security'
  | 'compliance'
  | 'fleet'
  | 'backup'
  | 'soc_lab'
  | 'phishing_lab'
  | 'ir_lab'
  | 'intel'
  | 'orchestration'
  | 'audit'
  | 'core'
  | 'roadmap';

export interface AuthUser {
  id: string;
  tenant_id: string;
  email: string;
  roles: string[];
  permissions: string[];
  is_active: boolean;
}

export interface GatewayHealthSummary {
  reachable: boolean;
  status: string;
  database: string;
  version?: string;
}

interface NavItem {
  id: NavSectionId;
  label: string;
  icon: React.ReactNode;
  badge?: string;
}

interface NavGroup {
  title: string;
  items: NavItem[];
}

const NAV_GROUPS: NavGroup[] = [
  {
    title: 'Command Center',
    items: [
      { id: 'overview', label: 'Executive Overview', icon: <LayoutDashboard className="w-4 h-4" /> },
      { id: 'core', label: 'Platform Health', icon: <Server className="w-4 h-4" /> },
    ],
  },
  {
    title: 'Detection & Telemetry',
    items: [
      { id: 'network', label: 'Network Security & NDR', icon: <Network className="w-4 h-4" /> },
      { id: 'siem', label: 'SIEM & Threat Engine', icon: <Activity className="w-4 h-4" /> },
      { id: 'endpoints', label: 'Endpoint & FIM', icon: <Cpu className="w-4 h-4" /> },
      { id: 'deception', label: 'Deception & Honeypots', icon: <Eye className="w-4 h-4" /> },
    ],
  },
  {
    title: 'Security Domains',
    items: [
      { id: 'app_security', label: 'App & Web Security', icon: <Shield className="w-4 h-4" />, badge: 'DOM-D' },
      { id: 'data_security', label: 'Data Security & DLP', icon: <Lock className="w-4 h-4" />, badge: 'DOM-F' },
      { id: 'cloud_security', label: 'Cloud Security (CSPM)', icon: <Server className="w-4 h-4" />, badge: 'DOM-E' },
      { id: 'ai_security', label: 'AI Security', icon: <Cpu className="w-4 h-4" />, badge: 'DOM-I' },
      { id: 'zero_trust', label: 'Zero Trust Engine', icon: <Shield className="w-4 h-4" />, badge: 'DOM-K' },
      { id: 'email_security', label: 'Email & Phishing', icon: <Eye className="w-4 h-4" />, badge: 'DOM-G' },
      { id: 'iot_security', label: 'IoT / OT / ICS', icon: <Cpu className="w-4 h-4" />, badge: 'DOM-J' },
      { id: 'mobile_security', label: 'Mobile Security', icon: <Activity className="w-4 h-4" />, badge: 'DOM-L' },
    ],
  },
  {
    title: 'Security Labs',
    items: [
      { id: 'soc_lab', label: 'Advanced SOC Lab', icon: <Activity className="w-4 h-4" />, badge: 'LAB' },
      { id: 'phishing_lab', label: 'Phishing Lab', icon: <Eye className="w-4 h-4" />, badge: 'LAB' },
      { id: 'ir_lab', label: 'Incident Response Lab', icon: <Workflow className="w-4 h-4" />, badge: 'LAB' },
    ],
  },
  {
    title: 'Operations & Recovery',
    items: [
      { id: 'compliance', label: 'Compliance & Audit', icon: <FileSearch className="w-4 h-4" />, badge: 'DOM-M' },
      { id: 'fleet', label: 'Enterprise Fleet', icon: <Server className="w-4 h-4" />, badge: 'DOM-N' },
      { id: 'backup', label: 'Backup & Recovery', icon: <Server className="w-4 h-4" />, badge: 'RO' },
    ],
  },
  {
    title: 'Intelligence & Response',
    items: [
      { id: 'intel', label: 'Threat Intel & Graph', icon: <Radar className="w-4 h-4" /> },
      { id: 'orchestration', label: 'Automation & Playbooks', icon: <Workflow className="w-4 h-4" /> },
    ],
  },
  {
    title: 'Governance & Access',
    items: [
      { id: 'audit', label: 'Audit Logs & IAM', icon: <FileSearch className="w-4 h-4" /> },
      { id: 'roadmap', label: 'Planned Domains', icon: <Compass className="w-4 h-4" />, badge: 'Roadmap' },
    ],
  },
];

const PAGE_TITLES: Record<NavSectionId, { title: string; subtitle: string }> = {
  overview: {
    title: 'Executive Security Overview',
    subtitle: 'Verified platform posture, module connectivity, and live backend telemetry summary',
  },
  core: {
    title: 'Core Infrastructure & Diagnostics',
    subtitle: 'API gateway health, readiness checks, database connectivity, and safety gates',
  },
  network: {
    title: 'Network Security & Passive NDR',
    subtitle: 'Passive asset discovery, flow aggregation, deterministic detection (RULE-009–014), and forensic reporting',
  },
  siem: {
    title: 'SIEM & Threat Detection Engine',
    subtitle: 'Multi-domain event normalization, deterministic detection, and incident correlation',
  },
  endpoints: {
    title: 'Endpoint Security & File Integrity Monitoring',
    subtitle: 'Registered host sensors, baseline integrity monitoring, and endpoint health',
  },
  app_security: {
    title: 'Application & Web Security (DOM-D)',
    subtitle: 'Passive route posture, security headers, configuration audit, and guidance-only remediation',
  },
  data_security: {
    title: 'Data Security & Privacy (DOM-F)',
    subtitle: 'Passive PII detection, DLP classification, and redacted finding persistence',
  },
  cloud_security: {
    title: 'Cloud & Infrastructure Security (DOM-E)',
    subtitle: 'Passive CSPM configuration-snapshot analysis and guidance-only remediation',
  },
  ai_security: {
    title: 'AI Security (DOM-I)',
    subtitle: 'Passive prompt-injection, data-poisoning, and output safety analysis',
  },
  zero_trust: {
    title: 'Zero Trust Architecture (DOM-K)',
    subtitle: 'Advisory trust-signal evaluation and human-reviewed access recommendations',
  },
  email_security: {
    title: 'Email, Browser & Human Security (DOM-G)',
    subtitle: 'Passive email metadata & phishing indicator analysis',
  },
  iot_security: {
    title: 'IoT / OT / ICS Security (DOM-J)',
    subtitle: 'Passive industrial & IoT inventory snapshot posture analysis',
  },
  compliance: {
    title: 'Compliance & Governance (DOM-M)',
    subtitle: 'Control mapping & evidence tracking (not legal attestation)',
  },
  fleet: {
    title: 'Enterprise & Fleet Management (DOM-N)',
    subtitle: 'Advisory central-plane fleet inventory with human-approval gates',
  },
  backup: {
    title: 'Backup & Recovery Inventory',
    subtitle: 'Read-only archive metadata and SHA-256 checksum verification (human-approved sidecar restore)',
  },
  soc_lab: {
    title: 'Advanced SOC Home Lab',
    subtitle: 'Normalized telemetry, MITRE ATT&CK mapping, and offline sample investigations',
  },
  phishing_lab: {
    title: 'Phishing Investigation Lab',
    subtitle: 'Offline RFC 5322 header, SPF/DKIM/DMARC, URL & attachment SHA-256 analyzer',
  },
  ir_lab: {
    title: 'Incident Response Lab',
    subtitle: 'HITL-gated incident response lifecycle with recommendation-only containment',
  },
  mobile_security: {
    title: 'Mobile Security Sensors (DOM-L)',
    subtitle: 'Passive mobile device posture snapshot analysis (advisory-only)',
  },
  deception: {
    title: 'Deception Technology & Honeypots',
    subtitle: 'Isolated decoys, synthetic honeytokens, and RULE-015 interaction telemetry',
  },
  intel: {
    title: 'Threat Intelligence & Security Graph',
    subtitle: 'STIX/TAXII feed sources, IoC matches, attack-path graph, and HITL proposals',
  },
  orchestration: {
    title: 'Automated Orchestration & Playbooks',
    subtitle: 'Dry-run-first defensive playbooks, human approval gates, and signed evidence dossiers',
  },
  audit: {
    title: 'Audit Logs, Integrity & IAM Sessions',
    subtitle: 'Tenant-scoped HMAC audit ledger verification and active operator sessions',
  },
  roadmap: {
    title: 'Platform Domain Roadmap',
    subtitle: 'Approved Plan A security domains not yet implemented or connected',
  },
};

interface SidebarShellProps {
  activeSection: NavSectionId;
  onSelectSection: (id: NavSectionId) => void;
  user: AuthUser | null;
  gatewayHealth: GatewayHealthSummary;
  onOpenLogin: () => void;
  onLogout: () => void;
  children: React.ReactNode;
}

export const SidebarShell: React.FC<SidebarShellProps> = ({
  activeSection,
  onSelectSection,
  user,
  gatewayHealth,
  onOpenLogin,
  onLogout,
  children,
}) => {
  const [mobileOpen, setMobileOpen] = useState(false);

  const currentHeader = PAGE_TITLES[activeSection];

  const handleNavClick = (id: NavSectionId) => {
    onSelectSection(id);
    setMobileOpen(false);
  };

  const renderNav = () => (
    <div className="flex flex-col h-full">
      {/* Brand */}
      <div className="h-16 px-5 border-b border-slate-800 flex items-center justify-between shrink-0">
        <div className="flex items-center space-x-3">
          <div className="w-8 h-8 rounded-md bg-slate-950 border border-slate-700 flex items-center justify-center text-cyan-400">
            <Shield className="w-4 h-4" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-wider text-slate-100">AEGIS ONE</div>
            <div className="text-[11px] font-mono text-slate-400 uppercase tracking-wider">
              Defensive SecOps
            </div>
          </div>
        </div>
        <button
          onClick={() => setMobileOpen(false)}
          className="lg:hidden p-1.5 rounded-md text-slate-400 hover:text-slate-100 hover:bg-slate-800"
          aria-label="Close menu"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Navigation Groups */}
      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-6">
        {NAV_GROUPS.map((group) => (
          <div key={group.title}>
            <div className="px-3 mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
              {group.title}
            </div>
            <div className="space-y-1">
              {group.items.map((item) => {
                const isActive = activeSection === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => handleNavClick(item.id)}
                    className={`w-full flex items-center justify-between px-3 py-2 rounded-md text-xs font-medium transition-colors ${
                      isActive
                        ? 'bg-slate-800 text-cyan-300 border border-slate-700'
                        : 'text-slate-300 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent'
                    }`}
                  >
                    <span className="flex items-center space-x-2.5 truncate">
                      <span className={isActive ? 'text-cyan-400' : 'text-slate-400'}>
                        {item.icon}
                      </span>
                      <span className="truncate">{item.label}</span>
                    </span>
                    {item.badge && (
                      <span className="text-[11px] px-1.5 py-0.5 rounded bg-slate-950 border border-slate-800 text-slate-400 font-mono">
                        {item.badge}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      {/* Bottom Operator Summary */}
      <div className="p-4 border-t border-slate-800 bg-slate-950/60 shrink-0">
        {user ? (
          <div className="space-y-2.5">
            <div className="flex items-center justify-between">
              <div className="min-w-0">
                <p className="text-xs font-medium text-slate-200 truncate">{user.email}</p>
                <p className="text-[11px] font-mono text-cyan-400 truncate">
                  {user.roles[0] || 'Authenticated'} • {user.tenant_id}
                </p>
              </div>
              <button
                onClick={onLogout}
                title="Sign Out"
                className="p-1.5 rounded-lg text-slate-400 hover:text-rose-300 hover:bg-slate-800 transition-colors"
              >
                <LogOut className="w-4 h-4" />
              </button>
            </div>
            <button
              type="button"
              onClick={() => handleNavClick('audit')}
              className="w-full text-left px-2.5 py-1.5 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[11px] font-mono text-slate-300 transition-colors"
            >
              Manage Active Sessions →
            </button>
          </div>
        ) : (
          <button
            onClick={onOpenLogin}
            className="w-full flex items-center justify-center space-x-2 px-3 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold transition-colors"
          >
            <LogIn className="w-3.5 h-3.5" />
            <span>Sign In</span>
          </button>
        )}
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-64 lg:flex-col lg:fixed lg:inset-y-0 bg-slate-900 border-r border-slate-800">
        {renderNav()}
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-950/80"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative w-64 max-w-xs bg-slate-900 border-r border-slate-800 h-full z-50">
            {renderNav()}
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 lg:pl-64 flex flex-col min-w-0">
        {/* Top Header */}
        <header className="sticky top-0 z-30 h-16 bg-slate-950 border-b border-slate-800 px-4 sm:px-6 flex items-center justify-between gap-4">
          <div className="flex items-center space-x-3 min-w-0">
            <button
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-2 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-slate-900"
              aria-label="Open navigation menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="min-w-0">
              <h1 className="text-sm sm:text-base font-semibold text-slate-100 truncate">
                {currentHeader.title}
              </h1>
              <p className="hidden sm:block text-xs text-slate-400 truncate">
                {currentHeader.subtitle}
              </p>
            </div>
          </div>

          <div className="flex items-center space-x-3 shrink-0">
            {/* Verified Gateway Health Badge */}
            <div
              className={`flex items-center space-x-2 px-2.5 py-1 rounded-full border text-[11px] font-mono ${
                gatewayHealth.reachable && gatewayHealth.status === 'healthy'
                  ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                  : gatewayHealth.reachable
                  ? 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                  : 'bg-rose-500/10 border-rose-500/30 text-rose-300'
              }`}
              title={`Database: ${gatewayHealth.database}`}
            >
              <span
                className={`w-2 h-2 rounded-full ${
                  gatewayHealth.reachable && gatewayHealth.status === 'healthy'
                    ? 'bg-emerald-400'
                    : gatewayHealth.reachable
                    ? 'bg-amber-400'
                    : 'bg-rose-400'
                }`}
              />
              <span>
                API:{' '}
                {gatewayHealth.reachable
                  ? gatewayHealth.status.toUpperCase()
                  : 'UNREACHABLE'}
              </span>
            </div>

            {/* Verified Operator Identity */}
            {user ? (
              <div className="hidden md:flex items-center space-x-2 px-2.5 py-1 rounded-full bg-slate-900 border border-slate-800 text-[11px] font-mono text-slate-300">
                <span>{user.roles[0] || 'User'}</span>
              </div>
            ) : (
              <button
                onClick={onOpenLogin}
                className="flex items-center space-x-1.5 px-2.5 py-1 rounded-full bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-300 transition-colors"
              >
                <Lock className="w-3 h-3 text-amber-400" />
                <span>Unauthenticated</span>
              </button>
            )}
          </div>
        </header>

        {/* Main Workspace */}
        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-7xl w-full mx-auto">
          {children}
        </main>
      </div>
    </div>
  );
};
