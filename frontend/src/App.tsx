import React, { useState, useEffect } from 'react';
import SiemDashboard from './components/SiemDashboard';
import NetworkDashboard from './components/network/NetworkDashboard';
import OrchestrationDashboard from './components/orchestration/OrchestrationDashboard';

interface HealthData {
  platform: string;
  status: string;
  uptime_seconds: number;
  version: string;
  components: Record<string, string>;
}

export default function App() {
  const [activeModule, setActiveModule] = useState<'network' | 'siem' | 'orchestration' | 'core'>('network');
  const [health, setHealth] = useState<HealthData | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetch('/api/v1/health')
      .then(res => {
        if (!res.ok) throw new Error(`HTTP error! status: ${res.status}`);
        return res.json();
      })
      .then(data => {
        setHealth(data);
        setLoading(false);
      })
      .catch(err => {
        setError(err.message);
        setLoading(false);
      });
  }, []);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col font-sans">
      {/* Top Navigation */}
      <header className="border-b border-slate-800 bg-slate-900/60 backdrop-blur px-6 py-4 flex items-center justify-between">
        <div className="flex items-center space-x-3">
          <div className="h-8 w-8 rounded-lg bg-cyan-500/20 border border-cyan-500/40 flex items-center justify-center font-bold text-cyan-400">
            A1
          </div>
          <span className="font-semibold text-lg tracking-wider text-slate-100">AEGIS ONE</span>
          <span className="text-xs px-2 py-0.5 rounded-full bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 font-mono">
            Phase 9 • Automated Orchestration & Playbooks
          </span>
        </div>

        {/* Global Module Navigation */}
        <div className="flex items-center space-x-2 bg-slate-950 p-1 rounded-xl border border-slate-800 font-mono">
          <button
            onClick={() => setActiveModule('network')}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
              activeModule === 'network'
                ? 'bg-cyan-500 text-slate-950 shadow-sm'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Network Security & NDR
          </button>
          <button
            onClick={() => setActiveModule('siem')}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
              activeModule === 'siem'
                ? 'bg-cyan-500 text-slate-950 shadow-sm'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            SIEM & Threat Engine
          </button>
          <button
            onClick={() => setActiveModule('orchestration')}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
              activeModule === 'orchestration'
                ? 'bg-cyan-500 text-slate-950 shadow-sm'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Automation & Playbooks
          </button>
          <button
            onClick={() => setActiveModule('core')}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
              activeModule === 'core'
                ? 'bg-cyan-500 text-slate-950 shadow-sm'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Core Infrastructure
          </button>
        </div>

        <div className="flex items-center space-x-4 text-sm text-slate-400 font-mono text-xs">
          <span>Status: <strong className="text-emerald-400">Online</strong></span>
          <span className="h-4 w-px bg-slate-800"></span>
          <span>Role: <strong className="text-slate-200">Security Analyst</strong></span>
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 p-8 max-w-7xl mx-auto w-full space-y-6">
        {activeModule === 'network' ? (
          <div>
            <div className="mb-6">
              <h1 className="text-2xl font-bold tracking-tight text-slate-100">
                Network Security & Passive NDR Console
              </h1>
              <p className="text-sm text-slate-400 mt-1">
                Passive asset discovery, Layer 2/3/4/7 flow aggregation, deterministic detection (RULE-009–014), and forensic reporting.
              </p>
            </div>
            <NetworkDashboard />
          </div>
        ) : activeModule === 'siem' ? (
          <div>
            <div className="mb-6">
              <h1 className="text-2xl font-bold tracking-tight text-slate-100">
                Threat Detection & SIEM Engine
              </h1>
              <p className="text-sm text-slate-400 mt-1">
                Multi-domain event normalization, deterministic MITRE ATT&CK detection, and Context Graph incident correlation.
              </p>
            </div>
            <SiemDashboard />
          </div>
        ) : activeModule === 'orchestration' ? (
          <div>
            <div className="mb-6">
              <h1 className="text-2xl font-bold tracking-tight text-slate-100">
                Automated Orchestration & Playbooks
              </h1>
              <p className="text-sm text-slate-400 mt-1">
                Dry-run-first defensive playbooks, human approval gates, allowlisted action execution, and signed evidence dossiers.
              </p>
            </div>
            <OrchestrationDashboard />
          </div>
        ) : (
          <div className="space-y-6">
            <div className="flex items-center justify-between">
              <div>
                <h1 className="text-2xl font-bold tracking-tight text-slate-100">Executive Security Posture</h1>
                <p className="text-sm text-slate-400 mt-1">Real-time status of the AEGIS ONE platform components and API Gateway.</p>
              </div>
              <div className="flex items-center space-x-2">
                <span className="inline-block w-2.5 h-2.5 rounded-full bg-emerald-500 animate-pulse"></span>
                <span className="text-xs font-mono text-emerald-400 uppercase tracking-wider">Gateway Active</span>
              </div>
            </div>

            {/* Diagnostic Cards */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
              <div className="bg-slate-900/40 border border-slate-800 rounded-xl p-6 shadow-sm">
                <p className="text-xs font-medium uppercase text-slate-400 tracking-wider">Platform State</p>
                <p className="text-2xl font-bold text-slate-100 mt-2">
                  {loading ? "Checking..." : (health?.status === "healthy" ? "HEALTHY" : "DEGRADED")}
                </p>
                <p className="text-xs text-slate-500 mt-1">Uptime: {health?.uptime_seconds ?? 0}s</p>
              </div>

              <div className="bg-slate-900/40 border border-slate-800 rounded-xl p-6 shadow-sm">
                <p className="text-xs font-medium uppercase text-slate-400 tracking-wider">Database Link</p>
                <p className="text-2xl font-bold text-slate-100 mt-2">
                  {loading ? "Checking..." : (health?.components?.database ?? "Ready")}
                </p>
                <p className="text-xs text-slate-500 mt-1">Engine: PostgreSQL / SQLite Async</p>
              </div>

              <div className="bg-slate-900/40 border border-slate-800 rounded-xl p-6 shadow-sm">
                <p className="text-xs font-medium uppercase text-slate-400 tracking-wider">Safety Policy</p>
                <p className="text-2xl font-bold text-cyan-400 mt-2">
                  {loading ? "Checking..." : (health?.components?.human_in_the_loop_gate ?? "Enforced")}
                </p>
                <p className="text-xs text-slate-500 mt-1">Human-in-the-Loop Gate: Active</p>
              </div>
            </div>

            {/* System Details Box */}
            <div className="bg-slate-900/30 border border-slate-800 rounded-xl p-6">
              <h2 className="text-base font-semibold text-slate-200">System Telemetry Feed</h2>
              <div className="mt-4 font-mono text-xs text-slate-400 bg-slate-950 p-4 rounded-lg border border-slate-900 overflow-x-auto">
                {error ? (
                  <span className="text-amber-400">Gateway Offline / Mock Mode: {error}</span>
                ) : (
                  <pre>{JSON.stringify(health ?? { message: "Awaiting gateway telemetry handshake..." }, null, 2)}</pre>
                )}
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
