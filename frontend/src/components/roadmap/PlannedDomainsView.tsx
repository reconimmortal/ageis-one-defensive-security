import React from 'react';
import { Compass } from 'lucide-react';
import { InfoBanner } from '../common/StateBanner';

const PLANNED_DOMAINS = [
  { id: 'DOM-D', name: 'Application & Web Security', scope: 'WAF, API Security, SAST/SCA', status: 'Planned' },
  { id: 'DOM-E', name: 'Cloud & Infrastructure Security', scope: 'CSPM, Kubernetes Audit', status: 'Planned' },
  { id: 'DOM-F', name: 'Data Security & Privacy', scope: 'DLP, Data Discovery, Envelope Encryption', status: 'Planned' },
  { id: 'DOM-G', name: 'Email, Browser & Human Security', scope: 'Phishing & Browser Isolation Telemetry', status: 'Planned' },
  { id: 'DOM-I', name: 'AI Security (AI for Cyber & Cyber for AI)', scope: 'Model Guardrails & Prompt Telemetry', status: 'Planned' },
  { id: 'DOM-J', name: 'IoT / OT / ICS Security', scope: 'Industrial Protocol Probes (Lab/Hardware Required)', status: 'Planned' },
  { id: 'DOM-K', name: 'Zero Trust Architecture', scope: 'Continuous Device & Identity Posture', status: 'Planned' },
  { id: 'DOM-L', name: 'Mobile Security', scope: 'Mobile Endpoint Telemetry', status: 'Planned' },
  { id: 'DOM-M', name: 'Compliance & Governance', scope: 'Continuous Control Audits & Frameworks', status: 'Planned' },
];

export const PlannedDomainsView: React.FC = () => (
  <div className="space-y-6">
    <InfoBanner message="These Plan A domains are tracked in MODULE_STATUS.md as PLANNED. They have no backend routers or live telemetry yet and are not marked Active." />

    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
      {PLANNED_DOMAINS.map((dom) => (
        <div
          key={dom.id}
          className="bg-slate-900/50 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-3"
        >
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center space-x-2">
              <Compass className="w-4 h-4 text-slate-500 shrink-0" />
              <span className="text-xs font-mono text-slate-400">{dom.id}</span>
            </div>
            <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-800 text-slate-400 border border-slate-700">
              {dom.status}
            </span>
          </div>
          <div>
            <h3 className="text-sm font-semibold text-slate-200">{dom.name}</h3>
            <p className="text-xs text-slate-400 mt-1">{dom.scope}</p>
          </div>
          <div className="text-[11px] font-mono text-slate-500 pt-2 border-t border-slate-800/70">
            Not Yet Connected
          </div>
        </div>
      ))}
    </div>
  </div>
);
