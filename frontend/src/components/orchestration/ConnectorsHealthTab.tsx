import React from 'react';
import { ConnectorRegistration } from './types';

interface ConnectorsHealthTabProps {
  connectors: ConnectorRegistration[];
}

export const ConnectorsHealthTab: React.FC<ConnectorsHealthTabProps> = ({ connectors }) => {
  if (connectors.length === 0) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center text-xs text-slate-400">
        No connectors registered. Phase 9 operates with internal allowlisted handlers and local stubs.
      </div>
    );
  }

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
      {connectors.map(conn => (
        <div key={conn.connector_id} className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-2">
          <div className="flex items-center justify-between">
            <h4 className="text-sm font-semibold text-slate-100">{conn.name}</h4>
            <span className={`px-2 py-0.5 rounded text-[10px] font-mono ${
              conn.circuit_breaker_open
                ? 'bg-rose-500/15 text-rose-300 border border-rose-500/30'
                : 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
            }`}>
              {conn.health_status}
            </span>
          </div>
          <div className="text-xs font-mono text-slate-400 flex items-center justify-between">
            <span>Domain: {conn.domain}</span>
            <span>{conn.is_stub ? 'STUB_ADAPTER' : 'LIVE'}</span>
          </div>
        </div>
      ))}
    </div>
  );
};
