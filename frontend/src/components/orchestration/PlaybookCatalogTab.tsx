import React, { useState } from 'react';
import { PlaybookDefinition } from './types';

interface PlaybookCatalogTabProps {
  templates: PlaybookDefinition[];
  playbooks: PlaybookDefinition[];
  onInstantiate: (tplId: string) => void;
  onDryRun: (playbookId: string) => void;
}

export const PlaybookCatalogTab: React.FC<PlaybookCatalogTabProps> = ({
  templates,
  playbooks,
  onInstantiate,
  onDryRun,
}) => {
  const [view, setView] = useState<'templates' | 'tenant'>('templates');

  return (
    <div className="space-y-4">
      <div className="flex items-center space-x-2">
        <button
          onClick={() => setView('templates')}
          className={`px-3 py-1.5 rounded-lg text-xs font-mono font-semibold ${
            view === 'templates' ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40' : 'text-slate-400 border border-slate-800'
          }`}
        >
          System Templates ({templates.length})
        </button>
        <button
          onClick={() => setView('tenant')}
          className={`px-3 py-1.5 rounded-lg text-xs font-mono font-semibold ${
            view === 'tenant' ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40' : 'text-slate-400 border border-slate-800'
          }`}
        >
          Tenant Playbooks ({playbooks.length})
        </button>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {(view === 'templates' ? templates : playbooks).map(pb => (
          <div key={pb.playbook_id} className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-start justify-between">
              <div>
                <div className="flex items-center space-x-2">
                  <span className="text-xs font-mono text-cyan-400">{pb.template_id || pb.playbook_id.slice(0, 8)}</span>
                  <span className="px-2 py-0.5 text-[10px] font-mono rounded bg-slate-800 text-slate-300">
                    {pb.lifecycle_state}
                  </span>
                </div>
                <h4 className="text-sm font-semibold text-slate-100 mt-1">{pb.name}</h4>
              </div>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-slate-400">
                {pb.trigger_domain}
              </span>
            </div>
            {pb.description && <p className="text-xs text-slate-400">{pb.description}</p>}
            <div className="flex items-center justify-between pt-2 border-t border-slate-800/80 text-xs">
              <span className="text-slate-500 font-mono">{pb.steps.length} step(s)</span>
              <div className="space-x-2">
                {pb.is_system_template && (
                  <button
                    onClick={() => onInstantiate(pb.playbook_id)}
                    className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 font-mono"
                  >
                    Instantiate Draft
                  </button>
                )}
                <button
                  onClick={() => onDryRun(pb.playbook_id)}
                  className="px-2.5 py-1 rounded bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/30 font-mono"
                >
                  Dry-Run
                </button>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
