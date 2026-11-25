import React from 'react';
import { ExecutionRun } from './types';

interface ExecutionHistoryTabProps {
  runs: ExecutionRun[];
  onInspectOutcome: (run: ExecutionRun) => void;
}

export const ExecutionHistoryTab: React.FC<ExecutionHistoryTabProps> = ({
  runs,
  onInspectOutcome,
}) => {
  if (runs.length === 0) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center text-xs text-slate-400">
        No execution or dry-run history recorded yet.
      </div>
    );
  }

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
      <table className="w-full text-left text-xs">
        <thead className="bg-slate-950 text-slate-400 font-mono border-b border-slate-800">
          <tr>
            <th className="px-4 py-3">Run ID</th>
            <th className="px-4 py-3">Playbook</th>
            <th className="px-4 py-3">Mode</th>
            <th className="px-4 py-3">Status</th>
            <th className="px-4 py-3">Actions</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-800/70">
          {runs.map(run => (
            <tr key={run.run_id} className="hover:bg-slate-800/30">
              <td className="px-4 py-3 font-mono text-cyan-300">{run.run_id.slice(0, 12)}</td>
              <td className="px-4 py-3 font-mono text-slate-300">{run.playbook_id.slice(0, 14)}</td>
              <td className="px-4 py-3">
                <span className={`px-2 py-0.5 rounded font-mono text-[10px] ${
                  run.is_dry_run
                    ? 'bg-amber-500/15 text-amber-300 border border-amber-500/30'
                    : 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                }`}>
                  {run.is_dry_run ? 'SIMULATED' : 'EXECUTED'}
                </span>
              </td>
              <td className="px-4 py-3 font-mono text-slate-200">{run.status}</td>
              <td className="px-4 py-3">
                <button
                  onClick={() => onInspectOutcome(run)}
                  className="text-cyan-400 hover:text-cyan-300 font-mono underline"
                >
                  Outcome / Dossier
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
};
