import React from 'react';
import { DryRunPreview } from './types';

interface DryRunPreviewModalProps {
  preview: DryRunPreview | null;
  onClose: () => void;
  onRequestApproval?: (preview: DryRunPreview) => void;
}

export const DryRunPreviewModal: React.FC<DryRunPreviewModalProps> = ({
  preview,
  onClose,
  onRequestApproval,
}) => {
  if (!preview) return null;

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="bg-slate-900 border border-slate-700 rounded-2xl max-w-2xl w-full p-6 space-y-5 shadow-2xl">
        <div className="flex items-start justify-between">
          <div>
            <div className="flex items-center space-x-2">
              <span className="px-2 py-0.5 text-[10px] font-mono font-semibold rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
                SIMULATED_DRY_RUN
              </span>
              <span className="text-xs font-mono text-slate-400">is_simulated: {String(preview.is_simulated)}</span>
            </div>
            <h3 className="text-lg font-semibold text-slate-100 mt-2">Dry-Run Execution Preview</h3>
            <p className="text-xs text-slate-400 font-mono mt-0.5">Run: {preview.run_id}</p>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-slate-200 text-sm px-2 py-1 rounded border border-slate-700"
          >
            Close
          </button>
        </div>

        <div className="bg-amber-500/10 border border-amber-500/30 rounded-xl p-3 text-xs text-amber-200">
          Dry-run simulation complete. Zero production changes or external actions were performed.
        </div>

        <div className="space-y-2 text-xs font-mono bg-slate-950 p-3 rounded-xl border border-slate-800">
          <div>
            <span className="text-slate-400">Plan Digest: </span>
            <span className="text-cyan-300 break-all">{preview.plan_digest}</span>
          </div>
          {preview.blast_radius_summary && (
            <div>
              <span className="text-slate-400">Blast Radius: </span>
              <span className="text-slate-200">{preview.blast_radius_summary}</span>
            </div>
          )}
        </div>

        <div className="space-y-2 max-h-60 overflow-y-auto">
          <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Planned Steps</h4>
          {preview.planned_steps.map((step, idx) => (
            <div key={step.step_id} className="bg-slate-950 border border-slate-800 rounded-lg p-3 flex items-center justify-between text-xs">
              <div>
                <span className="text-slate-500 font-mono mr-2">#{idx + 1}</span>
                <span className="font-semibold text-slate-200">{step.name}</span>
                <span className="ml-2 font-mono text-cyan-400">{step.action_type}</span>
              </div>
              <span className={`px-2 py-0.5 rounded font-mono text-[10px] ${
                step.is_mutating ? 'bg-rose-500/15 text-rose-300 border border-rose-500/30' : 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
              }`}>
                {step.is_mutating ? 'APPROVAL_REQUIRED' : 'READ_ONLY'}
              </span>
            </div>
          ))}
        </div>

        <div className="flex justify-end space-x-3 pt-2 border-t border-slate-800">
          <button
            onClick={onClose}
            className="px-4 py-2 rounded-lg text-xs font-semibold text-slate-300 border border-slate-700 hover:bg-slate-800"
          >
            Dismiss
          </button>
          {onRequestApproval && (
            <button
              onClick={() => onRequestApproval(preview)}
              className="px-4 py-2 rounded-lg text-xs font-semibold bg-cyan-500 text-slate-950 hover:bg-cyan-400"
            >
              Submit for Human Approval
            </button>
          )}
        </div>
      </div>
    </div>
  );
};
