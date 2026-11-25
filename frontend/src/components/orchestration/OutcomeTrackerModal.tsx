import React, { useState } from 'react';
import { ExecutionRun } from './types';

interface OutcomeTrackerModalProps {
  run: ExecutionRun | null;
  onClose: () => void;
  onSubmitFeedback: (runId: string, feedback: string, notes: string) => void;
}

export const OutcomeTrackerModal: React.FC<OutcomeTrackerModalProps> = ({
  run,
  onClose,
  onSubmitFeedback,
}) => {
  const [feedback, setFeedback] = useState('EFFECTIVE');
  const [notes, setNotes] = useState('');

  if (!run) return null;

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="bg-slate-900 border border-slate-700 rounded-2xl max-w-lg w-full p-6 space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-semibold text-slate-100">Execution Outcome & Analyst Feedback</h3>
          <button onClick={onClose} className="text-xs text-slate-400 hover:text-slate-200">Close</button>
        </div>

        <div className="text-xs font-mono text-slate-400 bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1">
          <div>Run: {run.run_id}</div>
          <div>Status: {run.status} ({run.execution_mode})</div>
          <div>Plan Digest: {run.plan_digest.slice(0, 24)}...</div>
        </div>

        <div className="space-y-2">
          <label className="block text-xs font-semibold text-slate-300">Analyst Assessment</label>
          <select
            value={feedback}
            onChange={e => setFeedback(e.target.value)}
            className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-200"
          >
            <option value="EFFECTIVE">EFFECTIVE</option>
            <option value="PARTIAL">PARTIAL</option>
            <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
            <option value="NEEDS_TUNING">NEEDS_TUNING</option>
          </select>
        </div>

        <div className="space-y-2">
          <label className="block text-xs font-semibold text-slate-300">Investigation Notes (Advisory Only)</label>
          <textarea
            rows={3}
            value={notes}
            onChange={e => setNotes(e.target.value)}
            placeholder="Record evidence links or triage observations..."
            className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-200"
          />
        </div>

        <div className="flex justify-end space-x-2 pt-2 border-t border-slate-800">
          <button onClick={onClose} className="px-3 py-1.5 rounded text-xs text-slate-400 border border-slate-700">
            Cancel
          </button>
          <button
            onClick={() => {
              onSubmitFeedback(run.run_id, feedback, notes);
              onClose();
            }}
            className="px-4 py-1.5 rounded text-xs font-semibold bg-cyan-500 text-slate-950 hover:bg-cyan-400"
          >
            Record Outcome
          </button>
        </div>
      </div>
    </div>
  );
};
