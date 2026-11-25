import React from 'react';
import { ApprovalRecord } from './types';

interface ApprovalsQueueTabProps {
  approvals: ApprovalRecord[];
  onApprove: (approvalId: string) => void;
  onReject: (approvalId: string) => void;
}

export const ApprovalsQueueTab: React.FC<ApprovalsQueueTabProps> = ({
  approvals,
  onApprove,
  onReject,
}) => {
  if (approvals.length === 0) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center text-xs text-slate-400">
        No approval requests found for this tenant.
      </div>
    );
  }

  return (
    <div className="space-y-3">
      {approvals.map(app => (
        <div key={app.approval_id} className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-2">
          <div className="flex items-center justify-between">
            <div className="flex items-center space-x-2">
              <span className="font-mono text-xs text-cyan-400">{app.approval_id.slice(0, 12)}</span>
              <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-semibold ${
                app.status === 'PENDING'
                  ? 'bg-amber-500/15 text-amber-300 border border-amber-500/30'
                  : app.status === 'APPROVED' || app.status === 'CONSUMED'
                  ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                  : 'bg-rose-500/15 text-rose-300 border border-rose-500/30'
              }`}>
                {app.status}
              </span>
            </div>
            <span className="text-[11px] font-mono text-slate-400">Requested by: {app.requested_by}</span>
          </div>

          <div className="text-xs font-mono text-slate-400 bg-slate-950 p-2 rounded border border-slate-800 break-all">
            Bound Plan Digest: <span className="text-slate-200">{app.plan_digest}</span>
          </div>

          {app.status === 'PENDING' && (
            <div className="flex justify-end space-x-2 pt-1">
              <button
                onClick={() => onReject(app.approval_id)}
                className="px-3 py-1 rounded text-xs font-semibold bg-rose-500/15 text-rose-300 border border-rose-500/30 hover:bg-rose-500/25"
              >
                Reject
              </button>
              <button
                onClick={() => onApprove(app.approval_id)}
                className="px-3 py-1 rounded text-xs font-semibold bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 hover:bg-emerald-500/30"
              >
                Approve (SoD Checked)
              </button>
            </div>
          )}
        </div>
      ))}
    </div>
  );
};
