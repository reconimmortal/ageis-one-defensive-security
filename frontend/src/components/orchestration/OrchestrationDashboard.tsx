import { useState, useEffect } from 'react';
import { apiFetch } from '../../utils/apiClient';
import {
  ApprovalRecord,
  ConnectorRegistration,
  DashboardSummary,
  DryRunPreview,
  ExecutionRun,
  PlaybookDefinition,
} from './types';
import { PlaybookCatalogTab } from './PlaybookCatalogTab';
import { DryRunPreviewModal } from './DryRunPreviewModal';
import { ApprovalsQueueTab } from './ApprovalsQueueTab';
import { ExecutionHistoryTab } from './ExecutionHistoryTab';
import { ConnectorsHealthTab } from './ConnectorsHealthTab';
import { OutcomeTrackerModal } from './OutcomeTrackerModal';
import { AuthRequiredState, ErrorState, LoadingState } from '../common/StateBanner';

type SubTab = 'catalog' | 'approvals' | 'history' | 'connectors';

export default function OrchestrationDashboard({ onOpenLogin }: { onOpenLogin?: () => void }) {
  const [subTab, setSubTab] = useState<SubTab>('catalog');
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [templates, setTemplates] = useState<PlaybookDefinition[]>([]);
  const [playbooks, setPlaybooks] = useState<PlaybookDefinition[]>([]);
  const [approvals, setApprovals] = useState<ApprovalRecord[]>([]);
  const [runs, setRuns] = useState<ExecutionRun[]>([]);
  const [connectors, setConnectors] = useState<ConnectorRegistration[]>([]);
  const [dryRunPreview, setDryRunPreview] = useState<DryRunPreview | null>(null);
  const [outcomeRun, setOutcomeRun] = useState<ExecutionRun | null>(null);
  const [banner, setBanner] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [authRequired, setAuthRequired] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadAll = async () => {
    setLoading(true);
    setAuthRequired(false);
    setError(null);
    try {
      const [sumRes, tplRes, pbRes, appRes, runRes, connRes] = await Promise.all([
        apiFetch('/api/v1/orchestration/dashboard/summary'),
        apiFetch('/api/v1/orchestration/playbooks/templates'),
        apiFetch('/api/v1/orchestration/playbooks'),
        apiFetch('/api/v1/orchestration/approvals'),
        apiFetch('/api/v1/orchestration/runs'),
        apiFetch('/api/v1/orchestration/connectors'),
      ]);
      if ([sumRes, tplRes, pbRes, appRes, runRes, connRes].some((r) => r.status === 401)) {
        setAuthRequired(true);
        return;
      }
      if (!sumRes.ok) {
        const d = await sumRes.json().catch(() => ({}));
        throw new Error(d.detail || `Orchestration summary returned HTTP ${sumRes.status}`);
      }
      setSummary(await sumRes.json());
      if (tplRes.ok) setTemplates(await tplRes.json());
      if (pbRes.ok) setPlaybooks(await pbRes.json());
      if (appRes.ok) setApprovals(await appRes.json());
      if (runRes.ok) setRuns(await runRes.json());
      if (connRes.ok) setConnectors(await connRes.json());
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to load orchestration data.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleInstantiate = async (tplId: string) => {
    const res = await apiFetch(`/api/v1/orchestration/playbooks/templates/${tplId}/instantiate`, {
      method: 'POST',
    });
    if (res.ok) {
      setBanner(`Instantiated draft from ${tplId}`);
      loadAll();
    }
  };

  const handleDryRun = async (playbookId: string) => {
    const res = await apiFetch('/api/v1/orchestration/runs/dry-run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        playbook_id: playbookId,
        trigger: {
          tenant_id: summary?.tenant_id || 'default-tenant',
          source_domain: 'MANUAL',
          source_event_id: `ui-${Date.now()}`,
          payload_digest: '0'.repeat(64),
          severity: 'HIGH',
          confidence: 0.9,
          is_authentic: true,
        },
      }),
    });
    if (res.ok) {
      setDryRunPreview(await res.json());
      loadAll();
    }
  };

  const handleRequestApproval = async (preview: DryRunPreview) => {
    const res = await apiFetch('/api/v1/orchestration/approvals', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        run_id: preview.run_id,
        plan_digest: preview.plan_digest,
        target_scope_summary: preview.blast_radius_summary || '',
      }),
    });
    if (res.ok) {
      setDryRunPreview(null);
      setBanner('Approval request submitted.');
      loadAll();
    }
  };

  const handleApprove = async (approvalId: string) => {
    await apiFetch(`/api/v1/orchestration/approvals/${approvalId}/approve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason: 'Approved via console' }),
    });
    loadAll();
  };

  const handleReject = async (approvalId: string) => {
    await apiFetch(`/api/v1/orchestration/approvals/${approvalId}/reject`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason: 'Rejected via console' }),
    });
    loadAll();
  };

  const handleSubmitOutcome = async (runId: string, feedback: string, notes: string) => {
    await apiFetch(`/api/v1/orchestration/runs/${runId}/outcome`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ analyst_feedback: feedback, analyst_notes: notes }),
    });
    loadAll();
  };

  if (loading && !summary) {
    return <LoadingState label="Querying Orchestration & Playbooks..." />;
  }

  if (authRequired) {
    return (
      <AuthRequiredState
        moduleName="Automated Orchestration & Playbooks"
        onSignIn={() => onOpenLogin?.()}
      />
    );
  }

  if (error) {
    return <ErrorState message={error} onRetry={loadAll} />;
  }

  return (
    <div className="space-y-6">
      {/* Safety Posture Banner */}
      <div className="bg-slate-900 border border-cyan-500/30 rounded-xl p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="text-xs text-slate-300">
          <strong className="text-cyan-400 font-mono">DEFENSIVE PLAYBOOK ENGINE:</strong> Dry-run by default • Strict allowlist • Human approval + plan digest required for mutating steps.
        </div>
        {summary && (
          <div className="flex items-center space-x-4 text-xs font-mono text-slate-400">
            <span>Playbooks: <strong className="text-slate-100">{summary.playbooks_count}</strong></span>
            <span>Pending Approvals: <strong className="text-amber-300">{summary.pending_approvals_count}</strong></span>
            <span>Runs: <strong className="text-slate-100">{summary.runs_count}</strong></span>
          </div>
        )}
      </div>

      {banner && (
        <div className="bg-cyan-500/10 border border-cyan-500/30 text-cyan-300 px-4 py-2 rounded-lg text-xs font-mono flex justify-between">
          <span>{banner}</span>
          <button onClick={() => setBanner(null)} className="underline">dismiss</button>
        </div>
      )}

      {/* Sub-navigation */}
      <div className="flex items-center space-x-2 border-b border-slate-800 pb-3 font-mono text-xs">
        {(['catalog', 'approvals', 'history', 'connectors'] as SubTab[]).map(tab => (
          <button
            key={tab}
            onClick={() => setSubTab(tab)}
            className={`px-3 py-1.5 rounded-lg font-semibold capitalize ${
              subTab === tab ? 'bg-cyan-500 text-slate-950' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {tab === 'catalog'
              ? 'Playbook Catalog'
              : tab === 'approvals'
              ? `Approvals (${approvals.filter(a => a.status === 'PENDING').length})`
              : tab === 'history'
              ? 'Execution History'
              : 'Connectors'}
          </button>
        ))}
      </div>

      {subTab === 'catalog' && (
        <PlaybookCatalogTab
          templates={templates}
          playbooks={playbooks}
          onInstantiate={handleInstantiate}
          onDryRun={handleDryRun}
        />
      )}
      {subTab === 'approvals' && (
        <ApprovalsQueueTab approvals={approvals} onApprove={handleApprove} onReject={handleReject} />
      )}
      {subTab === 'history' && (
        <ExecutionHistoryTab runs={runs} onInspectOutcome={run => setOutcomeRun(run)} />
      )}
      {subTab === 'connectors' && <ConnectorsHealthTab connectors={connectors} />}

      <DryRunPreviewModal
        preview={dryRunPreview}
        onClose={() => setDryRunPreview(null)}
        onRequestApproval={handleRequestApproval}
      />
      <OutcomeTrackerModal
        run={outcomeRun}
        onClose={() => setOutcomeRun(null)}
        onSubmitFeedback={handleSubmitOutcome}
      />
    </div>
  );
}
