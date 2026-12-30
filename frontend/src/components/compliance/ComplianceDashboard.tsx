import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FileCheck,
  Lock,
  Play,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import { apiFetch } from '../../utils/apiClient';
import { AuthUser } from '../layout/SidebarShell';

type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

interface PersistedComplianceControl {
  finding_id: string;
  tenant_id: string;
  assessment_id: string;
  control_id: string;
  framework: string;
  title: string;
  status: string;
  severity: Severity;
  evidence: string;
  gap_description: string;
  remediation: string;
  created_at: string;
}

interface ComplianceAssessmentReport {
  assessment_id: string;
  tenant_id: string;
  assessed_at: string;
  framework: string;
  total_controls: number;
  implemented: number;
  partially_implemented: number;
  not_implemented: number;
  compliance_percentage: number;
  controls: PersistedComplianceControl[];
}

interface ComplianceHealthResponse {
  status: string;
  domain: string;
  mode: string;
  tenant_id: string;
}

interface ComplianceDashboardProps {
  user: AuthUser | null;
  onOpenLogin: () => void;
}

const SEVERITY_BADGE: Record<Severity, string> = {
  critical: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
  high: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
  medium: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  low: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
  info: 'bg-slate-500/20 text-slate-300 border-slate-500/40',
};

export const ComplianceDashboard: React.FC<ComplianceDashboardProps> = ({
  user,
  onOpenLogin,
}) => {
  const [health, setHealth] = useState<ComplianceHealthResponse | null>(null);
  const [controls, setControls] = useState<PersistedComplianceControl[]>([]);
  const [lastReport, setLastReport] = useState<ComplianceAssessmentReport | null>(null);
  const [controlsJson, setControlsJson] = useState<string>('{"ID.AM-1": "Asset inventory verified"}');

  const [loading, setLoading] = useState<boolean>(true);
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [authRequired, setAuthRequired] = useState<boolean>(false);
  const [permissionDenied, setPermissionDenied] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [validationError, setValidationError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    setAuthRequired(false);
    setPermissionDenied(false);
    try {
      const [hRes, cRes] = await Promise.all([
        apiFetch('/api/v1/compliance/health'),
        apiFetch('/api/v1/compliance/controls'),
      ]);
      if (hRes.status === 401 || cRes.status === 401) {
        setAuthRequired(true);
        setControls([]);
        return;
      }
      if (hRes.status === 403 || cRes.status === 403) {
        setPermissionDenied(true);
        setControls([]);
        return;
      }
      if (!hRes.ok || !cRes.ok) {
        throw new Error(`Failed to load DOM-M data (HTTP ${!hRes.ok ? hRes.status : cRes.status})`);
      }
      setHealth(await hRes.json());
      setControls(await cRes.json());
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to load DOM-M data');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleRunAssessment = async (e: React.FormEvent) => {
    e.preventDefault();
    setValidationError(null);
    setError(null);

    let parsedControls: Record<string, string>;
    try {
      const obj = JSON.parse(controlsJson);
      if (typeof obj !== 'object' || obj === null || Array.isArray(obj)) {
        setValidationError('Implemented controls must be a JSON object mapping control_id to evidence.');
        return;
      }
      parsedControls = obj as Record<string, string>;
    } catch {
      setValidationError('Implemented controls must be valid JSON.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await apiFetch('/api/v1/compliance/assessments', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ framework: 'nist_csf', implemented_controls: parsedControls }),
      });
      if (res.status === 401) {
        setAuthRequired(true);
        return;
      }
      if (res.status === 403) {
        setPermissionDenied(true);
        return;
      }
      if (res.status === 400 || res.status === 422) {
        const body = await res.json().catch(() => ({}));
        setValidationError(body.detail ? String(body.detail) : `Validation failed (HTTP ${res.status})`);
        return;
      }
      if (!res.ok) {
        throw new Error(`Assessment failed (HTTP ${res.status})`);
      }
      setLastReport(await res.json());
      await loadData();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Assessment failed');
    } finally {
      setSubmitting(false);
    }
  };

  if (authRequired) {
    return (
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-8 text-center space-y-4">
        <Lock className="w-10 h-10 text-cyan-400 mx-auto" />
        <h2 className="text-lg font-semibold text-slate-100">Authentication Required</h2>
        <p className="text-sm text-slate-400 max-w-md mx-auto">
          Sign in to access DOM-M Compliance, Audit &amp; Continuous Governance.
        </p>
        <button
          onClick={onOpenLogin}
          className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-medium rounded-lg"
        >
          Sign In
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <FileCheck className="w-6 h-6 text-cyan-400" />
            <h1 className="text-xl font-bold text-slate-100">DOM-M: Compliance &amp; Governance</h1>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Control mapping &amp; evidence tracking (NIST CSF). Does not constitute legal or regulatory attestation.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          {health && (
            <span className="px-2.5 py-1 rounded-full text-xs font-mono bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 break-all max-w-full">
              {health.mode} | tenant: {health.tenant_id}
            </span>
          )}
          <button
            onClick={loadData}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {permissionDenied && (
        <div className="bg-amber-500/10 border border-amber-500/30 rounded-xl p-4 flex items-start gap-3">
          <ShieldAlert className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
          <div className="text-sm text-amber-200">
            Permission denied for role ({user?.roles?.join(', ') || 'unknown'}).
          </div>
        </div>
      )}

      {error && (
        <div className="bg-rose-500/10 border border-rose-500/30 rounded-xl p-4 flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
          <div className="text-sm text-rose-200">{error}</div>
        </div>
      )}

      <form onSubmit={handleRunAssessment} className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-200">Run Control-Mapping Assessment (NIST CSF)</h2>
          {lastReport && (
            <span className="text-xs font-mono text-cyan-300">
              Coverage: {lastReport.compliance_percentage}% ({lastReport.implemented}/{lastReport.total_controls} implemented)
            </span>
          )}
        </div>
        {validationError && (
          <div className="bg-rose-500/10 border border-rose-500/30 rounded-lg p-3 text-xs text-rose-200">
            {validationError}
          </div>
        )}
        <textarea
          rows={3}
          value={controlsJson}
          onChange={(e) => setControlsJson(e.target.value)}
          className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono"
        />
        <button
          type="submit"
          disabled={submitting}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold disabled:opacity-50"
        >
          <Play className="w-3.5 h-3.5" />
          {submitting ? 'Evaluating...' : 'Run Compliance Assessment'}
        </button>
      </form>

      <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-3">
        <h2 className="text-sm font-semibold text-slate-200">Persisted Control Evaluations ({controls.length})</h2>
        {loading ? (
          <p className="text-xs text-slate-400 py-4 text-center">Loading DOM-M controls...</p>
        ) : controls.length === 0 ? (
          <div className="py-6 text-center space-y-2">
            <CheckCircle2 className="w-8 h-8 text-emerald-400 mx-auto" />
            <p className="text-sm text-slate-300">No compliance evaluations recorded for this tenant.</p>
          </div>
        ) : (
          <div className="divide-y divide-slate-800">
            {controls.map((c) => (
              <div key={c.finding_id} className="py-3 space-y-1">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono text-cyan-300">
                    {c.control_id} — {c.title} ({c.status})
                  </span>
                  <span className={`px-2 py-0.5 rounded border text-[11px] font-mono uppercase ${SEVERITY_BADGE[c.severity]}`}>
                    {c.severity}
                  </span>
                </div>
                <p className="text-xs text-slate-300">{c.evidence || c.gap_description}</p>
                {c.remediation && <p className="text-xs text-slate-400">{c.remediation}</p>}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
