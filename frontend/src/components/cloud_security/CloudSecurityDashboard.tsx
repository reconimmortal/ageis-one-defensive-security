import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Cloud,
  Lock,
  Play,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import { apiFetch } from '../../utils/apiClient';
import { AuthUser } from '../layout/SidebarShell';

type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

interface PersistedCloudFinding {
  finding_id: string;
  tenant_id: string;
  assessment_id: string;
  rule_id: string;
  resource_type: string;
  resource_id: string;
  severity: Severity;
  provider: string;
  finding: string;
  evidence: string;
  recommendation: string;
  created_at: string;
}

interface CloudSecurityAssessmentReport {
  assessment_id: string;
  tenant_id: string;
  assessed_at: string;
  provider: string;
  resources_inspected: number;
  findings_count: number;
  posture_score: number;
  findings: PersistedCloudFinding[];
}

interface CloudSecurityHealthResponse {
  status: string;
  domain: string;
  mode: string;
  tenant_id: string;
}

interface CloudSecurityDashboardProps {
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

export const CloudSecurityDashboard: React.FC<CloudSecurityDashboardProps> = ({
  user,
  onOpenLogin,
}) => {
  const [health, setHealth] = useState<CloudSecurityHealthResponse | null>(null);
  const [findings, setFindings] = useState<PersistedCloudFinding[]>([]);
  const [lastReport, setLastReport] = useState<CloudSecurityAssessmentReport | null>(null);
  const [provider, setProvider] = useState<string>('aws');
  const [resourcesJson, setResourcesJson] = useState<string>('[]');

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
      const [hRes, fRes] = await Promise.all([
        apiFetch('/api/v1/cloud-security/health'),
        apiFetch('/api/v1/cloud-security/findings'),
      ]);
      if (hRes.status === 401 || fRes.status === 401) {
        setAuthRequired(true);
        setFindings([]);
        return;
      }
      if (hRes.status === 403 || fRes.status === 403) {
        setPermissionDenied(true);
        setFindings([]);
        return;
      }
      if (!hRes.ok || !fRes.ok) {
        throw new Error(`Failed to load DOM-E data (HTTP ${!hRes.ok ? hRes.status : fRes.status})`);
      }
      setHealth(await hRes.json());
      setFindings(await fRes.json());
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to load DOM-E data');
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

    let parsedResources: Record<string, unknown>[];
    try {
      const obj = JSON.parse(resourcesJson);
      if (!Array.isArray(obj)) {
        setValidationError('Resources must be a JSON array of configuration objects.');
        return;
      }
      parsedResources = obj as Record<string, unknown>[];
    } catch {
      setValidationError('Resources must be valid JSON.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await apiFetch('/api/v1/cloud-security/assessments', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider, resources: parsedResources }),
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
          Sign in to access DOM-E Cloud &amp; Infrastructure Security (CSPM) assessments.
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
            <Cloud className="w-6 h-6 text-cyan-400" />
            <h1 className="text-xl font-bold text-slate-100">DOM-E: Cloud &amp; Infrastructure Security</h1>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Passive configuration-snapshot CSPM analysis. Does not connect to live cloud accounts or modify infrastructure.
          </p>
        </div>
        <div className="flex items-center gap-3">
          {health && (
            <span className="px-2.5 py-1 rounded-full text-xs font-mono bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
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
          <h2 className="text-sm font-semibold text-slate-200">Run Passive CSPM Snapshot Assessment</h2>
          {lastReport && (
            <span className="text-xs font-mono text-cyan-300">
              Posture Score: {lastReport.posture_score}/100 ({lastReport.findings_count} findings)
            </span>
          )}
        </div>
        {validationError && (
          <div className="bg-rose-500/10 border border-rose-500/30 rounded-lg p-3 text-xs text-rose-200">
            {validationError}
          </div>
        )}
        <div className="flex items-center gap-4">
          <label className="text-xs text-slate-400">Provider:</label>
          <select
            value={provider}
            onChange={(e) => setProvider(e.target.value)}
            className="px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200"
          >
            <option value="aws">AWS</option>
            <option value="azure">Azure</option>
            <option value="gcp">GCP</option>
            <option value="kubernetes">Kubernetes</option>
            <option value="generic">Generic</option>
          </select>
        </div>
        <textarea
          rows={3}
          value={resourcesJson}
          onChange={(e) => setResourcesJson(e.target.value)}
          className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono"
        />
        <button
          type="submit"
          disabled={submitting}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold disabled:opacity-50"
        >
          <Play className="w-3.5 h-3.5" />
          {submitting ? 'Analyzing...' : 'Run CSPM Assessment'}
        </button>
      </form>

      <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-3">
        <h2 className="text-sm font-semibold text-slate-200">Persisted CSPM Findings ({findings.length})</h2>
        {loading ? (
          <p className="text-xs text-slate-400 py-4 text-center">Loading DOM-E findings...</p>
        ) : findings.length === 0 ? (
          <div className="py-6 text-center space-y-2">
            <CheckCircle2 className="w-8 h-8 text-emerald-400 mx-auto" />
            <p className="text-sm text-slate-300">No cloud posture findings recorded for this tenant.</p>
          </div>
        ) : (
          <div className="divide-y divide-slate-800">
            {findings.map((f) => (
              <div key={f.finding_id} className="py-3 space-y-1">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono text-cyan-300">
                    {f.rule_id} — {f.resource_type}:{f.resource_id}
                  </span>
                  <span className={`px-2 py-0.5 rounded border text-[11px] font-mono uppercase ${SEVERITY_BADGE[f.severity]}`}>
                    {f.severity}
                  </span>
                </div>
                <p className="text-xs text-slate-300">{f.finding}</p>
                <p className="text-xs text-slate-400">{f.recommendation}</p>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
