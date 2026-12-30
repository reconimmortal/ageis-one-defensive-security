import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Lock,
  Play,
  RefreshCw,
  Shield,
  ShieldAlert,
  Wrench,
} from 'lucide-react';
import { apiFetch } from '../../utils/apiClient';
import { AuthUser } from '../layout/SidebarShell';

type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
type Confidence = 'confirmed' | 'potential';

interface AppSecurityFinding {
  finding_id: string;
  tenant_id: string;
  assessment_id: string;
  rule_id: string;
  severity: Severity;
  confidence: Confidence;
  resource: string;
  evidence: string;
  rationale: string;
  remediation: string;
  created_at: string;
}

interface AppSecurityAssessmentReport {
  assessment_id: string;
  tenant_id: string;
  assessed_at: string;
  total_findings: number;
  findings_by_severity: Record<string, number>;
  findings_by_confidence: Record<string, number>;
  risk_score: number;
  findings: AppSecurityFinding[];
}

interface AppSecurityHealthResponse {
  status: string;
  domain: string;
  mode: string;
  tenant_id: string;
}

interface AppSecurityDashboardProps {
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

export const AppSecurityDashboard: React.FC<AppSecurityDashboardProps> = ({
  user,
  onOpenLogin,
}) => {
  const [health, setHealth] = useState<AppSecurityHealthResponse | null>(null);
  const [findings, setFindings] = useState<AppSecurityFinding[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<AppSecurityFinding | null>(null);
  const [lastReport, setLastReport] = useState<AppSecurityAssessmentReport | null>(null);
  const [severityFilter, setSeverityFilter] = useState<string>('all');

  const [loading, setLoading] = useState<boolean>(true);
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [authRequired, setAuthRequired] = useState<boolean>(false);
  const [permissionDenied, setPermissionDenied] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [validationError, setValidationError] = useState<string | null>(null);

  // Assessment form inputs (no tenant_id field; derived server-side)
  const [pathPrefix, setPathPrefix] = useState<string>('/api/v1');
  const [headersJson, setHeadersJson] = useState<string>('{}');
  const [debugFlag, setDebugFlag] = useState<boolean>(false);
  const [wildcardCors, setWildcardCors] = useState<boolean>(false);
  const [insecureCookies, setInsecureCookies] = useState<boolean>(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    setAuthRequired(false);
    setPermissionDenied(false);

    try {
      const query = severityFilter !== 'all' ? `?severity=${encodeURIComponent(severityFilter)}` : '';
      const [hRes, fRes] = await Promise.all([
        apiFetch('/api/v1/app-security/health'),
        apiFetch(`/api/v1/app-security/findings${query}`),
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
      if (!hRes.ok) {
        throw new Error(`Health check failed (HTTP ${hRes.status})`);
      }
      if (!fRes.ok) {
        throw new Error(`Failed to load findings (HTTP ${fRes.status})`);
      }

      const hData: AppSecurityHealthResponse = await hRes.json();
      const fData: AppSecurityFinding[] = await fRes.json();
      setHealth(hData);
      setFindings(fData);
      if (fData.length > 0 && !selectedFinding) {
        setSelectedFinding(fData[0]);
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to load DOM-D data';
      setError(msg);
    } finally {
      setLoading(false);
    }
  }, [severityFilter, selectedFinding]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleSelectFinding = async (findingId: string) => {
    setError(null);
    try {
      const res = await apiFetch(`/api/v1/app-security/findings/${encodeURIComponent(findingId)}`);
      if (res.status === 401) {
        setAuthRequired(true);
        return;
      }
      if (res.status === 403) {
        setPermissionDenied(true);
        return;
      }
      if (!res.ok) {
        throw new Error(`Failed to fetch finding detail (HTTP ${res.status})`);
      }
      const detail: AppSecurityFinding = await res.json();
      setSelectedFinding(detail);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to load finding detail');
    }
  };

  const handleRunAssessment = async (e: React.FormEvent) => {
    e.preventDefault();
    setValidationError(null);
    setError(null);

    let parsedHeaders: Record<string, string> | null = null;
    if (headersJson.trim()) {
      try {
        const obj = JSON.parse(headersJson);
        if (typeof obj !== 'object' || obj === null || Array.isArray(obj)) {
          setValidationError('Response headers must be a JSON object.');
          return;
        }
        parsedHeaders = obj as Record<string, string>;
      } catch {
        setValidationError('Response headers must be valid JSON.');
        return;
      }
    }

    setSubmitting(true);
    try {
      const res = await apiFetch('/api/v1/app-security/assessments', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          path_prefix: pathPrefix.trim() || null,
          response_headers: parsedHeaders,
          app_config: {
            debug: debugFlag,
            cors_allow_origins: wildcardCors ? ['*'] : [],
            cookie_secure: !insecureCookies,
            cookie_httponly: !insecureCookies,
          },
        }),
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

      const report: AppSecurityAssessmentReport = await res.json();
      setLastReport(report);
      if (report.findings.length > 0) {
        setSelectedFinding(report.findings[0]);
      }
      await loadData();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Assessment request failed');
    } finally {
      setSubmitting(false);
    }
  };

  if (!user || authRequired) {
    return (
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-8 text-center space-y-4">
        <Lock className="w-10 h-10 text-cyan-400 mx-auto" />
        <h2 className="text-lg font-semibold text-slate-100">Authentication Required</h2>
        <p className="text-sm text-slate-400 max-w-md mx-auto">
          Sign in to access DOM-D Application &amp; Web Security assessments and tenant-scoped findings.
        </p>
        <button
          onClick={onOpenLogin}
          className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-medium rounded-lg transition-colors"
        >
          Sign In
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header & Passive Mode Banner */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <Shield className="w-6 h-6 text-cyan-400" />
            <h1 className="text-xl font-bold text-slate-100">DOM-D: Application &amp; Web Security</h1>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Passive, deterministic route posture, security header, configuration, and WAF pattern assessment.
            Remediation is <span className="text-cyan-300 font-medium">guidance-only</span> (no autonomous execution).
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
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700 disabled:opacity-50"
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
            Permission denied. Your role ({user?.roles?.join(', ') || 'unknown'}) lacks the required{' '}
            <code className="font-mono text-xs">policies:read</code> or{' '}
            <code className="font-mono text-xs">policies:manage</code> permission.
          </div>
        </div>
      )}

      {error && (
        <div className="bg-rose-500/10 border border-rose-500/30 rounded-xl p-4 flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
          <div className="text-sm text-rose-200">{error}</div>
        </div>
      )}

      {/* Assessment Submission Form */}
      <form
        onSubmit={handleRunAssessment}
        className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-4"
      >
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-200">Run Passive Assessment</h2>
          {lastReport && (
            <span className="text-xs font-mono text-cyan-300">
              Last Risk Score: {lastReport.risk_score}/100 ({lastReport.total_findings} findings)
            </span>
          )}
        </div>

        {validationError && (
          <div className="bg-rose-500/10 border border-rose-500/30 rounded-lg p-3 text-xs text-rose-200">
            {validationError}
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Route Path Prefix</label>
            <input
              type="text"
              value={pathPrefix}
              onChange={(e) => setPathPrefix(e.target.value)}
              placeholder="/api/v1"
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-100 font-mono"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Response Headers (JSON)</label>
            <input
              type="text"
              value={headersJson}
              onChange={(e) => setHeadersJson(e.target.value)}
              placeholder='{"X-Content-Type-Options": "nosniff"}'
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-100 font-mono"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-6 text-xs text-slate-300">
          <label className="inline-flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={debugFlag}
              onChange={(e) => setDebugFlag(e.target.checked)}
              className="rounded border-slate-600 bg-slate-950"
            />
            <span>app_config.debug = true</span>
          </label>
          <label className="inline-flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={wildcardCors}
              onChange={(e) => setWildcardCors(e.target.checked)}
              className="rounded border-slate-600 bg-slate-950"
            />
            <span>cors_allow_origins = [&quot;*&quot;]</span>
          </label>
          <label className="inline-flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={insecureCookies}
              onChange={(e) => setInsecureCookies(e.target.checked)}
              className="rounded border-slate-600 bg-slate-950"
            />
            <span>Insecure cookie flags</span>
          </label>
        </div>

        <div>
          <button
            type="submit"
            disabled={submitting}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold disabled:opacity-50"
          >
            <Play className="w-3.5 h-3.5" />
            {submitting ? 'Running Assessment...' : 'Run Passive Assessment'}
          </button>
        </div>
      </form>

      {/* Findings List + Detail Split */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="lg:col-span-2 bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200">
              Persisted Findings ({findings.length})
            </h2>
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Info</option>
            </select>
          </div>

          {loading ? (
            <p className="text-xs text-slate-400 py-6 text-center">Loading DOM-D findings...</p>
          ) : findings.length === 0 ? (
            <div className="py-8 text-center space-y-2">
              <CheckCircle2 className="w-8 h-8 text-emerald-400 mx-auto" />
              <p className="text-sm text-slate-300">No findings recorded for this tenant.</p>
              <p className="text-xs text-slate-500">
                Run a passive assessment above to evaluate routes, headers, and configuration.
              </p>
            </div>
          ) : (
            <div className="divide-y divide-slate-800 max-h-96 overflow-y-auto">
              {findings.map((f) => (
                <button
                  key={f.finding_id}
                  type="button"
                  onClick={() => handleSelectFinding(f.finding_id)}
                  className={`w-full text-left py-3 px-3 rounded-lg transition-colors ${
                    selectedFinding?.finding_id === f.finding_id
                      ? 'bg-slate-800/80'
                      : 'hover:bg-slate-800/40'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-mono text-cyan-300">{f.rule_id}</span>
                    <div className="flex items-center gap-2">
                      <span className="text-[11px] font-mono text-slate-400">{f.confidence}</span>
                      <span
                        className={`px-2 py-0.5 rounded border text-[11px] font-mono uppercase ${
                          SEVERITY_BADGE[f.severity]
                        }`}
                      >
                        {f.severity}
                      </span>
                    </div>
                  </div>
                  <p className="text-xs text-slate-300 mt-1 truncate">{f.resource}</p>
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Finding Detail & Guidance-Only Remediation */}
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-200">Finding Detail</h2>
          {!selectedFinding ? (
            <p className="text-xs text-slate-500">Select a finding to inspect evidence and guidance.</p>
          ) : (
            <div className="space-y-3 text-xs">
              <div>
                <span className="text-slate-400">Rule:</span>{' '}
                <span className="font-mono text-cyan-300">{selectedFinding.rule_id}</span>
              </div>
              <div>
                <span className="text-slate-400">Confidence:</span>{' '}
                <span className="font-mono text-slate-200">{selectedFinding.confidence}</span>
              </div>
              <div>
                <span className="text-slate-400">Resource:</span>{' '}
                <span className="font-mono text-slate-200 break-all">{selectedFinding.resource}</span>
              </div>
              <div>
                <p className="text-slate-400 mb-1">Evidence (Redacted):</p>
                <p className="p-2.5 rounded bg-slate-950 border border-slate-800 font-mono text-slate-300 break-words">
                  {selectedFinding.evidence}
                </p>
              </div>
              <div>
                <p className="text-slate-400 mb-1">Rationale:</p>
                <p className="text-slate-300">{selectedFinding.rationale}</p>
              </div>
              <div className="p-3 rounded-lg bg-cyan-500/10 border border-cyan-500/30 space-y-1">
                <div className="flex items-center gap-1.5 text-cyan-300 font-semibold">
                  <Wrench className="w-3.5 h-3.5" />
                  <span>Remediation (Guidance-Only)</span>
                </div>
                <p className="text-slate-200">{selectedFinding.remediation}</p>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
