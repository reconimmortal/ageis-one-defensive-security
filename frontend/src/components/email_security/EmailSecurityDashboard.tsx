import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Lock,
  Mail,
  Play,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import { apiFetch } from '../../utils/apiClient';
import { AuthUser } from '../layout/SidebarShell';

type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

interface PersistedEmailFinding {
  finding_id: string;
  tenant_id: string;
  assessment_id: string;
  indicator: string;
  severity: Severity;
  evidence: string;
  recommendation: string;
  created_at: string;
}

interface EmailSecurityAssessmentReport {
  assessment_id: string;
  tenant_id: string;
  assessed_at: string;
  emails_analyzed: number;
  findings_count: number;
  high_risk_count: number;
  findings: PersistedEmailFinding[];
}

interface EmailSecurityHealthResponse {
  status: string;
  domain: string;
  mode: string;
  tenant_id: string;
}

interface EmailSecurityDashboardProps {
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

export const EmailSecurityDashboard: React.FC<EmailSecurityDashboardProps> = ({
  user,
  onOpenLogin,
}) => {
  const [health, setHealth] = useState<EmailSecurityHealthResponse | null>(null);
  const [findings, setFindings] = useState<PersistedEmailFinding[]>([]);
  const [lastReport, setLastReport] = useState<EmailSecurityAssessmentReport | null>(null);
  const [emailsJson, setEmailsJson] = useState<string>('[]');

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
        apiFetch('/api/v1/email-security/health'),
        apiFetch('/api/v1/email-security/findings'),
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
        throw new Error(`Failed to load DOM-G data (HTTP ${!hRes.ok ? hRes.status : fRes.status})`);
      }
      setHealth(await hRes.json());
      setFindings(await fRes.json());
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to load DOM-G data');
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

    let parsedEmails: Record<string, unknown>[];
    try {
      const obj = JSON.parse(emailsJson);
      if (!Array.isArray(obj)) {
        setValidationError('Emails must be a JSON array of email metadata objects.');
        return;
      }
      parsedEmails = obj as Record<string, unknown>[];
    } catch {
      setValidationError('Emails must be valid JSON.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await apiFetch('/api/v1/email-security/assessments', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ emails: parsedEmails }),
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
          Sign in to access DOM-G Email, Browser &amp; Human Security assessments.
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
            <Mail className="w-6 h-6 text-cyan-400" />
            <h1 className="text-xl font-bold text-slate-100">DOM-G: Email, Browser &amp; Human Security</h1>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Passive metadata-only phishing analysis. Does not access live mailboxes, browse external URLs, or block traffic.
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
          <h2 className="text-sm font-semibold text-slate-200">Run Passive Email Metadata Assessment</h2>
          {lastReport && (
            <span className="text-xs font-mono text-cyan-300">
              Findings: {lastReport.findings_count} ({lastReport.high_risk_count} high-risk)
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
          value={emailsJson}
          onChange={(e) => setEmailsJson(e.target.value)}
          className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono"
        />
        <button
          type="submit"
          disabled={submitting}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold disabled:opacity-50"
        >
          <Play className="w-3.5 h-3.5" />
          {submitting ? 'Analyzing...' : 'Run Email Security Assessment'}
        </button>
      </form>

      <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-3">
        <h2 className="text-sm font-semibold text-slate-200">Persisted Email Security Findings ({findings.length})</h2>
        {loading ? (
          <p className="text-xs text-slate-400 py-4 text-center">Loading DOM-G findings...</p>
        ) : findings.length === 0 ? (
          <div className="py-6 text-center space-y-2">
            <CheckCircle2 className="w-8 h-8 text-emerald-400 mx-auto" />
            <p className="text-sm text-slate-300">No email security findings recorded for this tenant.</p>
          </div>
        ) : (
          <div className="divide-y divide-slate-800">
            {findings.map((f) => (
              <div key={f.finding_id} className="py-3 space-y-1">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono text-cyan-300">{f.indicator.toUpperCase()}</span>
                  <span className={`px-2 py-0.5 rounded border text-[11px] font-mono uppercase ${SEVERITY_BADGE[f.severity]}`}>
                    {f.severity}
                  </span>
                </div>
                <p className="text-xs text-slate-300">{f.evidence}</p>
                <p className="text-xs text-slate-400">{f.recommendation}</p>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
