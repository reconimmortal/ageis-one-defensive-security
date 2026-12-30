import React, { useState } from 'react';
import { AlertTriangle, Lock, MailWarning, Play, ShieldAlert } from 'lucide-react';
import { apiFetch } from '../../utils/apiClient';
import { AuthUser } from '../layout/SidebarShell';

interface ExtractedURL {
  url: string;
  hostname: string;
  scheme: string;
}

interface AttachmentMeta {
  filename: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
}

interface PhishingAnalysisReport {
  subject: string;
  from_header: string;
  reply_to?: string | null;
  from_reply_to_mismatch: boolean;
  received_hops: number;
  auth_results: Record<string, string>;
  auth_disclaimer: string;
  extracted_urls: ExtractedURL[];
  attachments: AttachmentMeta[];
  risk_score: number;
  verdict: 'low_risk' | 'suspicious' | 'high_risk';
  risk_factors: string[];
  offline_only: boolean;
}

interface PhishingLabDashboardProps {
  user: AuthUser | null;
  onOpenLogin: () => void;
}

export const PhishingLabDashboard: React.FC<PhishingLabDashboardProps> = ({ onOpenLogin }) => {
  const [rawEmail, setRawEmail] = useState<string>('');
  const [report, setReport] = useState<PhishingAnalysisReport | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [authRequired, setAuthRequired] = useState<boolean>(false);
  const [permissionDenied, setPermissionDenied] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const loadSample = async () => {
    setError(null);
    setAuthRequired(false);
    setPermissionDenied(false);
    try {
      const res = await apiFetch('/api/v1/phishing-lab/sample');
      if (res.status === 401) {
        setAuthRequired(true);
        return;
      }
      if (res.status === 403) {
        setPermissionDenied(true);
        return;
      }
      if (!res.ok) throw new Error(`Failed to load sample email (HTTP ${res.status})`);
      const data = await res.json();
      setRawEmail(data.raw_email || '');
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Unable to load sample email.');
    }
  };

  const analyze = async () => {
    if (!rawEmail.trim()) return;
    setLoading(true);
    setError(null);
    setAuthRequired(false);
    setPermissionDenied(false);
    try {
      const res = await apiFetch('/api/v1/phishing-lab/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ raw_email: rawEmail }),
      });
      if (res.status === 401) {
        setAuthRequired(true);
        return;
      }
      if (res.status === 403) {
        setPermissionDenied(true);
        return;
      }
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.detail || `Analysis failed (HTTP ${res.status})`);
      }
      setReport(await res.json());
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Error analyzing email.');
    } finally {
      setLoading(false);
    }
  };

  if (authRequired) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center space-y-3">
        <Lock className="w-8 h-8 text-amber-400 mx-auto" />
        <h2 className="text-base font-semibold text-slate-100">Authentication Required</h2>
        <p className="text-xs text-slate-400">
          Sign in with <span className="font-mono">policies:read</span> permission to use the Phishing Investigation Lab.
        </p>
        <button onClick={onOpenLogin} className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold">
          Sign In
        </button>
      </div>
    );
  }

  if (permissionDenied) {
    return (
      <div className="bg-slate-900 border border-rose-500/30 rounded-xl p-8 text-center space-y-2">
        <ShieldAlert className="w-8 h-8 text-rose-400 mx-auto" />
        <h2 className="text-base font-semibold text-slate-100">Access Denied (HTTP 403)</h2>
        <p className="text-xs text-slate-400">Your role lacks permission to access the Phishing Investigation Lab.</p>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <MailWarning className="w-6 h-6 text-cyan-400" />
            <h1 className="text-xl font-bold text-slate-100">Phishing Investigation Lab</h1>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Strictly <span className="text-cyan-300 font-medium">offline</span> RFC 5322 header &amp; artifact analyzer. Never visits URLs or executes attachments.
          </p>
        </div>
        <button
          onClick={loadSample}
          className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700"
        >
          Load Harmless Sample
        </button>
      </div>

      {error && (
        <div className="p-4 rounded-lg bg-rose-500/10 border border-rose-500/30 flex items-center gap-2 text-xs text-rose-200">
          <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
        <label htmlFor="phishing-raw-email" className="block text-xs font-medium text-slate-300">
          Raw Email (Headers + Body)
        </label>
        <textarea
          id="phishing-raw-email"
          value={rawEmail}
          onChange={(e) => setRawEmail(e.target.value)}
          rows={7}
          placeholder="Paste raw RFC 5322 email headers/body or click Load Harmless Sample..."
          className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 focus:border-cyan-500 focus:outline-none text-xs font-mono text-slate-200"
        />
        <div className="flex justify-end">
          <button
            onClick={analyze}
            disabled={loading || !rawEmail.trim()}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold disabled:opacity-50"
          >
            <Play className="w-3.5 h-3.5" />
            {loading ? 'Analyzing...' : 'Analyze Offline'}
          </button>
        </div>
      </div>

      {report && (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-100">{report.subject || '(No Subject)'}</h2>
            <span className="px-2.5 py-1 rounded-full font-mono bg-amber-500/15 text-amber-300 border border-amber-500/30">
              Risk: {report.risk_score}/100 ({report.verdict.toUpperCase()})
            </span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 font-mono">
            <div className="p-2.5 rounded bg-slate-950 border border-slate-800">SPF: {report.auth_results.spf}</div>
            <div className="p-2.5 rounded bg-slate-950 border border-slate-800">DKIM: {report.auth_results.dkim}</div>
            <div className="p-2.5 rounded bg-slate-950 border border-slate-800">DMARC: {report.auth_results.dmarc}</div>
          </div>
          <p className="text-[11px] text-slate-400">{report.auth_disclaimer}</p>
          {report.risk_factors.length > 0 && (
            <ul className="list-disc list-inside space-y-1 text-slate-300">
              {report.risk_factors.map((f) => (
                <li key={f}>{f}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
};
