import React, { useState } from 'react';
import { ReportGenerateResponse } from './types';
import { apiFetch } from '../../utils/apiClient';
import { FileText, Download, CheckCircle2, X, Printer } from 'lucide-react';

interface ReportExportModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export const ReportExportModal: React.FC<ReportExportModalProps> = ({
  isOpen,
  onClose,
}) => {
  const [windowHours, setWindowHours] = useState(24);
  const [reportTitle, setReportTitle] = useState('Network Security Assessment');
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<ReportGenerateResponse | null>(null);

  if (!isOpen) return null;

  const handleGenerate = async () => {
    setGenerating(true);
    setError(null);
    try {
      const res = await apiFetch('/api/v1/network/reports/generate', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          window_hours: windowHours,
          title: reportTitle,
          include_sections: ['summary', 'assets', 'traffic', 'threats', 'dns', 'remediation'],
        }),
      });

      if (!res.ok) {
        const errBody = await res.json().catch(() => ({}));
        throw new Error(errBody.detail || `Report generation failed: HTTP ${res.status}`);
      }
      const data = await res.json();
      setReport(data);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Unable to generate report.';
      setReport(null);
      setError(message);
    } finally {
      setGenerating(false);
    }
  };

  const downloadCsv = async (section: string) => {
    if (!report) return;
    setError(null);
    try {
      const res = await apiFetch(
        `/api/v1/network/reports/${encodeURIComponent(report.report_id)}/export/csv?section=${encodeURIComponent(section)}`
      );
      if (!res.ok) {
        const errBody = await res.json().catch(() => ({}));
        throw new Error(errBody.detail || `CSV export failed: HTTP ${res.status}`);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `aegis_network_${section}_${report.report_id}.csv`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Unable to download CSV export.');
    }
  };

  const openPrintableHtml = async () => {
    if (!report) return;
    setError(null);
    try {
      const res = await apiFetch(
        `/api/v1/network/reports/${encodeURIComponent(report.report_id)}/export/pdf`
      );
      if (!res.ok) {
        const errBody = await res.json().catch(() => ({}));
        throw new Error(errBody.detail || `Printable report export failed: HTTP ${res.status}`);
      }
      const htmlText = await res.text();
      const blob = new Blob([htmlText], { type: 'text/html;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      window.open(url, '_blank', 'noopener,noreferrer');
      setTimeout(() => URL.revokeObjectURL(url), 60_000);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Unable to open printable report.');
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-xl w-full p-6 space-y-5 shadow-2xl relative">
        <button
          onClick={onClose}
          className="absolute top-5 right-5 text-slate-400 hover:text-slate-200 transition-colors"
        >
          <X className="w-5 h-5" />
        </button>

        <div className="flex items-center space-x-3">
          <div className="w-10 h-10 rounded-xl bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center text-cyan-400">
            <FileText className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-base font-bold text-slate-100">Export Network Security Report</h2>
            <p className="text-xs text-slate-400 font-mono">
              On-demand executive summary, threat detections, and asset audit
            </p>
          </div>
        </div>

        {!report ? (
          <div className="space-y-4 font-mono text-xs">
            <div>
              <label className="text-slate-300 block mb-1.5 font-semibold">Report Title</label>
              <input
                type="text"
                value={reportTitle}
                onChange={(e) => setReportTitle(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div>
              <label className="text-slate-300 block mb-1.5 font-semibold">Monitoring Window</label>
              <select
                value={windowHours}
                onChange={(e) => setWindowHours(Number(e.target.value))}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:outline-none focus:border-cyan-500"
              >
                <option value={24}>Last 24 Hours (Operational)</option>
                <option value={48}>Last 48 Hours</option>
                <option value={168}>Last 7 Days (Weekly Assessment)</option>
                <option value={720}>Last 30 Days (Monthly Governance)</option>
              </select>
            </div>

            <div className="p-3 bg-slate-950/60 rounded-lg border border-slate-800 text-[11px] text-slate-400 space-y-1">
              <span className="font-semibold text-slate-300 block">Security & Sanitization Controls:</span>
              <div>• Strict server-side tenant isolation enforced.</div>
              <div>• Formula injection prevention applied to all CSV exports (=, +, -, @ neutralized).</div>
              <div>• Cryptographic HMAC-SHA256 signature generated for tamper-evidence.</div>
            </div>

            {error && <div className="text-red-400 text-xs">{error}</div>}

            <div className="flex justify-end space-x-3 pt-2">
              <button
                onClick={onClose}
                className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 font-semibold transition-colors"
              >
                Cancel
              </button>
              <button
                onClick={handleGenerate}
                disabled={generating}
                className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-600 text-slate-950 font-bold transition-colors flex items-center space-x-1.5"
              >
                {generating ? 'Compiling Report...' : 'Generate Assessment'}
              </button>
            </div>
          </div>
        ) : (
          <div className="space-y-4 font-mono text-xs">
            <div className="p-4 bg-emerald-950/20 border border-emerald-500/30 rounded-xl space-y-2">
              <div className="flex items-center space-x-2 text-emerald-400 font-semibold">
                <CheckCircle2 className="w-4 h-4" />
                <span>Report Generated Successfully</span>
              </div>
              <div className="text-slate-300 text-[11px] space-y-0.5">
                <div>Report ID: <span className="text-cyan-400">{report.report_id}</span></div>
                <div>Posture Score: <span className="font-bold text-slate-100">{report.executive_summary?.posture_score} / 100</span></div>
                <div>Evidence Items: <span className="text-slate-200">{report.evidence_count} records</span></div>
                <div>Provenance HMAC: <span className="text-slate-500">{report.hmac_signature.substring(0, 24)}...</span></div>
              </div>
            </div>

            <div className="space-y-2 pt-2">
              <span className="text-slate-300 font-semibold block text-[11px]">Download Export Options:</span>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <button
                  onClick={() => downloadCsv('assets')}
                  className="p-3 bg-slate-950 hover:bg-slate-800/80 border border-slate-800 rounded-lg flex flex-col items-center justify-center text-center transition-colors"
                >
                  <Download className="w-4 h-4 text-cyan-400 mb-1" />
                  <span className="text-slate-200 font-semibold">CSV Assets</span>
                  <span className="text-[9px] text-slate-500">Sanitized</span>
                </button>
                <button
                  onClick={() => downloadCsv('threats')}
                  className="p-3 bg-slate-950 hover:bg-slate-800/80 border border-slate-800 rounded-lg flex flex-col items-center justify-center text-center transition-colors"
                >
                  <Download className="w-4 h-4 text-red-400 mb-1" />
                  <span className="text-slate-200 font-semibold">CSV Threats</span>
                  <span className="text-[9px] text-slate-500">RULE-009–014</span>
                </button>
                <button
                  onClick={openPrintableHtml}
                  className="p-3 bg-slate-950 hover:bg-slate-800/80 border border-slate-800 rounded-lg flex flex-col items-center justify-center text-center transition-colors"
                >
                  <Printer className="w-4 h-4 text-purple-400 mb-1" />
                  <span className="text-slate-200 font-semibold">Printable PDF</span>
                  <span className="text-[9px] text-slate-500">Enterprise Template</span>
                </button>
              </div>
            </div>

            <div className="flex justify-end pt-2">
              <button
                onClick={onClose}
                className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 font-semibold transition-colors"
              >
                Close
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
