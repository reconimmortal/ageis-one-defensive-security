import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  Lock,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import { apiFetch } from '../../utils/apiClient';
import { AuthUser } from '../layout/SidebarShell';

interface BackupArchiveInfo {
  filename: string;
  size_bytes: number;
  modified_at: string;
  sha256_sidecar_present: boolean;
  sha256_verified: boolean | null;
  expected_sha256: string | null;
  actual_sha256: string | null;
}

interface BackupInventoryResponse {
  tenant_id: string;
  mode: string;
  restore_policy: string;
  archives: BackupArchiveInfo[];
}

interface BackupInventoryDashboardProps {
  user: AuthUser | null;
  onOpenLogin: () => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const BackupInventoryDashboard: React.FC<BackupInventoryDashboardProps> = ({
  user,
  onOpenLogin,
}) => {
  const [data, setData] = useState<BackupInventoryResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [authRequired, setAuthRequired] = useState<boolean>(false);
  const [permissionDenied, setPermissionDenied] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const loadInventory = useCallback(async () => {
    setLoading(true);
    setError(null);
    setAuthRequired(false);
    setPermissionDenied(false);
    try {
      const res = await apiFetch('/api/v1/backup/inventory');
      if (res.status === 401) {
        setAuthRequired(true);
        setData(null);
        return;
      }
      if (res.status === 403) {
        setPermissionDenied(true);
        setData(null);
        return;
      }
      if (!res.ok) {
        throw new Error(`Failed to load backup inventory (HTTP ${res.status})`);
      }
      const json: BackupInventoryResponse = await res.json();
      setData(json);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Unable to reach backup inventory endpoint.');
      setData(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadInventory();
  }, [loadInventory, user?.id]);

  if (authRequired) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center space-y-3">
        <Lock className="w-8 h-8 text-amber-400 mx-auto" />
        <h2 className="text-base font-semibold text-slate-100">Authentication Required</h2>
        <p className="text-xs text-slate-400">
          Sign in with an authorized account (<span className="font-mono">audit:read</span>) to view backup inventory.
        </p>
        <button
          onClick={onOpenLogin}
          className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold"
        >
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
        <p className="text-xs text-slate-400">
          Your role does not have <span className="font-mono">audit:read</span> permission to inspect backup archives.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <Database className="w-6 h-6 text-cyan-400" />
            <h1 className="text-xl font-bold text-slate-100">Backup &amp; Recovery Inventory</h1>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Strictly <span className="text-cyan-300 font-medium">read-only</span> archive metadata and SHA-256 verification.
            Restore operations require an isolated human-approved sidecar (no <span className="font-mono">docker exec</span> over HTTP).
          </p>
        </div>

        <div className="flex items-center gap-3">
          {data && (
            <span className="px-2.5 py-1 rounded-full text-xs font-mono bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
              {data.mode} | tenant: {data.tenant_id}
            </span>
          )}
          <button
            onClick={loadInventory}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-lg bg-rose-500/10 border border-rose-500/30 flex items-center gap-2 text-xs text-rose-200">
          <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {loading ? (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center text-xs text-slate-400">
          Loading backup inventory...
        </div>
      ) : !data || data.archives.length === 0 ? (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center text-xs text-slate-400">
          No backup archives found in the configured backups directory.
        </div>
      ) : (
        <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/60 border-b border-slate-800 text-slate-400 uppercase tracking-wider text-[11px]">
                <tr>
                  <th className="px-4 py-3">Archive Filename</th>
                  <th className="px-4 py-3">Size</th>
                  <th className="px-4 py-3">Modified (UTC)</th>
                  <th className="px-4 py-3">SHA-256 Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {data.archives.map((arc) => (
                  <tr key={arc.filename} className="hover:bg-slate-800/40">
                    <td className="px-4 py-3 font-mono text-slate-200">{arc.filename}</td>
                    <td className="px-4 py-3 font-mono text-slate-300">{formatBytes(arc.size_bytes)}</td>
                    <td className="px-4 py-3 text-slate-400">{new Date(arc.modified_at).toLocaleString()}</td>
                    <td className="px-4 py-3">
                      {!arc.sha256_sidecar_present ? (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/30 text-[11px]">
                          <AlertTriangle className="w-3 h-3" /> Missing sidecar
                        </span>
                      ) : arc.sha256_verified ? (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 text-[11px]">
                          <CheckCircle2 className="w-3 h-3" /> Verified
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-rose-500/15 text-rose-300 border border-rose-500/30 text-[11px]">
                          <ShieldAlert className="w-3 h-3" /> Checksum mismatch
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
