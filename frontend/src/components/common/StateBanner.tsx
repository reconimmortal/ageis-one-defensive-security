import React from 'react';
import {
  AlertTriangle,
  Database,
  Info,
  Lock,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';

export const LoadingState: React.FC<{ label?: string }> = ({
  label = 'Loading telemetry from backend...',
}) => (
  <div
    role="status"
    aria-live="polite"
    className="bg-slate-900/60 border border-slate-800 rounded-xl p-10 flex flex-col items-center justify-center text-center space-y-3"
  >
    <RefreshCw className="w-5 h-5 animate-spin text-cyan-400" />
    <p className="text-sm text-slate-300 font-medium">{label}</p>
  </div>
);

export const AuthRequiredState: React.FC<{
  moduleName: string;
  onSignIn: () => void;
  onEnableDemo?: () => void;
}> = ({ moduleName, onSignIn, onEnableDemo }) => (
  <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-8 max-w-2xl mx-auto my-6">
    <div className="flex items-start space-x-4">
      <div className="w-10 h-10 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400 shrink-0">
        <Lock className="w-5 h-5" />
      </div>
      <div className="flex-1 space-y-3">
        <div>
          <span className="inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono font-semibold bg-amber-500/10 text-amber-300 border border-amber-500/30 mb-2">
            HTTP 401 • AUTHENTICATION REQUIRED
          </span>
          <h3 className="text-base font-semibold text-slate-100">
            Sign in to view {moduleName}
          </h3>
          <p className="text-sm text-slate-400 mt-1 leading-relaxed">
            This module enforces tenant-isolated RBAC on the backend. Live records are not displayed until an operator signs in with valid credentials.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3 pt-1">
          <button
            type="button"
            onClick={onSignIn}
            className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300 text-slate-950 text-xs font-semibold transition-colors"
          >
            Sign In to AEGIS ONE
          </button>
          {onEnableDemo && (
            <button
              type="button"
              onClick={onEnableDemo}
              className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 border border-slate-700 text-slate-200 text-xs font-medium transition-colors"
            >
              Preview UI with Demo Data
            </button>
          )}
        </div>
      </div>
    </div>
  </div>
);

export const ErrorState: React.FC<{
  title?: string;
  message: string;
  onRetry?: () => void;
}> = ({ title = 'Unable to load backend data', message, onRetry }) => (
  <div
    role="alert"
    className="bg-rose-950/20 border border-rose-500/30 rounded-xl p-6 flex items-start justify-between gap-4"
  >
    <div className="flex items-start space-x-3">
      <ShieldAlert className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
      <div>
        <h3 className="text-sm font-semibold text-rose-200">{title}</h3>
        <p className="text-xs text-rose-300/80 mt-1 font-mono">{message}</p>
      </div>
    </div>
    {onRetry && (
      <button
        onClick={onRetry}
        className="px-3 py-1.5 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/30 text-rose-200 text-xs font-medium shrink-0 transition-colors"
      >
        Retry
      </button>
    )}
  </div>
);

export const EmptyState: React.FC<{
  title: string;
  description: string;
}> = ({ title, description }) => (
  <div className="bg-slate-900/50 border border-slate-800 rounded-xl p-8 text-center space-y-2">
    <Database className="w-6 h-6 text-slate-500 mx-auto" />
    <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
    <p className="text-xs text-slate-400 max-w-md mx-auto leading-relaxed">{description}</p>
  </div>
);

export const DemoModeBanner: React.FC<{
  onExitDemo: () => void;
  onSignIn?: () => void;
}> = ({ onExitDemo, onSignIn }) => (
  <div className="bg-amber-500/10 border border-amber-500/30 rounded-xl px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
    <div className="flex items-start sm:items-center space-x-2.5">
      <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5 sm:mt-0" />
      <p className="text-xs text-amber-200">
        <strong className="font-semibold">DEMO DATA PREVIEW:</strong> The metrics shown below are synthetic frontend samples, not live backend telemetry.
      </p>
    </div>
    <div className="flex items-center space-x-2 shrink-0">
      {onSignIn && (
        <button
          onClick={onSignIn}
          className="px-2.5 py-1 rounded bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-semibold transition-colors"
        >
          Sign In
        </button>
      )}
      <button
        onClick={onExitDemo}
        className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-medium transition-colors"
      >
        Exit Demo
      </button>
    </div>
  </div>
);

export const InfoBanner: React.FC<{ message: string }> = ({ message }) => (
  <div className="bg-slate-900/70 border border-slate-800 rounded-xl px-4 py-3 flex items-center space-x-2.5 text-xs text-slate-300">
    <Info className="w-4 h-4 text-cyan-400 shrink-0" />
    <span>{message}</span>
  </div>
);
