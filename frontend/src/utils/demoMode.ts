import type { AuthUser } from '../components/layout/SidebarShell';

const LOCAL_HOSTS = new Set(['127.0.0.1', 'localhost']);

interface ViteEnvMeta {
  env?: {
    DEV?: boolean;
    VITE_AEGIS_LOCAL_DEMO?: string;
  };
}

export function isLocalDemoModeEnabled(): boolean {
  const env = (import.meta as ImportMeta & ViteEnvMeta).env;
  if (!env?.DEV) {
    return false;
  }
  if (env.VITE_AEGIS_LOCAL_DEMO !== 'true') {
    return false;
  }
  if (typeof window === 'undefined') {
    return false;
  }
  return LOCAL_HOSTS.has(window.location.hostname);
}

export const DEMO_SYNTHETIC_USER: AuthUser = {
  id: 'demo-synthetic-viewer',
  email: 'demo-viewer@demo.local',
  roles: ['Read-Only Viewer'],
  permissions: [],
  tenant_id: 'demo-synthetic-tenant',
  is_active: true,
};
