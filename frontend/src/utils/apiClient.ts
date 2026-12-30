/**
 * AEGIS ONE — Authenticated API Client
 *
 * Stores short-lived JWT access tokens strictly in memory (never localStorage/sessionStorage)
 * and sends HttpOnly refresh cookies + Double-Submit CSRF headers on rotation.
 * Coordinates refresh and auth state across browser tabs via Web Locks and BroadcastChannel.
 */

let inMemoryAccessToken: string | null = null;
let lastTokenSyncAt = 0;

export type AuthEvent =
  | { type: 'AUTH_TOKEN_UPDATED'; accessToken: string }
  | {
      type: 'AUTH_SESSION_ENDED';
      reason: 'logout' | 'expired' | 'revoked' | 'invalid';
      detail?: string;
    };

type AuthListener = (event: AuthEvent) => void;
const authListeners = new Set<AuthListener>();

const AUTH_CHANNEL_NAME = 'aegis_one_auth_channel';
const REFRESH_LOCK_NAME = 'aegis_one_auth_refresh_lock';

let authChannel: BroadcastChannel | null = null;

function ensureAuthChannel(): BroadcastChannel | null {
  if (typeof BroadcastChannel === 'undefined') return null;
  if (!authChannel) {
    authChannel = new BroadcastChannel(AUTH_CHANNEL_NAME);
    authChannel.onmessage = (msg: MessageEvent<AuthEvent & { ts?: number }>) => {
      const payload = msg.data;
      if (!payload || typeof payload !== 'object') return;
      if (payload.type === 'AUTH_TOKEN_UPDATED' && payload.accessToken) {
        inMemoryAccessToken = payload.accessToken;
        lastTokenSyncAt = payload.ts ?? Date.now();
        emitAuthEvent({ type: 'AUTH_TOKEN_UPDATED', accessToken: payload.accessToken });
      } else if (payload.type === 'AUTH_SESSION_ENDED') {
        inMemoryAccessToken = null;
        lastTokenSyncAt = payload.ts ?? Date.now();
        emitAuthEvent({
          type: 'AUTH_SESSION_ENDED',
          reason: payload.reason,
          detail: payload.detail,
        });
      }
    };
  }
  return authChannel;
}

if (typeof window !== 'undefined') {
  ensureAuthChannel();
}

function emitAuthEvent(event: AuthEvent): void {
  authListeners.forEach((listener) => {
    try {
      listener(event);
    } catch {
      // Isolate listener errors
    }
  });
}

function broadcastAuthEvent(event: AuthEvent): void {
  const ch = ensureAuthChannel();
  if (ch) {
    try {
      ch.postMessage({ ...event, ts: Date.now() });
    } catch {
      // Ignore closed/unsupported channel errors
    }
  }
}

export function subscribeAuthEvents(listener: AuthListener): () => void {
  ensureAuthChannel();
  authListeners.add(listener);
  return () => {
    authListeners.delete(listener);
  };
}

export function setAccessToken(token: string | null): void {
  inMemoryAccessToken = token;
}

export function getAccessToken(): string | null {
  return inMemoryAccessToken;
}

function getCookie(name: string): string | null {
  if (typeof document === 'undefined') return null;
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const match = document.cookie.match(new RegExp(`(?:^|;\\s*)${escaped}=([^;]*)`));
  return match ? decodeURIComponent(match[1]) : null;
}

function clearReadableCsrfCookie(): void {
  if (typeof document === 'undefined') return;
  document.cookie = 'aegis_csrf=; Max-Age=0; path=/; SameSite=Strict';
}

export function hasBrowserSessionHint(): boolean {
  return Boolean(getCookie('aegis_csrf') ?? getCookie('aegis_csrf_token'));
}

export function notifyAuthLogin(accessToken: string): void {
  inMemoryAccessToken = accessToken;
  lastTokenSyncAt = Date.now();
  broadcastAuthEvent({ type: 'AUTH_TOKEN_UPDATED', accessToken });
}

export function notifyAuthLogout(): void {
  inMemoryAccessToken = null;
  lastTokenSyncAt = Date.now();
  clearReadableCsrfCookie();
  broadcastAuthEvent({ type: 'AUTH_SESSION_ENDED', reason: 'logout' });
}

function classifyFailureReason(detail: string): 'expired' | 'revoked' | 'invalid' {
  const lower = detail.toLowerCase();
  if (lower.includes('expired')) return 'expired';
  if (lower.includes('revoked') || lower.includes('reuse')) return 'revoked';
  return 'invalid';
}

async function runExclusiveRefresh(
  waitStartedAt: number,
  tokenBeforeWait: string | null
): Promise<boolean> {
  // Another tab may have already completed a refresh while we awaited the Web Lock.
  if (
    inMemoryAccessToken !== null &&
    (inMemoryAccessToken !== tokenBeforeWait || lastTokenSyncAt >= waitStartedAt)
  ) {
    return true;
  }

  const csrfToken = getCookie('aegis_csrf') ?? getCookie('aegis_csrf_token') ?? '';
  let res: Response;
  try {
    res = await fetch('/api/v1/auth/refresh', {
      method: 'POST',
      credentials: 'include',
      headers: {
        'X-CSRF-Token': csrfToken,
      },
    });
  } catch {
    setAccessToken(null);
    return false;
  }

  if (!res.ok) {
    const errBody = (await res.json().catch(() => ({}))) as { detail?: string };
    const detail = errBody.detail || `Session refresh failed (HTTP ${res.status}).`;
    setAccessToken(null);
    if (res.status === 401 || res.status === 403) {
      clearReadableCsrfCookie();
      const ev: AuthEvent = {
        type: 'AUTH_SESSION_ENDED',
        reason: classifyFailureReason(detail),
        detail,
      };
      broadcastAuthEvent(ev);
      emitAuthEvent(ev);
    }
    return false;
  }

  const data = (await res.json().catch(() => ({}))) as { access_token?: string };
  if (!data.access_token) {
    setAccessToken(null);
    return false;
  }

  inMemoryAccessToken = data.access_token;
  lastTokenSyncAt = Date.now();
  broadcastAuthEvent({ type: 'AUTH_TOKEN_UPDATED', accessToken: data.access_token });
  return true;
}

let inFlightRefresh: Promise<boolean> | null = null;

export async function refreshSession(): Promise<boolean> {
  if (inFlightRefresh) {
    return inFlightRefresh;
  }

  const waitStartedAt = Date.now();
  const tokenBeforeWait = inMemoryAccessToken;

  inFlightRefresh = (async () => {
    if (typeof navigator !== 'undefined' && navigator.locks?.request) {
      return navigator.locks.request(REFRESH_LOCK_NAME, async () =>
        runExclusiveRefresh(waitStartedAt, tokenBeforeWait)
      );
    }
    return runExclusiveRefresh(waitStartedAt, tokenBeforeWait);
  })().finally(() => {
    inFlightRefresh = null;
  });

  return inFlightRefresh;
}

export async function apiFetch(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
  if (!inMemoryAccessToken && hasBrowserSessionHint()) {
    await refreshSession();
  }

  const headers = new Headers(init.headers);
  if (inMemoryAccessToken && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${inMemoryAccessToken}`);
  }

  let res = await fetch(input, {
    ...init,
    headers,
    credentials: 'include',
  });

  if (res.status === 401) {
    const refreshed = await refreshSession();
    if (refreshed && inMemoryAccessToken) {
      headers.set('Authorization', `Bearer ${inMemoryAccessToken}`);
      res = await fetch(input, {
        ...init,
        headers,
        credentials: 'include',
      });
    }
  }

  return res;
}
