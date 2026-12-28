/**
 * AEGIS ONE — Authenticated API Client
 *
 * Stores short-lived JWT access tokens strictly in memory (never localStorage/sessionStorage)
 * and sends HttpOnly refresh cookies + Double-Submit CSRF headers on rotation.
 */

let inMemoryAccessToken: string | null = null;

export function setAccessToken(token: string | null): void {
  inMemoryAccessToken = token;
}

export function getAccessToken(): string | null {
  return inMemoryAccessToken;
}

function getCookie(name: string): string | null {
  if (typeof document === 'undefined') return null;
  const match = document.cookie.match(new RegExp(`(^|;\\s*)${name}=([^;]*)`));
  return match ? decodeURIComponent(match[2]) : null;
}

export async function refreshSession(): Promise<boolean> {
  const csrfToken = getCookie('aegis_csrf_token') ?? '';
  const res = await fetch('/api/v1/auth/refresh', {
    method: 'POST',
    credentials: 'include',
    headers: {
      'X-CSRF-Token': csrfToken,
    },
  });
  if (!res.ok) {
    setAccessToken(null);
    return false;
  }
  const data = (await res.json()) as { access_token?: string };
  if (!data.access_token) {
    setAccessToken(null);
    return false;
  }
  setAccessToken(data.access_token);
  return true;
}

export async function apiFetch(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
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
