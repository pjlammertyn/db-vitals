import {
  activeAlarms,
  currentSnapshot,
  lastSSEStatus,
} from '../state/store';
import { normalizeSnapshot, type Alarm } from '../state/types';

// In-memory bearer token only — never stored in browser storage or URLs.
let inMemoryAuthToken = '';
let activeEventSource: EventSource | null = null;

export function setAuthToken(tok: string): void {
  inMemoryAuthToken = tok.trim();
}

export function getAuthToken(): string {
  return inMemoryAuthToken;
}

const apiBase = (import.meta.env.VITE_API_ORIGIN as string | undefined) || '';

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (inMemoryAuthToken) {
    headers.set('Authorization', `Bearer ${inMemoryAuthToken}`);
  }
  const resp = await fetch(`${apiBase}${path}`, {
    ...init,
    headers,
    credentials: 'include',
  });
  if (!resp.ok) {
    const errText = await resp.text().catch(() => resp.statusText);
    throw new Error(`HTTP ${resp.status}: ${errText}`);
  }
  const ct = resp.headers.get('Content-Type') || '';
  if (ct.includes('application/json')) {
    return (await resp.json()) as T;
  }
  return (await resp.text()) as unknown as T;
}

export function closeSSE(): void {
  if (activeEventSource) {
    activeEventSource.close();
    activeEventSource = null;
  }
  lastSSEStatus.set('closed');
}

// Authenticates SSE using a single-use 30-second ticket from POST /api/v1/auth/sse-ticket.
export async function connectTargetSSE(targetId: string): Promise<void> {
  closeSSE();
  if (!targetId) return;
  // Hydrate latest snapshot immediately so the Overview map does not flash offline before the first SSE frame.
  void apiFetch<{ snapshot?: Record<string, unknown> | null }>(
    `/api/v1/targets/${encodeURIComponent(targetId)}/playback/${Date.now()}`,
  )
    .then((res) => {
      if (res && res.snapshot) {
        currentSnapshot.set(normalizeSnapshot(res.snapshot));
      }
    })
    .catch(() => {
      // Ignore best-effort hydration errors.
    });
  try {
    const res = await apiFetch<{ ticket: string }>('/api/v1/auth/sse-ticket', {
      method: 'POST',
      body: JSON.stringify({ target_id: targetId }),
    });
    const url = `${apiBase}/api/v1/targets/${encodeURIComponent(targetId)}/stream?ticket=${encodeURIComponent(res.ticket)}`;
    const es = new EventSource(url, { withCredentials: true });
    activeEventSource = es;
    lastSSEStatus.set('connected');

    es.addEventListener('snapshot', (ev) => {
      try {
        const parsed = JSON.parse((ev as MessageEvent).data) as Record<string, unknown>;
        currentSnapshot.set(normalizeSnapshot(parsed));
      } catch {
        // Ignore malformed frame.
      }
    });

    es.addEventListener('alarm', (ev) => {
      try {
        const incoming = JSON.parse((ev as MessageEvent).data) as Alarm;
        const list = activeAlarms.get().filter((a) => a.id !== incoming.id);
        if (incoming.state !== 'resolved') {
          list.unshift(incoming);
        }
        activeAlarms.set(list);
      } catch {
        // Ignore malformed frame.
      }
    });

    es.onerror = () => {
      lastSSEStatus.set('reconnecting');
    };
  } catch {
    lastSSEStatus.set('error');
  }
}

export async function downloadWithAuth(path: string, filename: string): Promise<void> {
  const headers = new Headers();
  if (inMemoryAuthToken) {
    headers.set('Authorization', `Bearer ${inMemoryAuthToken}`);
  }
  const resp = await fetch(`${apiBase}${path}`, { headers, credentials: 'include' });
  if (!resp.ok) throw new Error(`Download failed: HTTP ${resp.status}`);
  const blob = await resp.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
