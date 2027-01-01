import { signal, computed } from '@lit-labs/signals';

export interface TargetConfig {
  running: boolean;
  preset: string;
  connections: number;
  thinkTimeMs: number;
  targetQps: number;
  selectPct: number;
  insertPct: number;
  updatePct: number;
  deletePct: number;
  reportingPct: number;
  tempdbPct: number;
  blockingEnabled: boolean;
  blockingEverySec: number;
  blockingHoldSec: number;
  blockingVictims: number;
  deadlocksEnabled: boolean;
  deadlocksEverySec: number;
  slowQueryEnabled: boolean;
  slowQueryMs: number;
}

export interface PresetInfo {
  id: string;
  label: string;
  description: string;
  inspiredBy: string;
  config: TargetConfig;
}

export interface OpCounts {
  select: number;
  insert: number;
  update: number;
  delete: number;
  reporting: number;
  tempdb: number;
  slow: number;
}

export interface HistoryPoint {
  tsMs: number;
  qps: number;
  p95Ms: number;
  errors: number;
  activeWorkers: number;
}

export interface EventEntry {
  tsMs: number;
  level: 'info' | 'warn' | 'error';
  message: string;
}

export interface TargetSnapshot {
  id: string;
  label: string;
  engine: 'postgres' | 'mssql';
  schemaName: string;
  configured: boolean;
  connected: boolean;
  status: 'unconfigured' | 'connecting' | 'ready' | 'running' | 'error';
  lastError: string;
  activeWorkers: number;
  qps: number;
  errorsPerSec: number;
  avgLatencyMs: number;
  p95LatencyMs: number;
  totalOps: number;
  totalErrors: number;
  blocksRun: number;
  deadlocksHit: number;
  ops: OpCounts;
  config: TargetConfig;
  history: HistoryPoint[];
  recentEvents: EventEntry[];
}

export interface StatePayload {
  tsMs: number;
  targets: TargetSnapshot[];
  presets: PresetInfo[];
}

export const targets = signal<TargetSnapshot[]>([]);
export const presets = signal<PresetInfo[]>([]);
export const selectedTargetId = signal<string>('postgres');
export const sseStatus = signal<'connecting' | 'live' | 'reconnecting'>('connecting');
export const announcement = signal<string>('');
export const busyAction = signal<string>('');
export const errorBanner = signal<string>('');

export const selectedTarget = computed<TargetSnapshot | null>(() => {
  const list = targets.get();
  const id = selectedTargetId.get();
  return list.find((t) => t.id === id) ?? list[0] ?? null;
});

export const aggregateQps = computed<number>(() =>
  Math.round(targets.get().reduce((sum, t) => sum + (t.qps || 0), 0) * 100) / 100,
);

let stream: EventSource | null = null;
let reconnectTimer: number | null = null;

function applyState(payload: StatePayload) {
  targets.set(payload.targets || []);
  if (payload.presets && payload.presets.length > 0) {
    presets.set(payload.presets);
  }
  const curId = selectedTargetId.get();
  if (payload.targets.length > 0) {
    const cur = payload.targets.find((t) => t.id === curId);
    const firstConfigured = payload.targets.find((t) => t.configured);
    if (!cur || (!cur.configured && firstConfigured)) {
      selectedTargetId.set((firstConfigured ?? payload.targets[0]).id);
    }
  }
}

export function announce(msg: string) {
  announcement.set('');
  window.setTimeout(() => announcement.set(msg), 20);
}

export function connectLoadsimStream() {
  disconnectLoadsimStream();
  sseStatus.set('connecting');
  const es = new EventSource('/api/stream');
  stream = es;

  es.addEventListener('state', (ev) => {
    try {
      const payload = JSON.parse((ev as MessageEvent<string>).data) as StatePayload;
      applyState(payload);
      sseStatus.set('live');
      errorBanner.set('');
    } catch {
      // Ignore malformed frame
    }
  });

  es.onerror = () => {
    sseStatus.set('reconnecting');
    es.close();
    if (stream === es) stream = null;
    if (reconnectTimer === null) {
      reconnectTimer = window.setTimeout(() => {
        reconnectTimer = null;
        connectLoadsimStream();
      }, 2500);
    }
  };
}

export function disconnectLoadsimStream() {
  if (reconnectTimer !== null) {
    window.clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  if (stream) {
    stream.close();
    stream = null;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: {
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...(init?.headers || {}),
    },
  });
  const text = await res.text();
  const data = text ? JSON.parse(text) : {};
  if (!res.ok) {
    throw new Error((data as { error?: string }).error || `Request failed (${res.status})`);
  }
  return data as T;
}

function patchTarget(updated: TargetSnapshot) {
  const list = targets.get();
  const next = list.map((t) => (t.id === updated.id ? updated : t));
  targets.set(next);
}

export async function refreshState() {
  try {
    const payload = await request<StatePayload>('/api/state');
    applyState(payload);
    errorBanner.set('');
  } catch (err) {
    errorBanner.set(err instanceof Error ? err.message : String(err));
  }
}

export async function saveConfig(targetId: string, cfg: TargetConfig): Promise<boolean> {
  busyAction.set(`config:${targetId}`);
  errorBanner.set('');
  try {
    const updated = await request<TargetSnapshot>(`/api/targets/${encodeURIComponent(targetId)}/config`, {
      method: 'PUT',
      body: JSON.stringify(cfg),
    });
    patchTarget(updated);
    announce(`Applied configuration to ${updated.label}.`);
    return true;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    errorBanner.set(msg);
    announce(`Configuration error: ${msg}`);
    return false;
  } finally {
    busyAction.set('');
  }
}

export async function targetAction(targetId: string, action: 'start' | 'stop' | 'reset' | 'trigger/blocking' | 'trigger/deadlock') {
  busyAction.set(`${action}:${targetId}`);
  errorBanner.set('');
  try {
    const updated = await request<TargetSnapshot>(`/api/targets/${encodeURIComponent(targetId)}/${action}`, {
      method: 'POST',
    });
    patchTarget(updated);
    announce(`${action.replace('/', ' ')} sent to ${updated.label}.`);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    errorBanner.set(msg);
    announce(`Action failed: ${msg}`);
  } finally {
    busyAction.set('');
  }
}

export async function applyPreset(targetId: string, presetId: string) {
  busyAction.set(`preset:${targetId}`);
  errorBanner.set('');
  try {
    const updated = await request<TargetSnapshot>(
      `/api/targets/${encodeURIComponent(targetId)}/preset/${encodeURIComponent(presetId)}`,
      { method: 'POST' },
    );
    patchTarget(updated);
    announce(`Loaded preset ${presetId} on ${updated.label}.`);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    errorBanner.set(msg);
    announce(`Preset failed: ${msg}`);
  } finally {
    busyAction.set('');
  }
}

export async function setAllRunning(run: boolean) {
  const configured = targets.get().filter((t) => t.configured);
  await Promise.all(configured.map((t) => targetAction(t.id, run ? 'start' : 'stop')));
}
