export type NodeId =
  | 'clients'
  | 'cpu'
  | 'memory'
  | 'blocking'
  | 'background'
  | 'io'
  | 'system'
  | 'services';

export type HealthStatus = 'healthy' | 'warning' | 'critical' | 'offline';
export type TimePreset = '15m' | '1h' | '6h' | '24h' | '7d' | '30d' | '90d' | 'custom';

export type WorkspaceId =
  | 'fleet'
  | 'overview'
  | 'activity'
  | 'waits'
  | 'queries'
  | 'events'
  | 'resources'
  | 'ops'
  | 'audit'
  | 'alarms';

export interface TargetGroup {
  id: string;
  name: string;
  description: string;
  created_at: number;
}

export interface Target {
  id: string;
  group_id?: string;
  name: string;
  engine: 'mssql' | 'postgres';
  platform: string;
  dsn_env_var: string;
  tls_mode: string;
  host_telemetry_kind: string;
  host_endpoint: string;
  host_cred_env_var: string;
  host_key_fingerprint: string;
  poll_interval_s: number;
  enabled: boolean;
  created_at: number;
}

export interface Snapshot {
  targetId?: string;
  target_id?: string;
  tsMs?: number;
  ts_ms?: number;
  cpuPct: number;
  hostCpuPct?: number;
  memUsedPct: number;
  pleSec?: number;
  bufferHitRatio?: number;
  activeSessions: number;
  blockedCount: number;
  maxBlockSec: number;
  ioReadStallMs: number;
  ioWriteStallMs: number;
  batchReqSec: number;
  tempdbUsedMb?: number;
  memoryGrantsPending: number;
  payloadJson?: string;
}

export interface Alarm {
  id: number;
  target_id: string;
  alarm_key: string;
  category: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  state: 'active' | 'snoozed' | 'acknowledged' | 'resolved';
  first_seen_ms: number;
  last_seen_ms: number;
  metric_value?: number;
  threshold_value?: number;
  baseline_value?: number;
  summary: string;
  ack_note?: string;
}

export interface ThresholdRule {
  target_id?: string;
  metric: string;
  comparator: 'gt' | 'lt' | 'baseline_sigma';
  warnValue: number;
  critValue: number;
  durationS: number;
  enabled: boolean;
}

export interface BaselineBucket {
  metric: string;
  day_of_week: number;
  hour_of_day: number;
  sample_count: number;
  mean_val: number;
  stddev_val: number;
  p50_val: number;
  p95_val: number;
  p99_val: number;
}

export interface CollectorHealthRow {
  id: number;
  target_id: string;
  collector_name: string;
  started_at_ms: number;
  duration_ms: number;
  status: string;
  rows_collected: number;
  error_code: string;
  error_message: string;
}

export interface SecurityStatus {
  redactionEnabled: boolean;
  tlsActive: boolean;
  authMode: 'loopback' | 'token' | 'mtls' | 'token+mtls';
  encryptionAtRest: boolean;
  mcpEnabled: boolean;
  unsafeTargetsCount: number;
  lastAuditTsMs?: number;
}

export function normalizeSnapshot(raw: Record<string, unknown> | null): Snapshot | null {
  if (!raw) return null;
  const num = (a: string, b: string, def = 0): number => {
    const v = raw[a] ?? raw[b];
    return typeof v === 'number' ? v : def;
  };
  const optNum = (a: string, b: string): number | undefined => {
    const v = raw[a] ?? raw[b];
    return typeof v === 'number' ? v : undefined;
  };
  return {
    targetId: String(raw['targetId'] ?? raw['target_id'] ?? ''),
    tsMs: num('tsMs', 'ts_ms', Date.now()),
    cpuPct: num('cpuPct', 'cpu_pct'),
    hostCpuPct: optNum('hostCpuPct', 'host_cpu_pct'),
    memUsedPct: num('memUsedPct', 'mem_used_pct'),
    pleSec: optNum('pleSec', 'ple_sec'),
    bufferHitRatio: optNum('bufferHitRatio', 'buffer_hit_ratio'),
    activeSessions: num('activeSessions', 'active_sessions'),
    blockedCount: num('blockedCount', 'blocked_count'),
    maxBlockSec: num('maxBlockSec', 'max_block_sec'),
    ioReadStallMs: num('ioReadStallMs', 'io_read_stall_ms'),
    ioWriteStallMs: num('ioWriteStallMs', 'io_write_stall_ms'),
    batchReqSec: num('batchReqSec', 'batch_req_sec'),
    tempdbUsedMb: optNum('tempdbUsedMb', 'tempdb_used_mb'),
    memoryGrantsPending: num('memoryGrantsPending', 'memory_grants_pending'),
    payloadJson: typeof raw['payload_json'] === 'string' ? raw['payload_json'] : undefined,
  };
}
