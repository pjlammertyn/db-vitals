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

export interface SessionSample {
  ts_ms: number;
  session_id: number;
  blocking_pid: number;
  sql_hash: string;
  wait_category: string;
  wait_event: string;
  database_name: string;
  login_name: string;
  app_name: string;
  host_name: string;
  duration_ms: number;
  cpu_ms: number;
  logical_reads: number;
  tempdb_mb: number;
  mem_grant_kb: number;
  sample_count?: number;
  first_seen_ms?: number;
}

export interface SessionQuerySummary {
  sql_hash: string;
  sql_text: string;
  database_name: string;
  sample_count: number;
  first_seen_ms: number;
  last_seen_ms: number;
  max_duration_ms: number;
  total_cpu_ms: number;
  max_cpu_ms: number;
  max_logical_reads: number;
  max_mem_grant_kb: number;
  max_tempdb_mb: number;
  top_wait_event: string;
  blocked_samples: number;
}

export interface SessionHistorySummary {
  session_id: number;
  from_ms: number;
  to_ms: number;
  total_samples: number;
  distinct_sql: number;
  blocked_samples: number;
  first_seen_ms: number;
  last_seen_ms: number;
  wait_breakdown: Record<string, number>;
}

export interface SessionHistoryResponse {
  summary: SessionHistorySummary;
  queries: SessionQuerySummary[];
  samples: SessionSample[];
}

export interface TableGrowthRow {
  ts_ms: number;
  database_name: string;
  schema_name: string;
  table_name: string;
  row_count: number;
  reserved_mb: number;
  data_mb: number;
  index_mb: number;
  unused_mb: number;
  rows_delta: number;
  reserved_mb_delta: number;
}

export interface IndexUsageRow {
  ts_ms: number;
  database_name: string;
  schema_name: string;
  table_name: string;
  index_name: string;
  reads_delta: number;
  writes_delta: number;
  seeks_delta: number;
  scans_delta: number;
  lookups_delta: number;
  total_reads: number;
  total_writes: number;
  size_mb: number;
}

export interface HistoryPoint {
  ts_ms: number;
  cpu_pct: number;
  mem_used_pct: number;
  active_sessions: number;
  blocked_count: number;
  max_block_sec: number;
  io_read_stall_ms: number;
  io_write_stall_ms: number;
  batch_req_sec: number;
}

export interface ObserverImpact {
  window_s: number;
  collector_runs: number;
  total_collector_ms: number;
  avg_collector_ms: number;
  slowest_collector: string;
  slowest_collector_ms: number;
  collector_queries_sec: number;
  collector_time_pct_core: number;
  self_active_sessions: number;
  total_active_sessions: number;
  self_ash_count: number;
  total_ash_count: number;
  self_blocking_count: number;
  sessions_pct_of_total: number;
  cpu_pct_of_total: number;
  requests_pct_of_total: number;
  logical_reads_pct: number;
  idle_target: boolean;
  verdict: 'negligible' | 'low' | 'moderate' | 'elevated';
}

export interface OverviewWaitSummary {
  wait_category: string;
  wait_time_ms: number;
  pct: number;
}

export interface OverviewFileSummary {
  database_name: string;
  file_id: number;
  file_type: string;
  physical_name: string;
  avg_read_stall_ms: number;
  avg_write_stall_ms: number;
  max_stall_ms: number;
  total_ops: number;
  size_mb: number;
}

export interface OverviewPayload {
  target_id: string;
  ts_ms: number;
  snapshot: Record<string, unknown> | null;
  history: HistoryPoint[];
  top_waits: OverviewWaitSummary[];
  top_files: OverviewFileSummary[];
  tempdb: Record<string, unknown> | null;
  observer_impact: ObserverImpact;
}

export interface PlaybackPayload {
  target_id: string;
  ts_ms: number;
  snapshot: Record<string, unknown> | null;
  alarms: Alarm[];
  waits: Record<string, unknown>[];
  file_io: Record<string, unknown>[];
  tempdb: Record<string, unknown>[];
  memory_grants: Record<string, unknown>[];
  ash_count: number;
  sessions: SessionSample[];
  running_queries: SessionQuerySummary[];
  blocking: SessionSample[];
  history?: HistoryPoint[];
  top_waits?: OverviewWaitSummary[];
  top_files?: OverviewFileSummary[];
  observer_impact?: ObserverImpact;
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
