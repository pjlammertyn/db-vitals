import { signal, computed } from '@lit-labs/signals';
import type {
  Alarm,
  BaselineBucket,
  CollectorHealthRow,
  HealthStatus,
  NodeId,
  PlaybackPayload,
  SecurityStatus,
  Snapshot,
  Target,
  TargetGroup,
  ThresholdRule,
  TimePreset,
  WorkspaceId,
} from './types';

export const activeWorkspace = signal<WorkspaceId>('fleet');
export const activeGroupId = signal<string | null>(null);
export const activeTargetId = signal<string | null>(null);
export const targetsList = signal<Target[]>([]);
export const groupsList = signal<TargetGroup[]>([]);

export const timeRange = signal<{ fromMs: number; toMs: number; preset: TimePreset }>({
  fromMs: Date.now() - 3600_000,
  toMs: Date.now(),
  preset: '1h',
});

export const isPlaybackMode = signal<boolean>(false);
export const playbackTsMs = signal<number | null>(null);
export const playbackSpeed = signal<1 | 2 | 5 | 10>(1);
export const playbackData = signal<PlaybackPayload | null>(null);

export const currentSnapshot = signal<Snapshot | null>(null);
export const activeAlarms = signal<Alarm[]>([]);
export const selectedNode = signal<NodeId | null>(null);
export const thresholds = signal<Record<string, ThresholdRule>>({});
export const baselines = signal<Record<string, BaselineBucket>>({});
export const collectionHealth = signal<CollectorHealthRow[]>([]);
export const securityStatus = signal<SecurityStatus | null>(null);
export const lastSSEStatus = signal<string>('idle');

export const presetDurationMs: Record<Exclude<TimePreset, 'custom'>, number> = {
  '15m': 15 * 60_000,
  '1h': 3600_000,
  '6h': 6 * 3600_000,
  '24h': 24 * 3600_000,
  '7d': 7 * 24 * 3600_000,
  '30d': 30 * 24 * 3600_000,
  '90d': 90 * 24 * 3600_000,
};

export function setTimePreset(preset: Exclude<TimePreset, 'custom'>): void {
  const now = Date.now();
  timeRange.set({ fromMs: now - presetDurationMs[preset], toMs: now, preset });
}

export const nodeHealth = computed<Record<NodeId, HealthStatus>>(() => {
  const s = currentSnapshot.get();
  if (!s) {
    return {
      clients: 'offline',
      cpu: 'offline',
      memory: 'offline',
      blocking: 'offline',
      background: 'offline',
      io: 'offline',
      system: 'offline',
      services: 'offline',
    };
  }
  const t = thresholds.get();
  const evalMetric = (val: number | undefined, key: string): HealthStatus => {
    const rule = t[key];
    if (val === undefined || !rule || !rule.enabled) return 'healthy';
    const isLt = rule.comparator === 'lt';
    if (isLt ? val <= rule.critValue : val >= rule.critValue) return 'critical';
    if (isLt ? val <= rule.warnValue : val >= rule.warnValue) return 'warning';
    return 'healthy';
  };
  const worst = (...statuses: HealthStatus[]): HealthStatus =>
    statuses.includes('critical')
      ? 'critical'
      : statuses.includes('warning')
        ? 'warning'
        : statuses.includes('offline')
          ? 'offline'
          : 'healthy';

  const alarms = activeAlarms.get();
  const catStatus = (category: string): HealthStatus => {
    const relevant = alarms.filter((a) => a.category === category && a.state === 'active');
    if (relevant.some((a) => a.severity === 'critical' || a.severity === 'high')) return 'critical';
    if (relevant.some((a) => a.severity === 'medium' || a.severity === 'low')) return 'warning';
    return 'healthy';
  };

  return {
    clients: catStatus('session'),
    cpu: worst(evalMetric(s.cpuPct, 'cpu_pct'), catStatus('cpu')),
    memory: worst(
      evalMetric(s.memUsedPct, 'mem_pct'),
      evalMetric(s.pleSec, 'ple_sec'),
      evalMetric(s.memoryGrantsPending, 'memory_grants_pending'),
      catStatus('memory'),
    ),
    blocking: worst(
      evalMetric(s.blockedCount, 'blocked_count'),
      evalMetric(s.maxBlockSec, 'max_block_sec'),
      catStatus('blocking'),
    ),
    background: catStatus('background'),
    io: worst(
      evalMetric(s.ioReadStallMs, 'io_read_stall_ms'),
      evalMetric(s.ioWriteStallMs, 'io_write_stall_ms'),
      catStatus('io'),
    ),
    system: s.hostCpuPct === undefined ? 'offline' : evalMetric(s.hostCpuPct, 'host_cpu_pct'),
    services: catStatus('service'),
  };
});
