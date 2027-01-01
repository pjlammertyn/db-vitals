import { LitElement, html, svg } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { SignalWatcher } from '@lit-labs/signals';
import { apiFetch } from '../api/client';
import {
  activeTargetId,
  activeWorkspace,
  currentSnapshot,
  isPlaybackMode,
  nodeHealth,
  playbackData,
  playbackTsMs,
} from '../state/store';
import {
  normalizeSnapshot,
  type HealthStatus,
  type HistoryPoint,
  type ObserverImpact,
  type OverviewFileSummary,
  type OverviewPayload,
  type OverviewWaitSummary,
  type Snapshot,
  type WorkspaceId,
} from '../state/types';

function clamp(v: number, min = 0, max = 100): number {
  if (!Number.isFinite(v)) return min;
  return Math.max(min, Math.min(max, v));
}

function statusRank(st: HealthStatus): number {
  switch (st) {
    case 'critical': return 3;
    case 'warning': return 2;
    case 'healthy': return 1;
    default: return 0;
  }
}

function statusColor(st: HealthStatus): string {
  switch (st) {
    case 'healthy': return 'var(--status-healthy)';
    case 'warning': return 'var(--status-warning)';
    case 'critical': return 'var(--status-critical)';
    default: return 'var(--status-offline)';
  }
}

function stallStatus(ms: number): HealthStatus {
  if (ms >= 30) return 'critical';
  if (ms >= 15) return 'warning';
  return 'healthy';
}

function worstStatus(...items: HealthStatus[]): HealthStatus {
  let best: HealthStatus = 'offline';
  let rank = -1;
  for (const s of items) {
    const r = statusRank(s);
    if (r > rank) {
      rank = r;
      best = s;
    }
  }
  return best;
}

function parsePayloadNums(raw?: string): Record<string, number> {
  if (!raw || raw === '{}') return {};
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    const out: Record<string, number> = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v === 'number' && Number.isFinite(v)) {
        out[k] = v;
      }
    }
    return out;
  } catch {
    return {};
  }
}

function baseFileName(path: string): string {
  if (!path) return 'file';
  const parts = path.split(/[\\/]/);
  return parts[parts.length - 1] || path;
}

function pipeSpeedSec(value: number, maxRef: number): string {
  const ratio = maxRef > 0 ? clamp(value / maxRef, 0, 1) : 0;
  // Faster animation under higher throughput (3.2s idle → 0.55s busy).
  return `${(3.2 - ratio * 2.65).toFixed(2)}s`;
}

function sparkPath(values: number[], width = 88, height = 28): string {
  if (values.length < 2) return '';
  let maxV = 0;
  for (const v of values) {
    if (Number.isFinite(v) && v > maxV) maxV = v;
  }
  if (maxV <= 0) {
    const y = height - 4;
    return `M 0 ${y} L ${width} ${y}`;
  }
  const padY = 3;
  const usableH = height - padY * 2;
  const step = width / (values.length - 1);
  return values
    .map((v, i) => {
      const x = (i * step).toFixed(1);
      const y = (height - padY - clamp(v / maxV, 0, 1) * usableH).toFixed(1);
      return `${i === 0 ? 'M' : 'L'} ${x} ${y}`;
    })
    .join(' ');
}

function toHistoryPoint(s: Snapshot): HistoryPoint {
  return {
    ts_ms: s.tsMs ?? Date.now(),
    cpu_pct: s.cpuPct,
    mem_used_pct: s.memUsedPct,
    active_sessions: s.activeSessions,
    blocked_count: s.blockedCount,
    max_block_sec: s.maxBlockSec,
    io_read_stall_ms: s.ioReadStallMs,
    io_write_stall_ms: s.ioWriteStallMs,
    batch_req_sec: s.batchReqSec,
  };
}

function summarizeClientFiles(rows: Record<string, unknown>[]): OverviewFileSummary[] {
  const latest = new Map<string, Record<string, unknown>>();
  for (const r of rows) {
    const db = String(r['database_name'] ?? '');
    const id = Number(r['file_id'] ?? 0);
    const key = `${db}:${id}`;
    const prev = latest.get(key);
    if (!prev || Number(r['ts_ms'] ?? 0) >= Number(prev['ts_ms'] ?? 0)) {
      latest.set(key, r);
    }
  }
  const out: OverviewFileSummary[] = [];
  for (const r of latest.values()) {
    const rd = Number(r['reads_delta'] ?? 0);
    const wr = Number(r['writes_delta'] ?? 0);
    const avgR = rd > 0 ? Number(r['read_stall_ms_delta'] ?? 0) / rd : 0;
    const avgW = wr > 0 ? Number(r['write_stall_ms_delta'] ?? 0) / wr : 0;
    out.push({
      database_name: String(r['database_name'] ?? ''),
      file_id: Number(r['file_id'] ?? 0),
      file_type: String(r['file_type'] ?? ''),
      physical_name: String(r['physical_name'] ?? ''),
      avg_read_stall_ms: avgR,
      avg_write_stall_ms: avgW,
      max_stall_ms: Math.max(avgR, avgW),
      total_ops: rd + wr,
      size_mb: Number(r['size_mb'] ?? 0),
    });
  }
  out.sort((a, b) => b.max_stall_ms - a.max_stall_ms || b.total_ops - a.total_ops);
  return out.slice(0, 6);
}

@customElement('arch-map')
export class ArchMap extends SignalWatcher(LitElement) {
  @state() private overview: OverviewPayload | null = null;
  @state() private liveHistory: HistoryPoint[] = [];

  private loadedTarget = '';
  private lastSnapTs = 0;
  private pollTimer: number | null = null;
  private fetchSeq = 0;

  createRenderRoot() {
    return this;
  }

  override connectedCallback() {
    super.connectedCallback();
    this.pollTimer = window.setInterval(() => {
      if (!isPlaybackMode.get() && activeTargetId.get()) {
        void this.loadOverview(activeTargetId.get()!);
      }
    }, 10_000);
  }

  override disconnectedCallback() {
    if (this.pollTimer !== null) {
      window.clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    super.disconnectedCallback();
  }

  private async loadOverview(targetId: string) {
    if (!targetId) return;
    const seq = ++this.fetchSeq;
    try {
      const data = await apiFetch<OverviewPayload>(
        `/api/v1/targets/${encodeURIComponent(targetId)}/overview`,
      );
      if (seq !== this.fetchSeq || activeTargetId.get() !== targetId) return;
      this.overview = data;
      if (Array.isArray(data.history) && data.history.length > 0) {
        this.liveHistory = data.history.slice(-60);
      }
    } catch {
      // Keep last good overview state on transient errors.
    }
  }

  private drill(ws: WorkspaceId) {
    activeWorkspace.set(ws);
  }

  private onKeyDrill(ev: KeyboardEvent, ws: WorkspaceId) {
    if (ev.key === 'Enter' || ev.key === ' ') {
      ev.preventDefault();
      this.drill(ws);
    }
  }

  private renderPipe(opts: {
    label: string;
    rateText: string;
    selfText?: string;
    values: number[];
    status: HealthStatus;
    dir: 'right' | 'left';
    speedRef: number;
    currentVal: number;
  }) {
    const stroke = statusColor(opts.status);
    const d = sparkPath(opts.values);
    const speed = pipeSpeedSec(opts.currentVal, opts.speedRef);
    return html`
      <div class="flow-pipe-unit">
        <span class="flow-pipe-label">${opts.label}</span>
        <div
          class="flow-pipe status-${opts.status} ${opts.dir === 'left' ? 'is-left' : ''}"
          style="--pipe-speed: ${speed}"
        >
          <div class="flow-pipe-chevrons"></div>
          ${d
            ? svg`
              <svg class="flow-pipe-spark" viewBox="0 0 88 28" preserveAspectRatio="none" aria-hidden="true">
                <path d=${d} fill="none" stroke=${stroke} stroke-width="1.6" vector-effect="non-scaling-stroke" />
              </svg>
            `
            : ''}
        </div>
        <span class="flow-pipe-rate">${opts.rateText}</span>
        ${opts.selfText ? html`<span class="flow-pipe-self">${opts.selfText}</span>` : ''}
      </div>
    `;
  }

  private renderDonut(cpuPct: number, selfCpuOfTotalPct: number, cpuStatus: HealthStatus) {
    const total = clamp(cpuPct, 0, 100);
    const selfSlice = total > 0 ? clamp((total * clamp(selfCpuOfTotalPct, 0, 100)) / 100, 0, total) : 0;
    const workloadSlice = Math.max(0, total - selfSlice);
    const r = 40;
    const c = 2 * Math.PI * r;
    const workloadLen = (workloadSlice / 100) * c;
    const selfLen = (selfSlice / 100) * c;
    const workloadColor = statusColor(cpuStatus);

    return html`
      <div class="gauge-donut-wrap">
        <svg class="gauge-donut" viewBox="0 0 108 108" role="img" aria-label="CPU usage ${total.toFixed(1)} percent, db-vitals ${selfSlice.toFixed(2)} percent">
          <circle cx="54" cy="54" r=${r} fill="none" stroke="var(--bg-surface)" stroke-width="12" />
          ${workloadLen > 0.1
            ? svg`
              <circle
                cx="54" cy="54" r=${r}
                fill="none"
                stroke=${workloadColor}
                stroke-width="12"
                stroke-dasharray="${workloadLen.toFixed(2)} ${c.toFixed(2)}"
                stroke-linecap="butt"
                transform="rotate(-90 54 54)"
              />
            `
            : ''}
          ${selfLen > 0.1
            ? svg`
              <circle
                cx="54" cy="54" r=${r}
                fill="none"
                stroke="var(--observer-accent)"
                stroke-width="12"
                stroke-dasharray="${Math.max(selfLen, 1.5).toFixed(2)} ${c.toFixed(2)}"
                stroke-dashoffset="${(-workloadLen).toFixed(2)}"
                transform="rotate(-90 54 54)"
              />
            `
            : ''}
          <text x="54" y="51" text-anchor="middle" fill="var(--text-main)" font-size="18" font-weight="700">${total.toFixed(1)}%</text>
          <text x="54" y="66" text-anchor="middle" fill="var(--observer-accent)" font-size="9.5" font-weight="600">self ${selfCpuOfTotalPct.toFixed(1)}%</text>
        </svg>
        <div class="gauge-legend">
          <span class="gauge-legend-item">
            <span style="display:inline-block;width:8px;height:8px;border-radius:2px;background:${workloadColor}"></span>
            Workload
          </span>
          <span class="gauge-legend-item">
            <span class="observer-dot"></span>
            db-vitals
          </span>
        </div>
      </div>
    `;
  }

  private renderObserverStrip(impact: ObserverImpact | null) {
    if (!impact) {
      return html`
        <div class="observer-strip">
          <span class="observer-dot"></span>
          <span class="muted">Calculating db-vitals self-impact…</span>
        </div>
      `;
    }
    const blockOk = impact.self_blocking_count === 0;
    const reqSuffix = impact.idle_target ? ' (idle DB)' : '';
    return html`
      <div class="observer-strip" role="region" aria-label="db-vitals self-impact attribution">
        <span class="observer-verdict verdict-${impact.verdict}">
          <span class="observer-dot"></span>
          db-vitals impact: ${impact.verdict}
        </span>
        <span class="observer-metric">
          CPU: <strong>${impact.cpu_pct_of_total.toFixed(2)}%</strong> of DB CPU
          (${impact.collector_time_pct_core.toFixed(2)}% of 1 core)
        </span>
        <span class="observer-metric">
          Requests: <strong>${impact.requests_pct_of_total.toFixed(1)}%</strong>
          (${impact.collector_queries_sec.toFixed(2)} polls/s${reqSuffix})
        </span>
        <span class="observer-metric">
          Sessions (ASH): <strong>${impact.sessions_pct_of_total.toFixed(1)}%</strong>
          (${impact.self_ash_count}/${impact.total_ash_count})
        </span>
        <span class="observer-metric">
          Logical Reads: <strong>${impact.logical_reads_pct.toFixed(2)}%</strong>
        </span>
        <span class="observer-metric ${blockOk ? 'is-ok' : 'is-bad'}">
          Blocking by db-vitals: <strong>${impact.self_blocking_count}</strong>
        </span>
        <span class="observer-metric">
          Poll Cost: <strong>${impact.avg_collector_ms.toFixed(1)} ms</strong> avg
          ${impact.slowest_collector
            ? html`· slowest: <strong>${impact.slowest_collector}</strong> (${impact.slowest_collector_ms} ms)`
            : ''}
        </span>
        <button class="btn observer-link" @click=${() => this.drill('alarms')}>Collection Health</button>
      </div>
    `;
  }

  override render() {
    const tid = activeTargetId.get() || '';
    if (tid && tid !== this.loadedTarget) {
      this.loadedTarget = tid;
      this.overview = null;
      this.liveHistory = [];
      this.lastSnapTs = 0;
      if (!isPlaybackMode.get()) {
        void this.loadOverview(tid);
      }
    }

    const playback = isPlaybackMode.get();
    const pb = playback ? playbackData.get() : null;
    const liveSnap = currentSnapshot.get();
    const nh = nodeHealth.get();

    // Maintain live sparkline buffer on incoming SSE snapshots.
    if (!playback && liveSnap && liveSnap.tsMs && liveSnap.tsMs !== this.lastSnapTs) {
      this.lastSnapTs = liveSnap.tsMs;
      const lastHist = this.liveHistory[this.liveHistory.length - 1];
      if (!lastHist || liveSnap.tsMs > lastHist.ts_ms) {
        this.liveHistory = [...this.liveHistory.slice(-59), toHistoryPoint(liveSnap)];
      }
    }

    const s: Snapshot | null = playback
      ? normalizeSnapshot(pb?.snapshot ?? null)
      : liveSnap ?? normalizeSnapshot(this.overview?.snapshot ?? null);

    const history: HistoryPoint[] = playback
      ? (pb?.history ?? [])
      : (this.liveHistory.length > 0 ? this.liveHistory : (this.overview?.history ?? []));

    const topWaits: OverviewWaitSummary[] = playback
      ? (pb?.top_waits ?? [])
      : (this.overview?.top_waits ?? []);

    const topFiles: OverviewFileSummary[] = playback
      ? ((pb?.top_files && pb.top_files.length > 0) ? pb.top_files : summarizeClientFiles(pb?.file_io ?? []))
      : (this.overview?.top_files ?? []);

    const impact: ObserverImpact | null = playback
      ? (pb?.observer_impact ?? null)
      : (this.overview?.observer_impact ?? null);

    const pNums = parsePayloadNums(s?.payloadJson);
    const readStall = s?.ioReadStallMs ?? 0;
    const writeStall = s?.ioWriteStallMs ?? 0;
    const ioStatus: HealthStatus = !s
      ? 'offline'
      : worstStatus(nh.io, stallStatus(Math.max(readStall, writeStall)));

    const blockStatus: HealthStatus = !s
      ? 'offline'
      : s.blockedCount >= 3 || s.maxBlockSec >= 10
        ? 'critical'
        : s.blockedCount > 0
          ? 'warning'
          : nh.blocking;

    const clientsStatus: HealthStatus = !s
      ? 'offline'
      : worstStatus(nh.clients, blockStatus);

    const memStatus: HealthStatus = !s
      ? 'offline'
      : worstStatus(
          nh.memory,
          s.memUsedPct >= 92 ? 'critical' : s.memUsedPct >= 82 ? 'warning' : 'healthy',
          s.memoryGrantsPending > 0 ? 'warning' : 'healthy',
        );

    const cpuStatus: HealthStatus = !s
      ? 'offline'
      : worstStatus(
          nh.cpu,
          s.cpuPct >= 90 ? 'critical' : s.cpuPct >= 75 ? 'warning' : 'healthy',
        );

    // Automatic bottleneck spotlight picks the most severe/pressured stage.
    type StageId = 'clients' | 'cpu' | 'memory' | 'io';
    const stages: { id: StageId; label: string; reason: string; status: HealthStatus; score: number; ws: WorkspaceId }[] = [
      {
        id: 'clients',
        label: 'Blocking / Locks',
        reason: s && s.blockedCount > 0 ? `${s.blockedCount} blocked (${s.maxBlockSec.toFixed(1)}s)` : 'no blocking',
        status: blockStatus,
        score: s ? s.blockedCount * 25 + s.maxBlockSec * 3 : 0,
        ws: 'events',
      },
      {
        id: 'cpu',
        label: 'SQL Engine & CPU',
        reason: s ? `${s.cpuPct.toFixed(1)}% CPU` : 'offline',
        status: cpuStatus,
        score: s ? s.cpuPct : 0,
        ws: 'waits',
      },
      {
        id: 'memory',
        label: 'Memory & Buffers',
        reason: s
          ? s.memoryGrantsPending > 0
            ? `${s.memoryGrantsPending} grants pending`
            : `${s.memUsedPct.toFixed(1)}% used`
          : 'offline',
        status: memStatus,
        score: s ? s.memUsedPct * 0.8 + s.memoryGrantsPending * 30 : 0,
        ws: 'resources',
      },
      {
        id: 'io',
        label: 'Storage & I/O',
        reason: s ? `R ${readStall.toFixed(1)} / W ${writeStall.toFixed(1)} ms` : 'offline',
        status: ioStatus,
        score: s ? Math.max(readStall, writeStall) * 3.5 : 0,
        ws: 'resources',
      },
    ];
    stages.sort((a, b) => statusRank(b.status) - statusRank(a.status) || b.score - a.score);
    const bottleneck = stages[0];
    const hasPressure = bottleneck && (bottleneck.status === 'critical' || bottleneck.status === 'warning');

    const reqSeries = history.map((h) => h.batch_req_sec);
    const blkSeries = history.map((h) => h.blocked_count);
    const memSeries = history.map((h) => h.mem_used_pct);
    const grantSeries = history.map((h) => h.active_sessions);
    const wrStallSeries = history.map((h) => h.io_write_stall_ms);
    const rdStallSeries = history.map((h) => h.io_read_stall_ms);

    const activeTotal = s?.activeSessions ?? 0;
    const selfSessions = impact?.self_active_sessions ?? pNums['self_active_sessions'] ?? 0;
    const selfSessPct = impact?.sessions_pct_of_total ?? (activeTotal > 0 ? clamp((selfSessions / activeTotal) * 100) : 0);
    const selfCpuPct = impact?.cpu_pct_of_total ?? 0;
    const selfReqPct = impact?.requests_pct_of_total ?? 0;
    const selfReadsPct = impact?.logical_reads_pct ?? 0;

    const totalConns = pNums['total_connections'];
    const selfConns = pNums['self_connections'];
    const writeMBs = pNums['write_mb_s'];
    const readMBs = pNums['read_mb_s'];
    const writeIOPS = pNums['write_iops'];
    const readIOPS = pNums['read_iops'];
    const bchr = s?.bufferHitRatio;
    const ple = s?.pleSec;
    const tempUsedMB = s?.tempdbUsedMb ?? 0;

    const workloadBarPct = activeTotal > 0 ? clamp(100 - selfSessPct, 0, 100) : 0;
    const selfBarPct = activeTotal > 0 ? clamp(selfSessPct, 0, 100) : 0;

    const wrPipeLabel = writeMBs !== undefined && writeMBs > 0
      ? `W ${writeStall.toFixed(1)} ms · ${writeMBs.toFixed(1)} MB/s`
      : writeIOPS !== undefined && writeIOPS > 0
        ? `W ${writeStall.toFixed(1)} ms · ${writeIOPS.toFixed(0)} IOPS`
        : `W ${writeStall.toFixed(1)} ms`;
    const rdPipeLabel = readMBs !== undefined && readMBs > 0
      ? `R ${readStall.toFixed(1)} ms · ${readMBs.toFixed(1)} MB/s`
      : readIOPS !== undefined && readIOPS > 0
        ? `R ${readStall.toFixed(1)} ms · ${readIOPS.toFixed(0)} IOPS`
        : `R ${readStall.toFixed(1)} ms`;

    return html`
      <div class="card flow-card">
        <div class="flow-header">
          <h2>Live Database Data-Flow Overview</h2>
          ${playback && playbackTsMs.get() !== null
            ? html`<span class="playback-pill">PLAYBACK @ ${new Date(playbackTsMs.get()!).toLocaleTimeString()}</span>`
            : ''}
          <span class="spacer"></span>
          ${s
            ? html`
              <button
                class="bottleneck-badge sev-${hasPressure ? bottleneck.status : 'healthy'}"
                @click=${() => this.drill(hasPressure ? bottleneck.ws : 'waits')}
                title="Click to jump to the responsible workspace"
              >
                ${hasPressure
                  ? `Bottleneck: ${bottleneck.label} · ${bottleneck.reason}`
                  : 'All stages balanced · no active bottleneck'}
              </button>
            `
            : html`<span class="bottleneck-badge">Waiting for target telemetry…</span>`}
        </div>

        ${this.renderObserverStrip(impact)}

        <div class="flow-grid">
          <!-- Column 1: Clients & Locks -->
          <div
            class="flow-col status-${clientsStatus} ${hasPressure && bottleneck.id === 'clients' ? 'is-bottleneck' : ''}"
            role="button"
            tabindex="0"
            @click=${() => this.drill(s && s.blockedCount > 0 ? 'events' : 'activity')}
            @keydown=${(e: KeyboardEvent) => this.onKeyDrill(e, s && s.blockedCount > 0 ? 'events' : 'activity')}
          >
            <div class="flow-col-head">
              <span class="flow-col-title">Clients &amp; Locks</span>
              <span class="flow-status-tag status-${clientsStatus}">${clientsStatus}</span>
            </div>
            <div class="flow-kpi-row">
              <span class="flow-kpi-val">${s ? activeTotal : '—'}</span>
              <span class="flow-kpi-sub">active sessions</span>
            </div>
            <div class="meter-row">
              <div class="meter-head">
                <span>Workload vs db-vitals</span>
                <strong>${selfSessPct.toFixed(1)}% self</strong>
              </div>
              <div class="meter-track" title="Workload vs db-vitals share">
                <div class="meter-fill status-accent" style="width:${workloadBarPct.toFixed(1)}%"></div>
                <div class="meter-fill-self" style="width:${selfBarPct.toFixed(1)}%"></div>
              </div>
            </div>
            <div class="flow-stat-box ${s && s.blockedCount >= 3 ? 'is-crit' : s && s.blockedCount > 0 ? 'is-warn' : ''}">
              <span>Blocked Sessions</span>
              <strong>${s ? `${s.blockedCount} (${s.maxBlockSec.toFixed(1)}s)` : '—'}</strong>
            </div>
            ${totalConns !== undefined
              ? html`
                <div class="flow-stat-box">
                  <span>Open Connections</span>
                  <strong>${totalConns} (${selfConns ?? 0} self)</strong>
                </div>
              `
              : ''}
            <button
              type="button"
              class="flow-sub-strip"
              @click=${(e: Event) => {
                e.stopPropagation();
                this.drill('ops');
              }}
            >
              <span>Services / Agent / HA</span>
              <span class="flow-status-tag status-${nh.services}">${nh.services}</span>
            </button>
          </div>

          <!-- Pipe 1 <-> 2 -->
          <div
            class="flow-pipe-col"
            role="button"
            tabindex="0"
            @click=${() => this.drill('activity')}
            @keydown=${(e: KeyboardEvent) => this.onKeyDrill(e, 'activity')}
            title="Inspect Activity & ASH"
          >
            ${this.renderPipe({
              label: 'Requests →',
              rateText: s ? `${s.batchReqSec.toFixed(1)} req/s` : '—',
              selfText: impact ? `db-vitals ${selfReqPct.toFixed(1)}%` : undefined,
              values: reqSeries,
              status: s ? (cpuStatus === 'critical' ? 'warning' : 'healthy') : 'offline',
              dir: 'right',
              speedRef: 250,
              currentVal: s?.batchReqSec ?? 0,
            })}
            ${this.renderPipe({
              label: '← Blocking',
              rateText: s ? `${s.blockedCount} blk · ${s.maxBlockSec.toFixed(1)}s` : '—',
              selfText: impact ? `${impact.self_blocking_count} self blk` : undefined,
              values: blkSeries,
              status: blockStatus,
              dir: 'left',
              speedRef: 5,
              currentVal: s?.blockedCount ?? 0,
            })}
          </div>

          <!-- Column 2: SQL Engine & CPU -->
          <div
            class="flow-col status-${cpuStatus} ${hasPressure && bottleneck.id === 'cpu' ? 'is-bottleneck' : ''}"
            role="button"
            tabindex="0"
            @click=${() => this.drill('waits')}
            @keydown=${(e: KeyboardEvent) => this.onKeyDrill(e, 'waits')}
          >
            <div class="flow-col-head">
              <span class="flow-col-title">SQL Engine &amp; CPU</span>
              <span class="flow-status-tag status-${cpuStatus}">${cpuStatus}</span>
            </div>
            ${this.renderDonut(s?.cpuPct ?? 0, selfCpuPct, cpuStatus)}
            <div class="meter-row">
              <div class="meter-head">
                <span>Host OS CPU</span>
                <strong>${s?.hostCpuPct !== undefined ? `${s.hostCpuPct.toFixed(1)}%` : 'off'}</strong>
              </div>
              <div class="meter-track">
                <div
                  class="meter-fill status-${s?.hostCpuPct !== undefined ? nh.system : 'offline'}"
                  style="width:${s?.hostCpuPct !== undefined ? clamp(s.hostCpuPct).toFixed(1) : '0'}%"
                ></div>
              </div>
            </div>
            <div class="wait-mini-list">
              ${topWaits.length > 0
                ? topWaits.slice(0, 3).map(
                    (w) => html`
                      <div class="meter-row">
                        <div class="meter-head">
                          <span>${w.wait_category}</span>
                          <strong>${w.pct.toFixed(0)}%</strong>
                        </div>
                        <div class="meter-track">
                          <div class="meter-fill status-accent" style="width:${clamp(w.pct).toFixed(1)}%"></div>
                        </div>
                      </div>
                    `,
                  )
                : html`<span class="muted" style="font-size:0.72rem">No wait deltas yet</span>`}
            </div>
          </div>

          <!-- Pipe 2 <-> 3 -->
          <div
            class="flow-pipe-col"
            role="button"
            tabindex="0"
            @click=${() => this.drill('resources')}
            @keydown=${(e: KeyboardEvent) => this.onKeyDrill(e, 'resources')}
            title="Inspect Memory & Grants"
          >
            ${this.renderPipe({
              label: 'Cache →',
              rateText: bchr !== undefined ? `Hit ${bchr.toFixed(1)}%` : s ? `Mem ${s.memUsedPct.toFixed(0)}%` : '—',
              values: memSeries,
              status: bchr !== undefined ? (bchr < 90 ? 'critical' : bchr < 96 ? 'warning' : 'healthy') : memStatus,
              dir: 'right',
              speedRef: 100,
              currentVal: s?.batchReqSec ?? 0,
            })}
            ${this.renderPipe({
              label: '← Grants / Reads',
              rateText: s ? `${s.memoryGrantsPending} pending` : '—',
              selfText: impact ? `reads ${selfReadsPct.toFixed(1)}% self` : undefined,
              values: grantSeries,
              status: s ? (s.memoryGrantsPending > 0 ? 'warning' : 'healthy') : 'offline',
              dir: 'left',
              speedRef: 25,
              currentVal: s?.activeSessions ?? 0,
            })}
          </div>

          <!-- Column 3: Memory & Buffers -->
          <div
            class="flow-col status-${memStatus} ${hasPressure && bottleneck.id === 'memory' ? 'is-bottleneck' : ''}"
            role="button"
            tabindex="0"
            @click=${() => this.drill('resources')}
            @keydown=${(e: KeyboardEvent) => this.onKeyDrill(e, 'resources')}
          >
            <div class="flow-col-head">
              <span class="flow-col-title">Memory &amp; Buffers</span>
              <span class="flow-status-tag status-${memStatus}">${memStatus}</span>
            </div>
            <div class="meter-row">
              <div class="meter-head">
                <span>Memory Used</span>
                <strong>${s ? `${s.memUsedPct.toFixed(1)}%` : '—'}</strong>
              </div>
              <div class="meter-track">
                <div
                  class="meter-fill status-${s && s.memUsedPct >= 92 ? 'critical' : s && s.memUsedPct >= 82 ? 'warning' : 'healthy'}"
                  style="width:${s ? clamp(s.memUsedPct).toFixed(1) : '0'}%"
                ></div>
              </div>
            </div>
            <div class="meter-row">
              <div class="meter-head">
                <span>Buffer Cache Hit</span>
                <strong>${bchr !== undefined ? `${bchr.toFixed(1)}%` : '—'}</strong>
              </div>
              <div class="meter-track">
                <div
                  class="meter-fill status-${bchr !== undefined ? (bchr < 90 ? 'critical' : bchr < 96 ? 'warning' : 'healthy') : 'offline'}"
                  style="width:${bchr !== undefined ? clamp(bchr).toFixed(1) : '0'}%"
                ></div>
              </div>
            </div>
            ${ple !== undefined
              ? html`
                <div class="meter-row">
                  <div class="meter-head">
                    <span>Page Life Expectancy</span>
                    <strong>${Math.round(ple)} s</strong>
                  </div>
                  <div class="meter-track">
                    <div
                      class="meter-fill status-${ple < 150 ? 'critical' : ple < 300 ? 'warning' : 'healthy'}"
                      style="width:${clamp((ple / 600) * 100).toFixed(1)}%"
                    ></div>
                  </div>
                </div>
              `
              : ''}
            <div class="flow-stat-box ${s && s.memoryGrantsPending > 0 ? 'is-warn' : ''}">
              <span>Memory Grants Pending</span>
              <strong>${s ? s.memoryGrantsPending : '—'}</strong>
            </div>
          </div>

          <!-- Pipe 3 <-> 4 -->
          <div
            class="flow-pipe-col"
            role="button"
            tabindex="0"
            @click=${() => this.drill('resources')}
            @keydown=${(e: KeyboardEvent) => this.onKeyDrill(e, 'resources')}
            title="Inspect File I/O & TempDB"
          >
            ${this.renderPipe({
              label: 'Writes →',
              rateText: s ? wrPipeLabel : '—',
              values: wrStallSeries,
              status: s ? stallStatus(writeStall) : 'offline',
              dir: 'right',
              speedRef: 40,
              currentVal: writeStall + (writeIOPS ?? 0) * 0.2,
            })}
            ${this.renderPipe({
              label: '← Reads',
              rateText: s ? rdPipeLabel : '—',
              values: rdStallSeries,
              status: s ? stallStatus(readStall) : 'offline',
              dir: 'left',
              speedRef: 40,
              currentVal: readStall + (readIOPS ?? 0) * 0.2,
            })}
          </div>

          <!-- Column 4: Storage, Log & TempDB -->
          <div
            class="flow-col status-${ioStatus} ${hasPressure && bottleneck.id === 'io' ? 'is-bottleneck' : ''}"
            role="button"
            tabindex="0"
            @click=${() => this.drill('resources')}
            @keydown=${(e: KeyboardEvent) => this.onKeyDrill(e, 'resources')}
          >
            <div class="flow-col-head">
              <span class="flow-col-title">Storage, Log &amp; TempDB</span>
              <span class="flow-status-tag status-${ioStatus}">${ioStatus}</span>
            </div>
            <div class="meter-row">
              <div class="meter-head">
                <span>TempDB / Temp Bytes</span>
                <strong>${s ? `${tempUsedMB.toFixed(1)} MB` : '—'}</strong>
              </div>
              <div class="meter-track">
                <div
                  class="meter-fill status-${tempUsedMB > 4096 ? 'warning' : 'accent'}"
                  style="width:${s ? clamp((tempUsedMB / Math.max(tempUsedMB, 512)) * 100, tempUsedMB > 0 ? 6 : 0, 100).toFixed(1) : '0'}%"
                ></div>
              </div>
            </div>
            <div class="disk-bar-list">
              ${topFiles.length > 0
                ? topFiles.slice(0, 4).map((f) => {
                    const st = stallStatus(f.max_stall_ms);
                    const pct = f.max_stall_ms > 0 ? clamp((f.max_stall_ms / 40) * 100, 8, 100) : Math.min(25, f.total_ops > 0 ? 18 : 4);
                    return html`
                      <div class="disk-bar-row" title="${f.database_name} · ${f.physical_name} (${f.file_type})">
                        <div class="disk-bar-head">
                          <span class="disk-bar-name">${baseFileName(f.physical_name)}</span>
                          <span class="disk-bar-stall status-${st}">
                            ${f.max_stall_ms > 0 ? `${f.max_stall_ms.toFixed(1)} ms` : `${f.total_ops} ops`}
                          </span>
                        </div>
                        <div class="meter-track">
                          <div class="meter-fill status-${st}" style="width:${pct.toFixed(1)}%"></div>
                        </div>
                      </div>
                    `;
                  })
                : html`<span class="muted" style="font-size:0.72rem">Waiting for file I/O deltas…</span>`}
            </div>
          </div>
        </div>

        <div class="flow-legend">
          <span>Click any column or flow pipe to drill into its workspace.</span>
          <span class="gauge-legend-item">
            <span class="observer-dot"></span>
            Violet segments = load attributed directly to <code>db-vitals</code> (tagged via connection app name)
          </span>
        </div>
      </div>
    `;
  }
}
