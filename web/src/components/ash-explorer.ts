import { LitElement, html, nothing, svg } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { SignalWatcher } from '@lit-labs/signals';
import { activeTargetId, isPlaybackMode, playbackData, playbackTsMs, timeRange } from '../state/store';
import type {
  SessionHistoryResponse,
  SessionHistorySummary,
  SessionQuerySummary,
  SessionSample,
} from '../state/types';
import { apiFetch, downloadWithAuth } from '../api/client';
import type { DataTableColumn } from './dv-data-table-helper';

const DIMS = ['wait_category', 'wait_event', 'sql_hash', 'database_name', 'login_name', 'app_name', 'host_name'];
const EMPTY_SQL_HASH = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
const WAIT_COLORS: Record<string, string> = {
  CPU: '#2da44e',
  IO: '#0969da',
  Lock: '#cf222e',
  Memory: '#8250df',
  Network: '#bf8700',
  Latch: '#d97706',
  Other: '#6e7781',
};
const SERIES_PALETTE = ['#0969da', '#2da44e', '#d97706', '#8250df', '#cf222e', '#0e8a8a', '#bf8700', '#6e7781'];
const ASH_BIN_COUNT = 60;
const ASH_MAX_SERIES = 7;

interface PlanSummary {
  id: number;
  plan_kind: string;
  plan_format: string;
}

interface SqlMeta {
  first_seen_ms?: number;
  last_seen_ms?: number;
  database_name?: string;
}

interface AshRow {
  key: string;
  count: number;
}

@customElement('ash-explorer')
export class AshExplorer extends SignalWatcher(LitElement) {
  createRenderRoot() {
    return this;
  }

  @state() private tab: 'ash' | 'sessions' = 'ash';
  @state() private groupBy = 'wait_category';
  @state() private filter = '';
  @state() private top: AshRow[] = [];
  @state() private total = 0;
  @state() private buckets: Record<string, Record<string, number>> = {};
  @state() private hoveredBinInfo = '';
  @state() private sessions: SessionSample[] = [];
  @state() private selectedSession: SessionSample | null = null;
  @state() private detailTab: 'queries' | 'samples' = 'queries';
  @state() private historyLoading = false;
  @state() private historyError = '';
  @state() private historySummary: SessionHistorySummary | null = null;
  @state() private historyQueries: SessionQuerySummary[] = [];
  @state() private historySamples: SessionSample[] = [];
  @state() private selectedSqlHash = '';
  @state() private sqlLoading = false;
  @state() private sqlDetail = '';
  @state() private sqlMeta: SqlMeta | null = null;
  @state() private sqlError = '';
  @state() private plans: PlanSummary[] = [];
  @state() private reproScript = '';
  @state() private actionStatus = '';

  private detailRequestSeq = 0;
  private sqlRequestSeq = 0;
  private loadedTargetId = '';
  private loadedRangeKey = '';

  override connectedCallback() {
    super.connectedCallback();
    void this.load();
  }

  private isEmptyHash(hash: string): boolean {
    return !hash || hash === EMPTY_SQL_HASH;
  }

  private formatTimestamp(ms?: number): string {
    if (!ms || !Number.isFinite(ms)) return '—';
    return new Date(ms).toLocaleString();
  }

  private formatNumber(val: number): string {
    return Number.isFinite(val) ? val.toLocaleString() : '0';
  }

  private sqlPreview(text: string): string {
    const clean = text.replace(/\s+/g, ' ').trim();
    return clean || '—';
  }

  private ashColumns(): DataTableColumn<AshRow>[] {
    return [
      { id: 'key', label: this.groupBy, defaultWidth: 260, render: (r) => r.key || '(none)', title: (r) => r.key || '(none)' },
      { id: 'count', label: 'Samples', defaultWidth: 110, type: 'number', align: 'end', render: (r) => this.formatNumber(r.count) },
      {
        id: 'share',
        label: 'Share %',
        defaultWidth: 110,
        type: 'number',
        align: 'end',
        sortValue: (r) => (this.total > 0 ? (r.count / this.total) * 100 : 0),
        render: (r) => `${this.total > 0 ? ((r.count / this.total) * 100).toFixed(1) : '0.0'}%`,
      },
    ];
  }

  private sessionColumns(): DataTableColumn<SessionSample>[] {
    return [
      {
        id: 'session_id',
        label: 'Session',
        defaultWidth: 95,
        type: 'number',
        align: 'end',
        render: (s) => html`<span style="color:var(--accent);font-weight:600">${s.session_id}</span>`,
      },
      {
        id: 'blocking_pid',
        label: 'Blocking',
        defaultWidth: 95,
        type: 'number',
        align: 'end',
        render: (s) => (s.blocking_pid > 0 ? html`<span class="badge badge-critical">${s.blocking_pid}</span>` : 0),
      },
      { id: 'wait_category', label: 'Category', defaultWidth: 105 },
      { id: 'wait_event', label: 'Wait Event', defaultWidth: 190 },
      { id: 'database_name', label: 'Database', defaultWidth: 130 },
      { id: 'login_name', label: 'Login', defaultWidth: 130 },
      { id: 'app_name', label: 'App', defaultWidth: 130 },
      { id: 'duration_ms', label: 'Duration ms', defaultWidth: 110, type: 'number', align: 'end', render: (s) => this.formatNumber(s.duration_ms) },
      { id: 'cpu_ms', label: 'CPU ms', defaultWidth: 95, type: 'number', align: 'end', render: (s) => this.formatNumber(s.cpu_ms) },
      { id: 'logical_reads', label: 'Reads', defaultWidth: 100, type: 'number', align: 'end', render: (s) => this.formatNumber(s.logical_reads) },
      {
        id: 'sample_count',
        label: 'Samples',
        defaultWidth: 90,
        type: 'number',
        align: 'end',
        sortValue: (s) => s.sample_count ?? 1,
        render: (s) => this.formatNumber(s.sample_count ?? 1),
      },
      {
        id: 'sql_hash',
        label: 'SQL Hash',
        defaultWidth: 130,
        render: (s) => (this.isEmptyHash(s.sql_hash) ? '—' : html`<span class="detail-hash">${s.sql_hash.slice(0, 12)}</span>`),
        title: (s) => s.sql_hash || '',
      },
    ];
  }

  private historyQueryColumns(): DataTableColumn<SessionQuerySummary>[] {
    return [
      {
        id: 'sql_text',
        label: 'SQL Preview',
        defaultWidth: 320,
        render: (q) => (q.sql_hash ? this.sqlPreview(q.sql_text) || '(SQL text unavailable)' : '(Idle / no SQL captured)'),
        title: (q) => q.sql_text || '(Idle / no SQL captured)',
        searchValue: (q) => `${q.sql_text} ${q.sql_hash}`,
      },
      { id: 'database_name', label: 'Database', defaultWidth: 120 },
      { id: 'sample_count', label: 'Samples', defaultWidth: 90, type: 'number', align: 'end', render: (q) => this.formatNumber(q.sample_count) },
      { id: 'max_duration_ms', label: 'Max Dur ms', defaultWidth: 105, type: 'number', align: 'end', render: (q) => this.formatNumber(q.max_duration_ms) },
      { id: 'max_cpu_ms', label: 'Max CPU ms', defaultWidth: 105, type: 'number', align: 'end', render: (q) => this.formatNumber(q.max_cpu_ms) },
      { id: 'max_logical_reads', label: 'Max Reads', defaultWidth: 105, type: 'number', align: 'end', render: (q) => this.formatNumber(q.max_logical_reads) },
      { id: 'top_wait_event', label: 'Top Wait', defaultWidth: 170 },
      { id: 'blocked_samples', label: 'Blocked', defaultWidth: 85, type: 'number', align: 'end', render: (q) => q.blocked_samples },
      {
        id: 'last_seen_ms',
        label: 'Last Seen',
        defaultWidth: 170,
        type: 'date',
        render: (q) => this.formatTimestamp(q.last_seen_ms),
      },
      {
        id: 'sql_hash',
        label: 'SQL Hash',
        defaultWidth: 125,
        render: (q) => (q.sql_hash ? html`<span class="detail-hash">${q.sql_hash.slice(0, 12)}</span>` : '—'),
        title: (q) => q.sql_hash || '',
      },
    ];
  }

  private historySampleColumns(): DataTableColumn<SessionSample>[] {
    return [
      { id: 'ts_ms', label: 'Captured At', defaultWidth: 170, type: 'date', render: (s) => this.formatTimestamp(s.ts_ms) },
      { id: 'wait_category', label: 'Category', defaultWidth: 100 },
      { id: 'wait_event', label: 'Wait Event', defaultWidth: 180 },
      {
        id: 'blocking_pid',
        label: 'Blocking',
        defaultWidth: 90,
        type: 'number',
        align: 'end',
        render: (s) => (s.blocking_pid > 0 ? html`<span class="badge badge-critical">${s.blocking_pid}</span>` : 0),
      },
      { id: 'database_name', label: 'Database', defaultWidth: 120 },
      { id: 'duration_ms', label: 'Dur ms', defaultWidth: 90, type: 'number', align: 'end', render: (s) => this.formatNumber(s.duration_ms) },
      { id: 'cpu_ms', label: 'CPU ms', defaultWidth: 90, type: 'number', align: 'end', render: (s) => this.formatNumber(s.cpu_ms) },
      { id: 'logical_reads', label: 'Reads', defaultWidth: 95, type: 'number', align: 'end', render: (s) => this.formatNumber(s.logical_reads) },
      { id: 'mem_grant_kb', label: 'Grant KB', defaultWidth: 95, type: 'number', align: 'end', render: (s) => this.formatNumber(s.mem_grant_kb) },
      {
        id: 'tempdb_mb',
        label: 'TempDB MB',
        defaultWidth: 100,
        type: 'number',
        align: 'end',
        render: (s) => Number(s.tempdb_mb ?? 0).toFixed(2),
      },
      {
        id: 'sql_hash',
        label: 'SQL Hash',
        defaultWidth: 125,
        render: (s) => (this.isEmptyHash(s.sql_hash) ? '—' : html`<span class="detail-hash">${s.sql_hash.slice(0, 12)}</span>`),
        title: (s) => s.sql_hash || '',
      },
    ];
  }

  private async load() {
    const tid = activeTargetId.get();
    if (!tid) return;
    const tr = timeRange.get();
    this.loadedTargetId = tid;
    this.loadedRangeKey = `${tr.fromMs}:${tr.toMs}`;
    if (this.tab === 'ash') {
      const res = await apiFetch<{
        total: number;
        top: AshRow[];
        buckets?: Record<string, Record<string, number>>;
      }>(
        `/api/v1/targets/${encodeURIComponent(tid)}/ash?from=${tr.fromMs}&to=${tr.toMs}&group_by=${encodeURIComponent(this.groupBy)}&filter=${encodeURIComponent(this.filter)}`,
      ).catch(() => ({ total: 0, top: [], buckets: {} }));
      this.total = res.total;
      this.top = res.top || [];
      this.buckets = res.buckets || {};
      this.hoveredBinInfo = '';
    } else {
      const res = await apiFetch<{ sessions: SessionSample[] }>(
        `/api/v1/targets/${encodeURIComponent(tid)}/sessions`,
      ).catch(() => ({ sessions: [] }));
      this.sessions = res.sessions || [];
      if (this.selectedSession) {
        const sid = this.selectedSession.session_id;
        const latest = this.sessions.find((row) => row.session_id === sid);
        if (latest) {
          this.selectedSession = latest;
        }
        await this.loadSessionHistory(tid, sid);
      }
    }
  }

  private clearSelection() {
    this.detailRequestSeq++;
    this.sqlRequestSeq++;
    this.selectedSession = null;
    this.detailTab = 'queries';
    this.historyLoading = false;
    this.historyError = '';
    this.historySummary = null;
    this.historyQueries = [];
    this.historySamples = [];
    this.selectedSqlHash = '';
    this.sqlLoading = false;
    this.sqlDetail = '';
    this.sqlMeta = null;
    this.sqlError = '';
    this.plans = [];
    this.reproScript = '';
    this.actionStatus = '';
  }

  private async selectSession(s: SessionSample) {
    this.selectedSession = s;
    this.detailTab = 'queries';
    this.historySummary = null;
    this.historyQueries = [];
    this.historySamples = [];
    this.historyError = '';
    this.reproScript = '';
    this.actionStatus = '';
    const tid = activeTargetId.get();
    if (!tid) return;

    await Promise.all([
      this.loadSessionHistory(tid, s.session_id),
      this.loadSqlDetail(tid, s.sql_hash),
    ]);
  }

  private async loadSessionHistory(tid: string, sessionId: number) {
    const reqId = ++this.detailRequestSeq;
    const tr = timeRange.get();
    this.historyLoading = true;
    this.historyError = '';
    try {
      const res = await apiFetch<SessionHistoryResponse>(
        `/api/v1/targets/${encodeURIComponent(tid)}/sessions/${sessionId}/history?from=${tr.fromMs}&to=${tr.toMs}`,
      );
      if (reqId !== this.detailRequestSeq) return;
      this.historySummary = res.summary;
      this.historyQueries = res.queries || [];
      this.historySamples = res.samples || [];
    } catch (err) {
      if (reqId !== this.detailRequestSeq) return;
      this.historyError = err instanceof Error ? err.message : 'Unable to load session history.';
    } finally {
      if (reqId === this.detailRequestSeq) {
        this.historyLoading = false;
      }
    }
  }

  private async loadSqlDetail(tid: string, rawHash: string) {
    const reqId = ++this.sqlRequestSeq;
    const normHash = this.isEmptyHash(rawHash) ? '' : rawHash;
    this.selectedSqlHash = normHash;
    this.sqlDetail = '';
    this.sqlMeta = null;
    this.sqlError = '';
    this.plans = [];
    this.reproScript = '';
    this.actionStatus = '';

    if (!normHash) {
      this.sqlLoading = false;
      this.sqlError = 'No SQL text captured for this session sample.';
      return;
    }

    this.sqlLoading = true;
    try {
      const res = await apiFetch<{
        sql?: { sql_text?: string; first_seen_ms?: number; last_seen_ms?: number; database_name?: string };
        plans?: PlanSummary[];
      }>(`/api/v1/targets/${encodeURIComponent(tid)}/sql/${encodeURIComponent(normHash)}`);
      if (reqId !== this.sqlRequestSeq) return;
      this.sqlDetail = res.sql?.sql_text ?? '';
      this.sqlMeta = res.sql
        ? {
            first_seen_ms: res.sql.first_seen_ms,
            last_seen_ms: res.sql.last_seen_ms,
            database_name: res.sql.database_name,
          }
        : null;
      this.plans = res.plans || [];
      if (!this.sqlDetail) {
        this.sqlError = 'No SQL text captured for this hash.';
      }
    } catch (err) {
      if (reqId !== this.sqlRequestSeq) return;
      this.sqlError = err instanceof Error ? err.message : 'Unable to load SQL details.';
    } finally {
      if (reqId === this.sqlRequestSeq) {
        this.sqlLoading = false;
      }
    }
  }

  private async fetchSessionPlan() {
    const tid = activeTargetId.get();
    if (!tid || !this.selectedSqlHash) return;
    this.actionStatus = 'Fetching execution plan...';
    try {
      await apiFetch(`/api/v1/targets/${encodeURIComponent(tid)}/sql/${encodeURIComponent(this.selectedSqlHash)}/fetch-plan`, {
        method: 'POST',
        body: JSON.stringify({ actual: false }),
      });
      await this.loadSqlDetail(tid, this.selectedSqlHash);
      this.actionStatus = 'Execution plan refreshed.';
    } catch (err) {
      this.actionStatus = err instanceof Error ? `Plan fetch failed: ${err.message}` : 'Plan fetch failed.';
    }
  }

  private async copySessionRepro() {
    const tid = activeTargetId.get();
    if (!tid || !this.selectedSqlHash) return;
    try {
      const res = await apiFetch<{ script: string; redacted?: boolean }>(
        `/api/v1/targets/${encodeURIComponent(tid)}/sql/${encodeURIComponent(this.selectedSqlHash)}/repro`,
      );
      this.reproScript = res.script;
      await navigator.clipboard?.writeText(res.script).catch(() => undefined);
      this.actionStatus = res.redacted === false ? 'Repro script copied (unredacted).' : 'Redacted repro script copied.';
    } catch (err) {
      this.actionStatus = err instanceof Error ? `Repro export failed: ${err.message}` : 'Repro export failed.';
    }
  }

  private applyCrossFilter(dim: string, val: string) {
    if (!val || val === 'Other') return;
    const pairs = this.filter
      .split(',')
      .map((p) => p.trim())
      .filter(Boolean);
    const next: string[] = [];
    let replaced = false;
    for (const pair of pairs) {
      const sep = pair.indexOf(':');
      if (sep > 0 && pair.slice(0, sep) === dim) {
        if (!replaced) {
          next.push(`${dim}:${val}`);
          replaced = true;
        }
      } else {
        next.push(pair);
      }
    }
    if (!replaced) {
      next.push(`${dim}:${val}`);
    }
    this.filter = next.join(',');
    void this.load();
  }

  private clearAshFilter() {
    this.filter = '';
    void this.load();
  }

  private seriesColor(key: string, idx: number): string {
    if (key === 'Other') return '#6e7781';
    if (this.groupBy === 'wait_category' && WAIT_COLORS[key]) {
      return WAIT_COLORS[key];
    }
    return SERIES_PALETTE[idx % (SERIES_PALETTE.length - 1)];
  }

  private formatBinWidth(binMs: number): string {
    const s = Math.max(1, Math.round(binMs / 1000));
    if (s < 60) return `${s}s`;
    const m = Math.round(s / 60);
    if (m < 60) return `${m}m`;
    const h = (s / 3600).toFixed(1);
    return `${h}h`;
  }

  private formatTickTime(ms: number, spanMs: number): string {
    const d = new Date(ms);
    const hh = String(d.getHours()).padStart(2, '0');
    const mm = String(d.getMinutes()).padStart(2, '0');
    if (spanMs > 24 * 3600 * 1000) {
      const mo = String(d.getMonth() + 1).padStart(2, '0');
      const day = String(d.getDate()).padStart(2, '0');
      return `${mo}/${day} ${hh}:${mm}`;
    }
    return `${hh}:${mm}`;
  }

  private seriesLabel(key: string): string {
    if (!key) return '(none)';
    if (this.groupBy === 'sql_hash' && key.length > 12) return key.slice(0, 12);
    return key;
  }

  private renderAshChart(fromMs: number, toMs: number) {
    const spanMs = Math.max(1000, toMs - fromMs);
    const binMs = Math.max(1000, Math.ceil(spanMs / ASH_BIN_COUNT));
    const binSec = binMs / 1000;
    const numBins = Math.max(1, Math.min(ASH_BIN_COUNT, Math.ceil(spanMs / binMs)));
    const avgAAS = this.total / Math.max(1, spanMs / 1000);

    const topSeries = this.top.slice(0, ASH_MAX_SERIES);
    const seriesKeys = topSeries.map((r) => r.key || '(none)');
    const rawToSeries = new Map<string, string>();
    for (const r of topSeries) {
      rawToSeries.set(r.key, r.key || '(none)');
    }
    const otherTotal = this.top.slice(ASH_MAX_SERIES).reduce((acc, r) => acc + r.count, 0);
    if (otherTotal > 0) {
      seriesKeys.push('Other');
    }

    const bins: Map<string, number>[] = Array.from({ length: numBins }, () => new Map<string, number>());
    for (const [tsStr, counts] of Object.entries(this.buckets)) {
      const ts = Number(tsStr);
      if (!Number.isFinite(ts)) continue;
      const idx = Math.floor((ts - fromMs) / binMs);
      if (idx < 0 || idx >= numBins) continue;
      const binMap = bins[idx];
      for (const [rawKey, cnt] of Object.entries(counts)) {
        const mapped = rawToSeries.get(rawKey) ?? (otherTotal > 0 ? 'Other' : rawKey || '(none)');
        binMap.set(mapped, (binMap.get(mapped) ?? 0) + cnt);
      }
    }

    let peakAAS = 0;
    for (const binMap of bins) {
      let sum = 0;
      for (const cnt of binMap.values()) sum += cnt;
      const aas = sum / binSec;
      if (aas > peakAAS) peakAAS = aas;
    }

    const chartW = 920;
    const chartH = 180;
    const padL = 44;
    const padR = 14;
    const padT = 10;
    const padB = 26;
    const plotW = chartW - padL - padR;
    const plotH = chartH - padT - padB;
    const yMax = Math.max(1, peakAAS * 1.12);
    const barGap = 1;
    const barW = Math.max(2, plotW / numBins - barGap);

    const legendRows: { key: string; rawKey: string; count: number; color: string }[] = topSeries.map((r, i) => ({
      key: r.key || '(none)',
      rawKey: r.key,
      count: r.count,
      color: this.seriesColor(r.key || '(none)', i),
    }));
    if (otherTotal > 0) {
      legendRows.push({ key: 'Other', rawKey: 'Other', count: otherTotal, color: '#6e7781' });
    }

    const colorMap = new Map(legendRows.map((l) => [l.key, l.color]));
    const rawKeyMap = new Map(legendRows.map((l) => [l.key, l.rawKey]));

    const yTicks = [0, yMax / 2, yMax];
    const xTickIndices = [0, Math.floor((numBins - 1) * 0.25), Math.floor((numBins - 1) * 0.5), Math.floor((numBins - 1) * 0.75), numBins - 1];

    return html`
      <figure class="ash-chart-figure">
        <div class="ash-chart-header">
          <figcaption>Stacked ASH Timeline (by ${this.groupBy})</figcaption>
          <span class="ash-chart-stats">
            ${this.hoveredBinInfo
              ? this.hoveredBinInfo
              : `Avg AAS: ${avgAAS.toFixed(2)} · Peak AAS: ${peakAAS.toFixed(2)} · Bin: ${this.formatBinWidth(binMs)}`}
          </span>
        </div>

        ${this.total === 0
          ? html`<p class="muted" style="margin:0.5rem 0">No active session samples in the selected time range.</p>`
          : html`
              <svg
                class="ash-chart-svg"
                viewBox="0 0 ${chartW} ${chartH}"
                role="img"
                aria-label=${`Stacked ASH timeline chart grouped by ${this.groupBy}, average ${avgAAS.toFixed(2)} active sessions, peak ${peakAAS.toFixed(2)}`}
                @mouseleave=${() => (this.hoveredBinInfo = '')}
              >
                <title>Stacked Active Session History grouped by ${this.groupBy}</title>
                ${yTicks.map((val) => {
                  const y = padT + plotH - (val / yMax) * plotH;
                  return svg`
                    <line x1=${padL} y1=${y} x2=${chartW - padR} y2=${y} stroke="var(--border)" stroke-width="1" stroke-dasharray=${val === 0 ? '' : '3 3'} />
                    <text x=${padL - 6} y=${y + 4} text-anchor="end" fill="var(--text-muted)" font-size="10">${val >= 10 ? val.toFixed(0) : val.toFixed(1)}</text>
                  `;
                })}
                ${xTickIndices.map((idx, i) => {
                  if (i > 0 && idx === xTickIndices[i - 1]) return nothing;
                  const x = padL + (idx + 0.5) * (plotW / numBins);
                  const ts = fromMs + idx * binMs;
                  return svg`
                    <text x=${x} y=${chartH - 7} text-anchor="middle" fill="var(--text-muted)" font-size="10">${this.formatTickTime(ts, spanMs)}</text>
                  `;
                })}
                ${bins.map((binMap, idx) => {
                  const x = padL + idx * (plotW / numBins);
                  const binStart = fromMs + idx * binMs;
                  const binTimeLabel = this.formatTickTime(binStart, spanMs);
                  let curY = padT + plotH;
                  return seriesKeys.map((sk) => {
                    const cnt = binMap.get(sk) ?? 0;
                    if (cnt <= 0) return nothing;
                    const aas = cnt / binSec;
                    const h = Math.max(1, (aas / yMax) * plotH);
                    curY -= h;
                    const fill = colorMap.get(sk) ?? '#6e7781';
                    const rawKey = rawKeyMap.get(sk) ?? sk;
                    const clickable = sk !== 'Other' && rawKey !== '';
                    const tip = `${binTimeLabel} · ${sk}: ${cnt} samples (${aas.toFixed(2)} AAS)`;
                    return svg`
                      <rect
                        x=${x}
                        y=${curY}
                        width=${barW}
                        height=${h}
                        fill=${fill}
                        rx="1"
                        style=${clickable ? 'cursor:pointer' : ''}
                        @mouseenter=${() => (this.hoveredBinInfo = tip)}
                        @click=${() => { if (clickable) this.applyCrossFilter(this.groupBy, rawKey); }}
                      >
                        <title>${tip}</title>
                      </rect>
                    `;
                  });
                })}
                ${isPlaybackMode.get() && playbackTsMs.get() !== null && playbackTsMs.get()! >= fromMs && playbackTsMs.get()! <= toMs
                  ? svg`<line x1=${padL + ((playbackTsMs.get()! - fromMs) / spanMs) * plotW} y1=${padT} x2=${padL + ((playbackTsMs.get()! - fromMs) / spanMs) * plotW} y2=${padT + plotH} stroke="var(--text-main)" stroke-width="2" stroke-dasharray="3 2" />`
                  : nothing}
              </svg>

              <div class="ash-legend" role="group" aria-label="ASH series legend">
                ${legendRows.map((item) => {
                  const isOther = item.key === 'Other' || !item.rawKey;
                  return html`
                    <button
                      type="button"
                      class="ash-legend-btn"
                      ?disabled=${isOther}
                      title=${isOther ? `${item.key}: ${item.count} samples` : `Filter by ${this.groupBy}:${item.rawKey} (${item.count} samples)`}
                      @click=${() => this.applyCrossFilter(this.groupBy, item.rawKey)}
                    >
                      <span class="ash-swatch" style="background:${item.color}" aria-hidden="true"></span>
                      <span>${this.seriesLabel(item.key)}</span>
                      <span class="muted">${this.formatNumber(item.count)}</span>
                    </button>
                  `;
                })}
              </div>
            `}
      </figure>
    `;
  }

  private filterAshBySql(hash: string) {
    this.clearSelection();
    this.tab = 'ash';
    this.filter = `sql_hash:${hash}`;
    void this.load();
  }

  private jumpToSession(pid: number) {
    const target = this.sessions.find((row) => row.session_id === pid);
    if (target) {
      void this.selectSession(target);
    }
  }

  private renderSessionDetail(tid: string, s: SessionSample) {
    const hasSql = Boolean(this.selectedSqlHash);
    const blockerRow = s.blocking_pid > 0 ? this.sessions.find((row) => row.session_id === s.blocking_pid) : undefined;
    const waitBadgeClass =
      s.blocking_pid > 0
        ? 'badge badge-critical'
        : s.wait_category && s.wait_category !== 'CPU'
          ? 'badge badge-warning'
          : 'badge badge-healthy';
    const breakdownEntries = this.historySummary
      ? Object.entries(this.historySummary.wait_breakdown || {}).sort((a, b) => b[1] - a[1])
      : [];

    return html`
      <section class="card" aria-labelledby="session-detail-heading" style="margin-top:0.85rem">
        <div class="toolbar">
          <h3 id="session-detail-heading" style="margin:0">Session ${s.session_id}</h3>
          ${s.wait_category ? html`<span class=${waitBadgeClass}>${s.wait_category}</span>` : nothing}
          ${s.blocking_pid > 0
            ? blockerRow
              ? html`<button class="badge badge-critical" type="button" style="cursor:pointer" @click=${() => this.jumpToSession(s.blocking_pid)}>Blocked by #${s.blocking_pid}</button>`
              : html`<span class="badge badge-critical">Blocked by #${s.blocking_pid}</span>`
            : nothing}
          ${this.historySummary
            ? html`<span class="muted">${this.formatNumber(this.historySummary.total_samples)} samples · ${this.formatNumber(this.historySummary.distinct_sql)} distinct queries</span>`
            : nothing}
          <span class="spacer"></span>
          ${hasSql
            ? html`
                <button class="btn" type="button" @click=${() => this.filterAshBySql(this.selectedSqlHash)}>Filter ASH</button>
                <button class="btn" type="button" @click=${() => void this.fetchSessionPlan()}>Fetch Plan</button>
                <button class="btn btn-primary" type="button" @click=${() => void this.copySessionRepro()}>Copy Repro</button>
                ${this.plans.map(
                  (p) => html`
                    <button
                      class="btn"
                      type="button"
                      @click=${() => void downloadWithAuth(`/api/v1/targets/${encodeURIComponent(tid)}/plans/${p.id}/download`, `plan-${p.id}.${p.plan_format === 'pg_json' ? 'json' : 'sqlplan'}`)}
                    >
                      Download #${p.id} (${p.plan_format})
                    </button>
                  `,
                )}
              `
            : nothing}
          <button class="btn" type="button" @click=${() => this.clearSelection()}>Close</button>
        </div>

        ${this.actionStatus ? html`<p class="muted" role="status" style="margin:0 0 0.7rem">${this.actionStatus}</p>` : nothing}

        <div class="detail-metrics">
          <div class="detail-kpi"><span class="muted">Duration</span><div class="detail-kpi-val">${this.formatNumber(s.duration_ms)} ms</div></div>
          <div class="detail-kpi"><span class="muted">CPU</span><div class="detail-kpi-val">${this.formatNumber(s.cpu_ms)} ms</div></div>
          <div class="detail-kpi"><span class="muted">Logical Reads</span><div class="detail-kpi-val">${this.formatNumber(s.logical_reads)}</div></div>
          <div class="detail-kpi"><span class="muted">Memory Grant</span><div class="detail-kpi-val">${this.formatNumber(s.mem_grant_kb)} KB</div></div>
          <div class="detail-kpi"><span class="muted">TempDB</span><div class="detail-kpi-val">${Number(s.tempdb_mb ?? 0).toFixed(2)} MB</div></div>
        </div>

        <dl class="detail-grid">
          <div class="detail-item"><dt>Session ID</dt><dd>${s.session_id}</dd></div>
          <div class="detail-item"><dt>Blocking PID</dt><dd>${s.blocking_pid > 0 ? s.blocking_pid : 'None (0)'}</dd></div>
          <div class="detail-item"><dt>Wait Category</dt><dd>${s.wait_category || '—'}</dd></div>
          <div class="detail-item"><dt>Wait Event</dt><dd>${s.wait_event || '—'}</dd></div>
          <div class="detail-item"><dt>Database</dt><dd>${s.database_name || '—'}</dd></div>
          <div class="detail-item"><dt>Login</dt><dd>${s.login_name || '—'}</dd></div>
          <div class="detail-item"><dt>Application</dt><dd>${s.app_name || '—'}</dd></div>
          <div class="detail-item"><dt>Host</dt><dd>${s.host_name || '—'}</dd></div>
          <div class="detail-item"><dt>First Seen (Window)</dt><dd>${this.formatTimestamp(this.historySummary?.first_seen_ms ?? s.first_seen_ms ?? s.ts_ms)}</dd></div>
          <div class="detail-item"><dt>Last Seen</dt><dd>${this.formatTimestamp(this.historySummary?.last_seen_ms ?? s.ts_ms)}</dd></div>
        </dl>

        ${breakdownEntries.length > 0
          ? html`
              <div class="wait-chips">
                ${breakdownEntries.map(([cat, cnt]) => html`<span class="badge">${cat}: ${this.formatNumber(cnt)}</span>`)}
              </div>
            `
          : nothing}

        ${this.historyError ? html`<p class="muted" role="alert">${this.historyError}</p>` : nothing}

        <div class="subtabs" role="tablist">
          <button type="button" role="tab" aria-selected=${this.detailTab === 'queries' ? 'true' : 'false'} @click=${() => (this.detailTab = 'queries')}>
            Queries Executed (${this.historyQueries.length})
          </button>
          <button type="button" role="tab" aria-selected=${this.detailTab === 'samples' ? 'true' : 'false'} @click=${() => (this.detailTab = 'samples')}>
            Session Timeline (${this.historySamples.length})
          </button>
        </div>

        ${this.detailTab === 'queries'
          ? html`
              <dv-data-table
                caption=${`Queries executed by session ${s.session_id}`}
                storageKey="session-history-queries"
                .columns=${this.historyQueryColumns()}
                .rows=${this.historyQueries}
                .loading=${this.historyLoading}
                defaultSortKey="last_seen_ms"
                defaultSortDir="desc"
                rowKey="sql_hash"
                .selectedRowKey=${this.selectedSqlHash}
                .clickable=${true}
                emptyText="No queries recorded for this session in the selected time range."
                @dv-row-activate=${(e: CustomEvent<{ row: SessionQuerySummary }>) => void this.loadSqlDetail(tid, e.detail.row.sql_hash)}
              ></dv-data-table>
            `
          : html`
              <dv-data-table
                caption=${`Timeline samples for session ${s.session_id}`}
                storageKey="session-history-samples"
                .columns=${this.historySampleColumns()}
                .rows=${this.historySamples}
                .loading=${this.historyLoading}
                defaultSortKey="ts_ms"
                defaultSortDir="desc"
                .getRowKey=${(r: SessionSample) => `${r.session_id}:${r.ts_ms}`}
                .clickable=${true}
                emptyText="No samples recorded for this session in the selected time range."
                @dv-row-activate=${(e: CustomEvent<{ row: SessionSample }>) => void this.loadSqlDetail(tid, e.detail.row.sql_hash)}
              ></dv-data-table>
            `}

        <h4 class="detail-section-title">
          SQL Statement ${this.selectedSqlHash ? html`<span class="detail-hash">— ${this.selectedSqlHash}</span>` : nothing}
        </h4>
        ${this.sqlLoading
          ? html`<p class="muted" style="margin:0">Loading SQL statement...</p>`
          : this.sqlError
            ? html`<p class="muted" style="margin:0">${this.sqlError}</p>`
            : html`
                <pre class="code-box">${this.sqlDetail}</pre>
                ${this.sqlMeta
                  ? html`
                      <p class="muted" style="margin:0.45rem 0 0">
                        First seen: ${this.formatTimestamp(this.sqlMeta.first_seen_ms)}
                        · Last seen: ${this.formatTimestamp(this.sqlMeta.last_seen_ms)}
                        · Plans stored: ${this.plans.length}
                      </p>
                    `
                  : nothing}
              `}
        ${this.reproScript
          ? html`
              <h4 class="detail-section-title">Repro Script</h4>
              <pre class="code-box">${this.reproScript}</pre>
            `
          : nothing}
      </section>
    `;
  }

  override render() {
    const tid = activeTargetId.get() || '';
    const tr = timeRange.get();
    const rangeKey = `${tr.fromMs}:${tr.toMs}`;
    if (tid && tid !== this.loadedTargetId) {
      this.loadedTargetId = tid;
      this.loadedRangeKey = rangeKey;
      queueMicrotask(() => {
        this.clearSelection();
        void this.load();
      });
    } else if (tid && rangeKey !== this.loadedRangeKey) {
      this.loadedRangeKey = rangeKey;
      queueMicrotask(() => void this.load());
    }

    return html`
      <div class="card">
        <div class="subtabs" role="tablist">
          <button type="button" role="tab" aria-selected=${this.tab === 'ash' ? 'true' : 'false'} @click=${() => { this.clearSelection(); this.tab = 'ash'; void this.load(); }}>1s ASH (7-Dim)</button>
          <button type="button" role="tab" aria-selected=${this.tab === 'sessions' ? 'true' : 'false'} @click=${() => { this.tab = 'sessions'; void this.load(); }}>Active Sessions &amp; Locks</button>
        </div>
        ${this.tab === 'ash'
          ? html`
              <div class="ash-help-bar">
                <span>1s Active Session History samples running sessions every second across 7 dimensions (idle excluded). AAS = samples ÷ window seconds.</span>
                <details class="ash-help">
                  <summary>How to use</summary>
                  <div class="ash-help-panel">
                    Each sample represents roughly 1 second of active database work. Taller bars mean higher Average Active Sessions (AAS) — i.e., more concurrent load.
                    <ul>
                      <li><strong>Group by:</strong> Slice load by wait category, exact wait event, SQL hash, database, login, app, or client host.</li>
                      <li><strong>Cross-filter:</strong> Click any bar, legend chip, or table row to add a filter, then switch <em>Group by</em> to drill deeper.</li>
                      <li><strong>Combine filters:</strong> Use comma-separated <code>key:value</code> pairs (e.g. <code>wait_category:IO,database_name:Northwind</code>).</li>
                    </ul>
                  </div>
                </details>
              </div>
              <div class="toolbar">
                <label>Group by:
                  <select .value=${this.groupBy} @change=${(e: Event) => { this.groupBy = (e.target as HTMLSelectElement).value; void this.load(); }}>
                    ${DIMS.map((d) => html`<option value=${d}>${d}</option>`)}
                  </select>
                </label>
                <input placeholder="Cross-filter k:v,k:v" .value=${this.filter} @change=${(e: Event) => (this.filter = (e.target as HTMLInputElement).value)} />
                <button class="btn" type="button" @click=${() => void this.load()}>Apply</button>
                ${this.filter.trim() ? html`<button class="btn" type="button" @click=${() => this.clearAshFilter()}>Clear</button>` : nothing}
                <span class="muted">Samples: ${this.formatNumber(this.total)}</span>
              </div>
              ${this.renderAshChart(tr.fromMs, tr.toMs)}
              <dv-data-table
                caption=${`ASH breakdown by ${this.groupBy}`}
                storageKey="ash-breakdown"
                .columns=${this.ashColumns()}
                .rows=${this.top}
                defaultSortKey="count"
                defaultSortDir="desc"
                rowKey="key"
                .clickable=${true}
                emptyText="No ASH samples in the selected time range."
                @dv-row-activate=${(e: CustomEvent<{ row: AshRow }>) => this.applyCrossFilter(this.groupBy, e.detail.row.key)}
              ></dv-data-table>
            `
          : html`
              ${(() => {
                const inPlayback = isPlaybackMode.get();
                const pb = playbackData.get();
                const pbTs = playbackTsMs.get();
                const shownSessions = inPlayback ? (pb?.sessions || []) : this.sessions;
                const runningQueries = inPlayback ? (pb?.running_queries || []) : [];
                return html`
                  <div class="toolbar">
                    ${inPlayback
                      ? html`
                          <span class="playback-pill">PLAYBACK @ ${pbTs ? new Date(pbTs).toLocaleTimeString() : '—'}</span>
                          <span class="muted">Sessions: ${shownSessions.length} · Running queries: ${runningQueries.length} · Scrub slider to change time</span>
                        `
                      : html`
                          <button class="btn" type="button" @click=${() => void this.load()}>Refresh</button>
                          <span class="muted">Unique active sessions: ${shownSessions.length} · Click a session for full query history</span>
                        `}
                  </div>
                  <dv-data-table
                    caption=${inPlayback ? `Active sessions at ${pbTs ? new Date(pbTs).toLocaleTimeString() : 'playback time'}` : 'Active sessions (last 15s, deduplicated)'}
                    storageKey="active-sessions"
                    .columns=${this.sessionColumns()}
                    .rows=${shownSessions}
                    defaultSortKey="duration_ms"
                    defaultSortDir="desc"
                    rowKey="session_id"
                    .selectedRowKey=${this.selectedSession ? String(this.selectedSession.session_id) : ''}
                    .clickable=${true}
                    emptyText=${inPlayback ? 'No active sessions recorded at this timestamp.' : 'No active sessions in the last 15 seconds.'}
                    @dv-row-activate=${(e: CustomEvent<{ row: SessionSample }>) => void this.selectSession(e.detail.row)}
                  ></dv-data-table>

                  ${inPlayback
                    ? html`
                        <div style="margin-top:0.85rem">
                          <dv-data-table
                            caption=${`Running queries at ${pbTs ? new Date(pbTs).toLocaleTimeString() : 'playback time'}`}
                            storageKey="playback-running-queries"
                            .columns=${this.historyQueryColumns()}
                            .rows=${runningQueries}
                            defaultSortKey="max_duration_ms"
                            defaultSortDir="desc"
                            rowKey="sql_hash"
                            .selectedRowKey=${this.selectedSqlHash}
                            .clickable=${true}
                            emptyText="No running queries recorded at this timestamp."
                            @dv-row-activate=${(e: CustomEvent<{ row: SessionQuerySummary }>) => {
                              void this.loadSqlDetail(tid, e.detail.row.sql_hash);
                            }}
                          ></dv-data-table>
                        </div>
                      `
                    : nothing}
                `;
              })()}
            `}
      </div>

      ${this.tab === 'sessions' && this.selectedSession
        ? this.renderSessionDetail(tid, this.selectedSession)
        : nothing}
    `;
  }
}
