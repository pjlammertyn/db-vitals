import { LitElement, html, nothing, svg } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { SignalWatcher } from '@lit-labs/signals';
import {
  activeAlarms,
  activeTargetId,
  activeWorkspace,
  currentSnapshot,
  isPlaybackMode,
  playbackData,
  playbackSpeed,
  playbackTsMs,
  timeRange,
} from '../state/store';
import { normalizeSnapshot, type HistoryPoint, type PlaybackPayload } from '../state/types';
import { apiFetch, connectTargetSSE } from '../api/client';

type ScrubberMetric = 'cpu_sessions' | 'io' | 'throughput';

@customElement('playback-scrubber')
export class PlaybackScrubber extends SignalWatcher(LitElement) {
  createRenderRoot() {
    return this;
  }

  @state() private playing = false;
  @state() private metric: ScrubberMetric = 'cpu_sessions';
  @state() private points: HistoryPoint[] = [];
  @state() private resolution = 'raw';
  @state() private loading = false;

  private timer: number | null = null;
  private seekDebounce: number | null = null;
  private seekSeq = 0;
  private historySeq = 0;
  private loadedKey = '';
  private dragging = false;

  override connectedCallback() {
    super.connectedCallback();
    const tr = timeRange.get();
    if (playbackTsMs.get() === null) {
      playbackTsMs.set(tr.toMs);
    }
    void this.loadHistoryAndSeek(true);
  }

  override disconnectedCallback() {
    super.disconnectedCallback();
    this.stop();
    if (this.seekDebounce !== null) {
      window.clearTimeout(this.seekDebounce);
      this.seekDebounce = null;
    }
  }

  private stop() {
    if (this.timer !== null) {
      window.clearInterval(this.timer);
      this.timer = null;
    }
    this.playing = false;
  }

  private exitPlayback() {
    this.stop();
    isPlaybackMode.set(false);
    playbackData.set(null);
    playbackTsMs.set(null);
    const tid = activeTargetId.get();
    if (tid) void connectTargetSSE(tid);
  }

  private togglePlay() {
    if (this.playing) {
      this.stop();
      return;
    }
    this.playing = true;
    this.timer = window.setInterval(() => {
      const tr = timeRange.get();
      const cur = playbackTsMs.get() ?? tr.fromMs;
      const stepMs = Math.max(5000, Math.round((tr.toMs - tr.fromMs) / 240)) * playbackSpeed.get();
      const next = cur + stepMs;
      if (next >= tr.toMs) {
        void this.seek(tr.toMs, true);
        this.stop();
        return;
      }
      void this.seek(next, true);
    }, 1000);
  }

  private async loadHistoryAndSeek(doSeek: boolean) {
    const tid = activeTargetId.get();
    const tr = timeRange.get();
    if (!tid) return;
    const key = `${tid}:${tr.fromMs}:${tr.toMs}`;
    this.loadedKey = key;
    const hSeq = ++this.historySeq;
    this.loading = true;
    try {
      const res = await apiFetch<{ resolution?: string; points?: HistoryPoint[] }>(
        `/api/v1/targets/${encodeURIComponent(tid)}/history?from=${tr.fromMs}&to=${tr.toMs}`,
      );
      if (hSeq !== this.historySeq) return;
      this.points = (res.points || []).slice().sort((a, b) => a.ts_ms - b.ts_ms);
      this.resolution = res.resolution || 'raw';
    } catch {
      if (hSeq === this.historySeq) {
        this.points = [];
      }
    } finally {
      if (hSeq === this.historySeq) {
        this.loading = false;
      }
    }
    if (doSeek) {
      const cur = playbackTsMs.get();
      const clamped = cur === null ? tr.toMs : Math.max(tr.fromMs, Math.min(tr.toMs, cur));
      void this.seek(clamped, true);
    }
  }

  private async seek(tsMs: number, immediate = false) {
    const tr = timeRange.get();
    const clamped = Math.max(tr.fromMs, Math.min(tr.toMs, Math.floor(tsMs)));
    playbackTsMs.set(clamped);

    if (!immediate) {
      if (this.seekDebounce !== null) {
        window.clearTimeout(this.seekDebounce);
      }
      this.seekDebounce = window.setTimeout(() => {
        this.seekDebounce = null;
        void this.fetchPlayback(clamped);
      }, 120);
      return;
    }
    if (this.seekDebounce !== null) {
      window.clearTimeout(this.seekDebounce);
      this.seekDebounce = null;
    }
    await this.fetchPlayback(clamped);
  }

  private async fetchPlayback(tsMs: number) {
    const tid = activeTargetId.get();
    if (!tid) return;
    const seq = ++this.seekSeq;
    try {
      const res = await apiFetch<PlaybackPayload>(
        `/api/v1/targets/${encodeURIComponent(tid)}/playback/${Math.floor(tsMs)}`,
      );
      if (seq !== this.seekSeq) return;
      playbackData.set(res);
      if (res.snapshot) currentSnapshot.set(normalizeSnapshot(res.snapshot));
      if (res.alarms) activeAlarms.set(res.alarms);
    } catch {
      // Keep UI responsive during scrubbing.
    }
  }

  private scrubFromPointer(e: PointerEvent, fromMs: number, toMs: number, immediate: boolean) {
    const el = e.currentTarget as SVGSVGElement;
    const rect = el.getBoundingClientRect();
    if (rect.width <= 0) return;
    const padLFrac = 40 / 920;
    const padRFrac = 12 / 920;
    const norm = (e.clientX - rect.left) / rect.width;
    const frac = Math.max(0, Math.min(1, (norm - padLFrac) / (1 - padLFrac - padRFrac)));
    const targetTs = fromMs + frac * (toMs - fromMs);
    void this.seek(targetTs, immediate);
  }

  private formatTick(ms: number, spanMs: number): string {
    const d = new Date(ms);
    const hh = String(d.getHours()).padStart(2, '0');
    const mm = String(d.getMinutes()).padStart(2, '0');
    const ss = String(d.getSeconds()).padStart(2, '0');
    if (spanMs > 24 * 3600 * 1000) {
      const mo = String(d.getMonth() + 1).padStart(2, '0');
      const day = String(d.getDate()).padStart(2, '0');
      return `${mo}/${day} ${hh}:${mm}`;
    }
    if (spanMs <= 30 * 60 * 1000) {
      return `${hh}:${mm}:${ss}`;
    }
    return `${hh}:${mm}`;
  }

  private renderChart(fromMs: number, toMs: number, curTs: number) {
    const W = 920;
    const H = 84;
    const padL = 40;
    const padR = 12;
    const padT = 8;
    const padB = 18;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const spanMs = Math.max(1000, toMs - fromMs);

    const xOf = (ts: number) => padL + Math.max(0, Math.min(1, (ts - fromMs) / spanMs)) * plotW;

    let maxPrimary = 100;
    let maxSecondary = 1;
    let primaryColor = 'var(--accent)';
    let secondaryColor = 'var(--status-healthy)';
    let primaryLabel = 'CPU %';
    let secondaryLabel = 'Active sessions';

    if (this.metric === 'cpu_sessions') {
      maxPrimary = 100;
      for (const p of this.points) {
        if (p.active_sessions > maxSecondary) maxSecondary = p.active_sessions;
      }
      maxSecondary = Math.max(1, maxSecondary * 1.15);
    } else if (this.metric === 'io') {
      primaryLabel = 'Read stall ms';
      secondaryLabel = 'Write stall ms';
      primaryColor = '#0969da';
      secondaryColor = '#d97706';
      let mx = 10;
      for (const p of this.points) {
        if (p.io_read_stall_ms > mx) mx = p.io_read_stall_ms;
        if (p.io_write_stall_ms > mx) mx = p.io_write_stall_ms;
      }
      maxPrimary = mx * 1.15;
      maxSecondary = maxPrimary;
    } else {
      primaryLabel = 'Batch req/s';
      secondaryLabel = '';
      primaryColor = '#8250df';
      let mx = 10;
      for (const p of this.points) {
        if (p.batch_req_sec > mx) mx = p.batch_req_sec;
      }
      maxPrimary = mx * 1.15;
      maxSecondary = maxPrimary;
    }

    const p1Val = (p: HistoryPoint) =>
      this.metric === 'cpu_sessions' ? p.cpu_pct : this.metric === 'io' ? p.io_read_stall_ms : p.batch_req_sec;
    const p2Val = (p: HistoryPoint) =>
      this.metric === 'cpu_sessions' ? p.active_sessions : this.metric === 'io' ? p.io_write_stall_ms : 0;

    const line1 = this.points
      .map((p) => `${xOf(p.ts_ms).toFixed(1)},${(padT + plotH - Math.min(1, Math.max(0, p1Val(p) / maxPrimary)) * plotH).toFixed(1)}`)
      .join(' ');
    const area1 =
      this.points.length > 1
        ? `M ${xOf(this.points[0].ts_ms).toFixed(1)} ${padT + plotH} ` +
          this.points
            .map((p) => `L ${xOf(p.ts_ms).toFixed(1)} ${(padT + plotH - Math.min(1, Math.max(0, p1Val(p) / maxPrimary)) * plotH).toFixed(1)}`)
            .join(' ') +
          ` L ${xOf(this.points[this.points.length - 1].ts_ms).toFixed(1)} ${padT + plotH} Z`
        : '';
    const line2 =
      secondaryLabel && this.points.length > 0
        ? this.points
            .map((p) => `${xOf(p.ts_ms).toFixed(1)},${(padT + plotH - Math.min(1, Math.max(0, p2Val(p) / maxSecondary)) * plotH).toFixed(1)}`)
            .join(' ')
        : '';

    const playX = xOf(curTs);

    return html`
      <div class="scrubber-chart-wrap">
        <svg
          class="scrubber-svg"
          viewBox="0 0 ${W} ${H}"
          role="img"
          aria-label=${`Historical load timeline (${primaryLabel}${secondaryLabel ? ` and ${secondaryLabel}` : ''}). Click or drag to jump to any timestamp.`}
          @pointerdown=${(e: PointerEvent) => {
            this.dragging = true;
            (e.currentTarget as SVGSVGElement).setPointerCapture?.(e.pointerId);
            this.scrubFromPointer(e, fromMs, toMs, true);
          }}
          @pointermove=${(e: PointerEvent) => {
            if (!this.dragging) return;
            this.scrubFromPointer(e, fromMs, toMs, false);
          }}
          @pointerup=${(e: PointerEvent) => {
            if (!this.dragging) return;
            this.dragging = false;
            (e.currentTarget as SVGSVGElement).releasePointerCapture?.(e.pointerId);
            this.scrubFromPointer(e, fromMs, toMs, true);
          }}
          @pointercancel=${() => {
            this.dragging = false;
          }}
        >
          <title>Click or drag to scrub through historical database load</title>
          <line x1=${padL} y1=${padT} x2=${W - padR} y2=${padT} stroke="var(--border)" stroke-dasharray="3 3" />
          <line x1=${padL} y1=${padT + plotH / 2} x2=${W - padR} y2=${padT + plotH / 2} stroke="var(--border)" stroke-dasharray="3 3" />
          <line x1=${padL} y1=${padT + plotH} x2=${W - padR} y2=${padT + plotH} stroke="var(--border)" />
          <text x=${padL - 5} y=${padT + 4} text-anchor="end" fill="var(--text-muted)" font-size="9">${maxPrimary >= 10 ? maxPrimary.toFixed(0) : maxPrimary.toFixed(1)}</text>
          <text x=${padL - 5} y=${padT + plotH + 3} text-anchor="end" fill="var(--text-muted)" font-size="9">0</text>
          <text x=${padL} y=${H - 4} text-anchor="start" fill="var(--text-muted)" font-size="9">${this.formatTick(fromMs, spanMs)}</text>
          <text x=${padL + plotW / 2} y=${H - 4} text-anchor="middle" fill="var(--text-muted)" font-size="9">${this.formatTick((fromMs + toMs) / 2, spanMs)}</text>
          <text x=${W - padR} y=${H - 4} text-anchor="end" fill="var(--text-muted)" font-size="9">${this.formatTick(toMs, spanMs)}</text>

          ${this.points
            .filter((p) => p.blocked_count > 0)
            .map((p) => {
              const bx = xOf(p.ts_ms);
              return svg`<rect x=${bx - 1.5} y=${padT} width="3" height=${plotH} fill="var(--status-critical)" opacity="0.35"><title>Blocked: ${p.blocked_count} at ${new Date(p.ts_ms).toLocaleTimeString()}</title></rect>`;
            })}
          ${area1 ? svg`<path d=${area1} fill=${primaryColor} opacity="0.14" />` : nothing}
          ${line1 ? svg`<polyline points=${line1} fill="none" stroke=${primaryColor} stroke-width="1.8" />` : nothing}
          ${line2 ? svg`<polyline points=${line2} fill="none" stroke=${secondaryColor} stroke-width="1.5" stroke-dasharray="4 2" />` : nothing}

          <line x1=${playX} y1=${padT - 2} x2=${playX} y2=${padT + plotH + 2} stroke="var(--text-main)" stroke-width="2" />
          <circle cx=${playX} cy=${padT} r="3.5" fill="var(--accent)" stroke="var(--bg-surface)" stroke-width="1.5" />
        </svg>
      </div>
    `;
  }

  override render() {
    const tid = activeTargetId.get();
    const tr = timeRange.get();
    const key = tid ? `${tid}:${tr.fromMs}:${tr.toMs}` : '';
    if (key && key !== this.loadedKey) {
      this.loadedKey = key;
      queueMicrotask(() => void this.loadHistoryAndSeek(true));
    }

    const cur = Math.max(tr.fromMs, Math.min(tr.toMs, playbackTsMs.get() ?? tr.toMs));
    const pb = playbackData.get();
    const snap = currentSnapshot.get();
    const speeds: (1 | 2 | 5 | 10)[] = [1, 2, 5, 10];
    const localLabel = new Date(cur).toLocaleString();
    const utcLabel = `${new Date(cur).toISOString().slice(11, 19)} UTC`;

    return html`
      <div class="scrubber-panel" role="region" aria-label="Time travel playback scrubber">
        <div class="scrubber-chart-header">
          <div style="display:flex;align-items:center;gap:0.5rem;flex-wrap:wrap">
            <span class="playback-pill">TIME TRAVEL</span>
            <span class="muted">${this.loading ? 'Loading history…' : `${this.points.length} points (${this.resolution}) · Red bars = blocking`}</span>
          </div>
          <div role="group" aria-label="Timeline metric" style="display:flex;gap:0.25rem">
            <button class="btn ${this.metric === 'cpu_sessions' ? 'btn-primary' : ''}" type="button" style="padding:0.2rem 0.5rem;font-size:0.75rem" @click=${() => (this.metric = 'cpu_sessions')}>CPU &amp; Sessions</button>
            <button class="btn ${this.metric === 'io' ? 'btn-primary' : ''}" type="button" style="padding:0.2rem 0.5rem;font-size:0.75rem" @click=${() => (this.metric = 'io')}>I/O Stall</button>
            <button class="btn ${this.metric === 'throughput' ? 'btn-primary' : ''}" type="button" style="padding:0.2rem 0.5rem;font-size:0.75rem" @click=${() => (this.metric = 'throughput')}>Req/s</button>
          </div>
        </div>

        ${this.renderChart(tr.fromMs, tr.toMs, cur)}

        <div class="scrubber-controls">
          <button class="btn" type="button" @click=${() => void this.seek(cur - 5 * 60_000, true)}>-5m</button>
          <button class="btn" type="button" @click=${() => void this.seek(cur - 60_000, true)}>-1m</button>
          <button class="btn" type="button" @click=${() => void this.seek(cur - 15_000, true)}>-15s</button>
          <button class="btn btn-primary" type="button" @click=${this.togglePlay}>${this.playing ? 'Pause' : 'Play'}</button>
          <button class="btn" type="button" @click=${() => void this.seek(cur + 15_000, true)}>+15s</button>
          <button class="btn" type="button" @click=${() => void this.seek(cur + 60_000, true)}>+1m</button>
          <button class="btn" type="button" @click=${() => void this.seek(cur + 5 * 60_000, true)}>+5m</button>
          <input
            type="range"
            aria-label="Playback timestamp"
            aria-valuetext=${localLabel}
            style="flex:1;min-width:180px"
            .min=${String(tr.fromMs)}
            .max=${String(tr.toMs)}
            .value=${String(cur)}
            @input=${(e: Event) => void this.seek(Number((e.target as HTMLInputElement).value), false)}
            @change=${(e: Event) => void this.seek(Number((e.target as HTMLInputElement).value), true)}
          />
          <select
            aria-label="Playback speed"
            .value=${String(playbackSpeed.get())}
            @change=${(e: Event) => playbackSpeed.set(Number((e.target as HTMLSelectElement).value) as 1 | 2 | 5 | 10)}
          >
            ${speeds.map((s) => html`<option value=${String(s)}>${s}x</option>`)}
          </select>
          <button class="btn" type="button" @click=${() => this.exitPlayback()}>Live</button>
        </div>

        <div class="scrubber-summary">
          <span><strong>${localLabel}</strong> (${utcLabel})</span>
          ${snap
            ? html`
                <span>CPU: <strong>${snap.cpuPct.toFixed(1)}%</strong></span>
                <span>Mem: <strong>${snap.memUsedPct.toFixed(1)}%</strong></span>
                <span>Sessions: <strong>${pb ? pb.sessions.length : snap.activeSessions}</strong></span>
                <span>Blocked: <strong>${pb ? pb.blocking.length : snap.blockedCount}</strong></span>
                <span>Queries: <strong>${pb ? pb.running_queries.length : '—'}</strong></span>
                <span>I/O: <strong>${snap.ioReadStallMs.toFixed(1)}/${snap.ioWriteStallMs.toFixed(1)} ms</strong></span>
              `
            : html`<span>No snapshot recorded near this timestamp.</span>`}
          <span class="spacer"></span>
          <button class="btn" type="button" style="padding:0.15rem 0.45rem;font-size:0.74rem" @click=${() => activeWorkspace.set('overview')}>Overview</button>
          <button class="btn" type="button" style="padding:0.15rem 0.45rem;font-size:0.74rem" @click=${() => activeWorkspace.set('activity')}>Sessions &amp; Queries</button>
          <button class="btn" type="button" style="padding:0.15rem 0.45rem;font-size:0.74rem" @click=${() => activeWorkspace.set('events')}>Blocking</button>
        </div>
      </div>
    `;
  }
}
