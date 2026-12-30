import { LitElement, html } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { SignalWatcher } from '@lit-labs/signals';
import {
  activeAlarms,
  activeTargetId,
  currentSnapshot,
  playbackSpeed,
  playbackTsMs,
  timeRange,
} from '../state/store';
import { normalizeSnapshot, type Alarm } from '../state/types';
import { apiFetch } from '../api/client';

@customElement('playback-scrubber')
export class PlaybackScrubber extends SignalWatcher(LitElement) {
  createRenderRoot() {
    return this;
  }

  @state() private playing = false;
  private timer: number | null = null;

  override disconnectedCallback() {
    super.disconnectedCallback();
    this.stop();
  }

  private stop() {
    if (this.timer !== null) {
      window.clearInterval(this.timer);
      this.timer = null;
    }
    this.playing = false;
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
      const next = cur + 5000 * playbackSpeed.get();
      if (next >= tr.toMs) {
        this.stop();
        return;
      }
      void this.seek(next);
    }, 1000);
  }

  private async seek(tsMs: number) {
    playbackTsMs.set(tsMs);
    const tid = activeTargetId.get();
    if (!tid) return;
    try {
      const res = await apiFetch<{ snapshot: Record<string, unknown> | null; alarms: Alarm[] }>(
        `/api/v1/targets/${encodeURIComponent(tid)}/playback/${Math.floor(tsMs)}`,
      );
      if (res.snapshot) currentSnapshot.set(normalizeSnapshot(res.snapshot));
      if (res.alarms) activeAlarms.set(res.alarms);
    } catch {
      // Keep UI responsive during scrubbing.
    }
  }

  override render() {
    const tr = timeRange.get();
    const cur = playbackTsMs.get() ?? tr.toMs;
    const speeds: (1 | 2 | 5 | 10)[] = [1, 2, 5, 10];
    return html`
      <div class="scrubber" role="region" aria-label="Incident playback scrubber">
        <button class="btn" type="button" @click=${() => void this.seek(Math.max(tr.fromMs, cur - 60_000))}>-1m</button>
        <button class="btn btn-primary" type="button" @click=${this.togglePlay}>${this.playing ? 'Pause' : 'Play'}</button>
        <button class="btn" type="button" @click=${() => void this.seek(Math.min(tr.toMs, cur + 60_000))}>+1m</button>
        <input
          type="range"
          style="flex:1; min-width:180px"
          .min=${String(tr.fromMs)}
          .max=${String(tr.toMs)}
          .value=${String(cur)}
          @input=${(e: Event) => void this.seek(Number((e.target as HTMLInputElement).value))}
        />
        <span class="muted">${new Date(cur).toISOString().slice(11, 19)} UTC</span>
        <select
          aria-label="Playback speed"
          .value=${String(playbackSpeed.get())}
          @change=${(e: Event) => playbackSpeed.set(Number((e.target as HTMLSelectElement).value) as 1 | 2 | 5 | 10)}
        >
          ${speeds.map((s) => html`<option value=${String(s)}>${s}x</option>`)}
        </select>
      </div>
    `;
  }
}
