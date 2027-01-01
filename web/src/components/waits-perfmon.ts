import { LitElement, html } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { SignalWatcher } from '@lit-labs/signals';
import { activeTargetId, isPlaybackMode, playbackData, playbackTsMs, timeRange } from '../state/store';
import { apiFetch } from '../api/client';
import type { DataTableColumn } from './dv-data-table-helper';

@customElement('waits-perfmon')
export class WaitsPerfmon extends SignalWatcher(LitElement) {
  createRenderRoot() {
    return this;
  }

  @state() private waits: Record<string, unknown>[] = [];
  @state() private counters: Record<string, unknown>[] = [];
  @state() private includeBenign = false;
  @state() private poisonOnly = false;

  override connectedCallback() {
    super.connectedCallback();
    void this.load();
  }

  private waitColumns(): DataTableColumn<Record<string, unknown>>[] {
    return [
      { id: 'wait_type', label: 'Wait Type', defaultWidth: 190 },
      { id: 'wait_category', label: 'Category', defaultWidth: 120 },
      {
        id: 'is_poison',
        label: 'Poison',
        defaultWidth: 95,
        align: 'center',
        render: (w) => (w['is_poison'] ? html`<span class="badge badge-critical">POISON</span>` : 'no'),
        searchValue: (w) => (w['is_poison'] ? 'poison yes' : 'no'),
      },
      { id: 'wait_time_ms_delta', label: 'Wait ms Δ', defaultWidth: 115, type: 'number', align: 'end', render: (w) => String(w['wait_time_ms_delta'] ?? 0) },
      { id: 'signal_wait_ms_delta', label: 'Signal ms Δ', defaultWidth: 115, type: 'number', align: 'end', render: (w) => String(w['signal_wait_ms_delta'] ?? 0) },
    ];
  }

  private counterColumns(): DataTableColumn<Record<string, unknown>>[] {
    return [
      { id: 'object_name', label: 'Object', defaultWidth: 180 },
      { id: 'counter_name', label: 'Counter', defaultWidth: 190 },
      { id: 'instance_name', label: 'Instance', defaultWidth: 130 },
      { id: 'cntr_value', label: 'Value', defaultWidth: 110, type: 'number', align: 'end', render: (c) => String(c['cntr_value'] ?? 0) },
      { id: 'delta_per_sec', label: 'Δ/sec', defaultWidth: 100, type: 'number', align: 'end', render: (c) => Number(c['delta_per_sec'] ?? 0).toFixed(2) },
    ];
  }

  private async load() {
    const tid = activeTargetId.get();
    if (!tid) return;
    const tr = timeRange.get();
    const [w, p] = await Promise.all([
      apiFetch<Record<string, unknown>[]>(
        `/api/v1/targets/${encodeURIComponent(tid)}/waits?from=${tr.fromMs}&to=${tr.toMs}&include_benign=${this.includeBenign}&poison_only=${this.poisonOnly}`,
      ).catch(() => []),
      apiFetch<{ counters: Record<string, unknown>[] }>(
        `/api/v1/targets/${encodeURIComponent(tid)}/perfmon?from=${tr.fromMs}&to=${tr.toMs}&include_baseline=true`,
      ).catch(() => ({ counters: [] })),
    ]);
    this.waits = w || [];
    this.counters = p.counters || [];
  }

  override render() {
    return html`
      <div class="grid grid-2">
        <div class="card">
          <div class="toolbar">
            <h2 style="margin:0">Wait Statistics</h2>
            ${isPlaybackMode.get() && playbackTsMs.get() !== null
              ? html`<span class="playback-pill">PLAYBACK @ ${new Date(playbackTsMs.get()!).toLocaleTimeString()}</span>`
              : ''}
            <span class="spacer"></span>
            <label><input type="checkbox" .checked=${this.includeBenign} @change=${(e: Event) => { this.includeBenign = (e.target as HTMLInputElement).checked; void this.load(); }} /> Benign</label>
            <label><input type="checkbox" .checked=${this.poisonOnly} @change=${(e: Event) => { this.poisonOnly = (e.target as HTMLInputElement).checked; void this.load(); }} /> Poison only</label>
          </div>
          <dv-data-table
            caption="Wait statistics"
            storageKey="wait-stats"
            .columns=${this.waitColumns()}
            .rows=${isPlaybackMode.get() ? (playbackData.get()?.waits || []) : this.waits}
            defaultSortKey="wait_time_ms_delta"
            defaultSortDir="desc"
            .getRowKey=${(w: Record<string, unknown>, i: number) => `${String(w['wait_type'] ?? '')}:${i}`}
            emptyText="No wait statistics recorded."
          ></dv-data-table>
        </div>
        <div class="card">
          <h2>Perfmon / OS Counters (with 14-day Baseline)</h2>
          <dv-data-table
            caption="Perfmon counters"
            storageKey="perfmon-counters"
            .columns=${this.counterColumns()}
            .rows=${this.counters}
            defaultSortKey="delta_per_sec"
            defaultSortDir="desc"
            .getRowKey=${(c: Record<string, unknown>, i: number) => `${String(c['object_name'] ?? '')}:${String(c['counter_name'] ?? '')}:${i}`}
            emptyText="No perfmon counters recorded."
          ></dv-data-table>
        </div>
      </div>
    `;
  }
}
