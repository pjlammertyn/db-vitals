import { LitElement, html } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { SignalWatcher } from '@lit-labs/signals';
import { activeTargetId, isPlaybackMode, playbackData, playbackTsMs, timeRange } from '../state/store';
import { apiFetch, downloadWithAuth } from '../api/client';
import type { DataTableColumn } from './dv-data-table-helper';

@customElement('events-panel')
export class EventsPanel extends SignalWatcher(LitElement) {
  createRenderRoot() {
    return this;
  }

  @state() private tab: 'blocking' | 'events' | 'error_log' = 'blocking';
  @state() private blocked: Record<string, unknown>[] = [];
  @state() private events: Record<string, unknown>[] = [];
  @state() private errorLog: Record<string, unknown>[] = [];
  @state() private search = '';

  override connectedCallback() {
    super.connectedCallback();
    void this.load();
  }

  private blockingColumns(): DataTableColumn<Record<string, unknown>>[] {
    return [
      { id: 'session_id', label: 'Victim Session', defaultWidth: 120, type: 'number', align: 'end' },
      { id: 'blocking_pid', label: 'Lead Blocker', defaultWidth: 120, type: 'number', align: 'end' },
      { id: 'wait_event', label: 'Wait', defaultWidth: 190 },
      { id: 'database_name', label: 'Database', defaultWidth: 140 },
      { id: 'duration_ms', label: 'Duration ms', defaultWidth: 120, type: 'number', align: 'end', render: (b) => String(b['duration_ms'] ?? 0) },
    ];
  }

  private eventColumns(tid: string): DataTableColumn<Record<string, unknown>>[] {
    return [
      { id: 'ts_ms', label: 'Time', defaultWidth: 195, type: 'date', render: (e) => new Date(Number(e['ts_ms'] ?? 0)).toISOString() },
      { id: 'event_type', label: 'Type', defaultWidth: 140 },
      {
        id: 'severity',
        label: 'Severity',
        defaultWidth: 105,
        render: (e) => html`<span class="badge badge-${e['severity'] === 'critical' ? 'critical' : 'warning'}">${String(e['severity'] ?? '')}</span>`,
      },
      { id: 'summary', label: 'Summary', defaultWidth: 320 },
      {
        id: 'export',
        label: 'Export',
        defaultWidth: 100,
        sortable: false,
        align: 'center',
        render: (e) => html`
          <button class="btn" type="button" @click=${() => void downloadWithAuth(`/api/v1/targets/${encodeURIComponent(tid)}/events/${String(e['id'])}/export`, `event-${String(e['id'])}.xdl`)}>
            Export
          </button>
        `,
      },
    ];
  }

  private errorColumns(): DataTableColumn<Record<string, unknown>>[] {
    return [
      { id: 'ts_ms', label: 'Time', defaultWidth: 195, type: 'date', render: (e) => new Date(Number(e['ts_ms'] ?? 0)).toISOString() },
      { id: 'severity', label: 'Severity', defaultWidth: 110 },
      { id: 'summary', label: 'Summary', defaultWidth: 420 },
    ];
  }

  private async load() {
    const tid = activeTargetId.get();
    if (!tid) return;
    const tr = timeRange.get();
    const [b, ev, el] = await Promise.all([
      apiFetch<{ blocked: Record<string, unknown>[] }>(`/api/v1/targets/${encodeURIComponent(tid)}/blocking?include_reports=true`).catch(() => ({ blocked: [] })),
      apiFetch<Record<string, unknown>[]>(`/api/v1/targets/${encodeURIComponent(tid)}/events?from=${tr.fromMs}&to=${tr.toMs}`).catch(() => []),
      apiFetch<Record<string, unknown>[]>(`/api/v1/targets/${encodeURIComponent(tid)}/error-log?from=${tr.fromMs}&to=${tr.toMs}&q=${encodeURIComponent(this.search)}`).catch(() => []),
    ]);
    this.blocked = b.blocked || [];
    this.events = ev || [];
    this.errorLog = el || [];
  }

  override render() {
    const tid = activeTargetId.get() || '';
    return html`
      <div class="card">
        <div class="subtabs" role="tablist">
          <button type="button" role="tab" aria-selected=${this.tab === 'blocking' ? 'true' : 'false'} @click=${() => (this.tab = 'blocking')}>Blocking Chains</button>
          <button type="button" role="tab" aria-selected=${this.tab === 'events' ? 'true' : 'false'} @click=${() => (this.tab = 'events')}>Deadlocks &amp; Diagnostic Events</button>
          <button type="button" role="tab" aria-selected=${this.tab === 'error_log' ? 'true' : 'false'} @click=${() => (this.tab = 'error_log')}>Error Log</button>
        </div>

        ${this.tab === 'blocking'
          ? html`
              ${isPlaybackMode.get() && playbackTsMs.get() !== null
                ? html`<div class="toolbar"><span class="playback-pill">PLAYBACK @ ${new Date(playbackTsMs.get()!).toLocaleTimeString()}</span></div>`
                : ''}
              <dv-data-table
                caption="Blocking sessions"
                storageKey="events-blocking"
                .columns=${this.blockingColumns()}
                .rows=${isPlaybackMode.get() ? ((playbackData.get()?.blocking || []) as unknown as Record<string, unknown>[]) : this.blocked}
                defaultSortKey="duration_ms"
                defaultSortDir="desc"
                .getRowKey=${(b: Record<string, unknown>, i: number) => `${String(b['session_id'] ?? '')}:${String(b['ts_ms'] ?? i)}`}
                emptyText="No blocking chains detected."
              ></dv-data-table>
            `
          : this.tab === 'events'
            ? html`
                <dv-data-table
                  caption="Diagnostic events"
                  storageKey="events-diagnostic"
                  .columns=${this.eventColumns(tid)}
                  .rows=${this.events}
                  defaultSortKey="ts_ms"
                  defaultSortDir="desc"
                  rowKey="id"
                  emptyText="No diagnostic events recorded."
                ></dv-data-table>
              `
            : html`
                <div class="toolbar">
                  <input placeholder="Search error log…" .value=${this.search} @change=${(e: Event) => { this.search = (e.target as HTMLInputElement).value; void this.load(); }} />
                  <button class="btn" type="button" @click=${() => void this.load()}>Search</button>
                </div>
                <dv-data-table
                  caption="Error log"
                  storageKey="events-error-log"
                  .columns=${this.errorColumns()}
                  .rows=${this.errorLog}
                  defaultSortKey="ts_ms"
                  defaultSortDir="desc"
                  .getRowKey=${(e: Record<string, unknown>, i: number) => `${String(e['ts_ms'] ?? '')}:${i}`}
                  emptyText="No error log entries matched."
                ></dv-data-table>
              `}
      </div>
    `;
  }
}
