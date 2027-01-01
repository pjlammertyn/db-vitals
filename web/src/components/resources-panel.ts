import { LitElement, html } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { SignalWatcher } from '@lit-labs/signals';
import { activeTargetId, isPlaybackMode, playbackData, playbackTsMs, timeRange } from '../state/store';
import { apiFetch } from '../api/client';
import type { DataTableColumn } from './dv-data-table-helper';

@customElement('resources-panel')
export class ResourcesPanel extends SignalWatcher(LitElement) {
  createRenderRoot() {
    return this;
  }

  @state() private clerks: Record<string, unknown>[] = [];
  @state() private grants: Record<string, unknown>[] = [];
  @state() private tempdb: Record<string, unknown>[] = [];
  @state() private fileIO: Record<string, unknown>[] = [];
  @state() private host: Record<string, unknown>[] = [];

  override connectedCallback() {
    super.connectedCallback();
    void this.load();
  }

  private clerkColumns(): DataTableColumn<Record<string, unknown>>[] {
    return [
      { id: 'clerk_type', label: 'Clerk', defaultWidth: 220 },
      { id: 'pages_mb', label: 'Pages MB', defaultWidth: 120, type: 'number', align: 'end', render: (c) => Number(c['pages_mb'] ?? 0).toFixed(1) },
      { id: 'virtual_committed_mb', label: 'Virtual MB', defaultWidth: 120, type: 'number', align: 'end', render: (c) => Number(c['virtual_committed_mb'] ?? 0).toFixed(1) },
    ];
  }

  private tempdbColumns(): DataTableColumn<Record<string, unknown>>[] {
    return [
      { id: 'user_objects_mb', label: 'User MB', defaultWidth: 115, type: 'number', align: 'end', render: (t) => Number(t['user_objects_mb'] ?? 0).toFixed(1) },
      { id: 'internal_objects_mb', label: 'Internal MB', defaultWidth: 120, type: 'number', align: 'end', render: (t) => Number(t['internal_objects_mb'] ?? 0).toFixed(1) },
      { id: 'version_store_mb', label: 'Version Store MB', defaultWidth: 140, type: 'number', align: 'end', render: (t) => Number(t['version_store_mb'] ?? 0).toFixed(1) },
      { id: 'unallocated_mb', label: 'Unallocated MB', defaultWidth: 135, type: 'number', align: 'end', render: (t) => Number(t['unallocated_mb'] ?? 0).toFixed(1) },
    ];
  }

  private fileIOColumns(): DataTableColumn<Record<string, unknown>>[] {
    return [
      { id: 'database_name', label: 'Database', defaultWidth: 150 },
      { id: 'file_type', label: 'Type', defaultWidth: 95 },
      { id: 'reads_delta', label: 'Reads Δ', defaultWidth: 105, type: 'number', align: 'end', render: (f) => String(f['reads_delta'] ?? 0) },
      { id: 'writes_delta', label: 'Writes Δ', defaultWidth: 105, type: 'number', align: 'end', render: (f) => String(f['writes_delta'] ?? 0) },
      { id: 'size_mb', label: 'Size MB', defaultWidth: 105, type: 'number', align: 'end', render: (f) => Number(f['size_mb'] ?? 0).toFixed(1) },
    ];
  }

  private hostColumns(): DataTableColumn<Record<string, unknown>>[] {
    return [
      { id: 'host_cpu_pct', label: 'Host CPU %', defaultWidth: 110, type: 'number', align: 'end', render: (h) => Number(h['host_cpu_pct'] ?? 0).toFixed(1) },
      { id: 'stolen_cpu_pct', label: 'Steal %', defaultWidth: 95, type: 'number', align: 'end', render: (h) => Number(h['stolen_cpu_pct'] ?? 0).toFixed(1) },
      { id: 'cpu_ready_ms', label: 'Ready ms', defaultWidth: 100, type: 'number', align: 'end', render: (h) => Number(h['cpu_ready_ms'] ?? 0).toFixed(1) },
      { id: 'host_mem_avail_mb', label: 'Mem Avail MB', defaultWidth: 125, type: 'number', align: 'end', render: (h) => Number(h['host_mem_avail_mb'] ?? 0).toFixed(0) },
      { id: 'swap_used_mb', label: 'Swap MB', defaultWidth: 100, type: 'number', align: 'end', render: (h) => Number(h['swap_used_mb'] ?? 0).toFixed(0) },
    ];
  }

  private async load() {
    const tid = activeTargetId.get();
    if (!tid) return;
    const tr = timeRange.get();
    const q = `?from=${tr.fromMs}&to=${tr.toMs}`;
    const [mem, td, io, hs] = await Promise.all([
      apiFetch<{ clerks: Record<string, unknown>[]; grants: Record<string, unknown>[] }>(`/api/v1/targets/${encodeURIComponent(tid)}/memory${q}`).catch(() => ({ clerks: [], grants: [] })),
      apiFetch<Record<string, unknown>[]>(`/api/v1/targets/${encodeURIComponent(tid)}/tempdb${q}`).catch(() => []),
      apiFetch<Record<string, unknown>[]>(`/api/v1/targets/${encodeURIComponent(tid)}/file-io${q}`).catch(() => []),
      apiFetch<Record<string, unknown>[]>(`/api/v1/targets/${encodeURIComponent(tid)}/host${q}`).catch(() => []),
    ]);
    this.clerks = mem.clerks || [];
    this.grants = mem.grants || [];
    this.tempdb = td || [];
    this.fileIO = io || [];
    this.host = hs || [];
  }

  override render() {
    return html`
      <div class="grid grid-2">
        <div class="card">
          <h2>Memory Clerks &amp; Active Grants</h2>
          <p class="muted">${this.clerks.length} clerk samples · ${this.grants.length} grant samples</p>
          <dv-data-table
            caption="Memory clerks"
            storageKey="resources-clerks"
            .columns=${this.clerkColumns()}
            .rows=${this.clerks}
            defaultSortKey="pages_mb"
            defaultSortDir="desc"
            .getRowKey=${(c: Record<string, unknown>, i: number) => `${String(c['clerk_type'] ?? '')}:${i}`}
            emptyText="No memory clerk samples recorded."
          ></dv-data-table>
        </div>
        <div class="card">
          <div class="toolbar">
            <h2 style="margin:0">TempDB / Temp Files Breakdown</h2>
            ${isPlaybackMode.get() && playbackTsMs.get() !== null
              ? html`<span class="playback-pill">PLAYBACK @ ${new Date(playbackTsMs.get()!).toLocaleTimeString()}</span>`
              : ''}
          </div>
          <dv-data-table
            caption="TempDB stats"
            storageKey="resources-tempdb"
            .columns=${this.tempdbColumns()}
            .rows=${isPlaybackMode.get() ? (playbackData.get()?.tempdb || []) : this.tempdb}
            defaultSortKey="user_objects_mb"
            defaultSortDir="desc"
            .getRowKey=${(t: Record<string, unknown>, i: number) => `${String(t['ts_ms'] ?? '')}:${i}`}
            emptyText="No TempDB samples recorded."
          ></dv-data-table>
        </div>
        <div class="card">
          <div class="toolbar">
            <h2 style="margin:0">File I/O Latency &amp; Throughput</h2>
            ${isPlaybackMode.get() && playbackTsMs.get() !== null
              ? html`<span class="playback-pill">PLAYBACK @ ${new Date(playbackTsMs.get()!).toLocaleTimeString()}</span>`
              : ''}
          </div>
          <dv-data-table
            caption="File IO"
            storageKey="resources-file-io"
            .columns=${this.fileIOColumns()}
            .rows=${isPlaybackMode.get() ? (playbackData.get()?.file_io || []) : this.fileIO}
            defaultSortKey="size_mb"
            defaultSortDir="desc"
            .getRowKey=${(f: Record<string, unknown>, i: number) => `${String(f['database_name'] ?? '')}:${String(f['file_type'] ?? '')}:${i}`}
            emptyText="No file I/O samples recorded."
          ></dv-data-table>
        </div>
        <div class="card">
          <h2>Host OS &amp; Hypervisor (Opt-In)</h2>
          ${this.host.length === 0
            ? html`<p class="muted">No opt-in host telemetry recorded for this target.</p>`
            : html`
                <dv-data-table
                  caption="Host telemetry"
                  storageKey="resources-host"
                  .columns=${this.hostColumns()}
                  .rows=${this.host}
                  defaultSortKey="host_cpu_pct"
                  defaultSortDir="desc"
                  .getRowKey=${(h: Record<string, unknown>, i: number) => `${String(h['ts_ms'] ?? '')}:${i}`}
                  emptyText="No host telemetry recorded."
                ></dv-data-table>
              `}
        </div>
      </div>
    `;
  }
}
