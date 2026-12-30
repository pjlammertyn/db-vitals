import { LitElement, html } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { SignalWatcher } from '@lit-labs/signals';
import { activeTargetId, timeRange } from '../state/store';
import { apiFetch } from '../api/client';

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
          <div class="table-wrapper" tabindex="0" role="region" aria-label="Memory clerks">
            <table>
              <thead><tr><th>Clerk</th><th>Pages MB</th><th>Virtual MB</th></tr></thead>
              <tbody>
                ${this.clerks.slice(0, 20).map((c) => html`<tr><td>${String(c['clerk_type'] ?? '')}</td><td>${Number(c['pages_mb'] ?? 0).toFixed(1)}</td><td>${Number(c['virtual_committed_mb'] ?? 0).toFixed(1)}</td></tr>`)}
              </tbody>
            </table>
          </div>
        </div>
        <div class="card">
          <h2>TempDB / Temp Files Breakdown</h2>
          <div class="table-wrapper" tabindex="0" role="region" aria-label="TempDB stats">
            <table>
              <thead><tr><th>User MB</th><th>Internal MB</th><th>Version Store MB</th><th>Unallocated MB</th></tr></thead>
              <tbody>
                ${this.tempdb.slice(-10).map((t) => html`<tr><td>${Number(t['user_objects_mb'] ?? 0).toFixed(1)}</td><td>${Number(t['internal_objects_mb'] ?? 0).toFixed(1)}</td><td>${Number(t['version_store_mb'] ?? 0).toFixed(1)}</td><td>${Number(t['unallocated_mb'] ?? 0).toFixed(1)}</td></tr>`)}
              </tbody>
            </table>
          </div>
        </div>
        <div class="card">
          <h2>File I/O Latency &amp; Throughput</h2>
          <div class="table-wrapper" tabindex="0" role="region" aria-label="File IO">
            <table>
              <thead><tr><th>Database</th><th>Type</th><th>Reads Δ</th><th>Writes Δ</th><th>Size MB</th></tr></thead>
              <tbody>
                ${this.fileIO.slice(0, 25).map((f) => html`<tr><td>${String(f['database_name'] ?? '')}</td><td>${String(f['file_type'] ?? '')}</td><td>${String(f['reads_delta'] ?? 0)}</td><td>${String(f['writes_delta'] ?? 0)}</td><td>${Number(f['size_mb'] ?? 0).toFixed(1)}</td></tr>`)}
              </tbody>
            </table>
          </div>
        </div>
        <div class="card">
          <h2>Host OS &amp; Hypervisor (Opt-In)</h2>
          ${this.host.length === 0
            ? html`<p class="muted">No opt-in host telemetry recorded for this target.</p>`
            : html`
                <div class="table-wrapper" tabindex="0" role="region" aria-label="Host telemetry">
                  <table>
                    <thead><tr><th>Host CPU %</th><th>Steal %</th><th>Ready ms</th><th>Mem Avail MB</th><th>Swap MB</th></tr></thead>
                    <tbody>
                      ${this.host.slice(-10).map((h) => html`<tr><td>${Number(h['host_cpu_pct'] ?? 0).toFixed(1)}</td><td>${Number(h['stolen_cpu_pct'] ?? 0).toFixed(1)}</td><td>${Number(h['cpu_ready_ms'] ?? 0).toFixed(1)}</td><td>${Number(h['host_mem_avail_mb'] ?? 0).toFixed(0)}</td><td>${Number(h['swap_used_mb'] ?? 0).toFixed(0)}</td></tr>`)}
                    </tbody>
                  </table>
                </div>
              `}
        </div>
      </div>
    `;
  }
}
