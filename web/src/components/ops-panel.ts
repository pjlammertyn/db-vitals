import { LitElement, html } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { SignalWatcher } from '@lit-labs/signals';
import { activeTargetId } from '../state/store';
import { apiFetch } from '../api/client';

@customElement('ops-panel')
export class OpsPanel extends SignalWatcher(LitElement) {
  createRenderRoot() {
    return this;
  }

  @state() private databases: Record<string, unknown>[] = [];
  @state() private hadr: Record<string, unknown>[] = [];
  @state() private jobs: Record<string, unknown>[] = [];

  override connectedCallback() {
    super.connectedCallback();
    void this.load();
  }

  private async load() {
    const tid = activeTargetId.get();
    if (!tid) return;
    const [d, h, j] = await Promise.all([
      apiFetch<Record<string, unknown>[]>(`/api/v1/targets/${encodeURIComponent(tid)}/databases`).catch(() => []),
      apiFetch<Record<string, unknown>[]>(`/api/v1/targets/${encodeURIComponent(tid)}/hadr`).catch(() => []),
      apiFetch<Record<string, unknown>[]>(`/api/v1/targets/${encodeURIComponent(tid)}/jobs`).catch(() => []),
    ]);
    this.databases = d || [];
    this.hadr = h || [];
    this.jobs = j || [];
  }

  override render() {
    return html`
      <div class="grid grid-2">
        <div class="card">
          <h2>Databases &amp; Backup / Autovacuum Health</h2>
          <div class="table-wrapper" tabindex="0" role="region" aria-label="Databases">
            <table>
              <thead><tr><th>Database</th><th>State</th><th>Data MB</th><th>Log MB</th><th>VLF</th><th>XID Age</th></tr></thead>
              <tbody>
                ${this.databases.map((d) => html`<tr><td>${String(d['database_name'] ?? '')}</td><td>${String(d['state_desc'] ?? '')}</td><td>${Number(d['data_size_mb'] ?? 0).toFixed(1)}</td><td>${Number(d['log_size_mb'] ?? 0).toFixed(1)}</td><td>${String(d['vlf_count'] ?? 0)}</td><td>${String(d['autovacuum_age'] ?? 0)}</td></tr>`)}
              </tbody>
            </table>
          </div>
        </div>
        <div class="card">
          <h2>HA / DR &amp; Replication</h2>
          <div class="table-wrapper" tabindex="0" role="region" aria-label="HA DR status">
            <table>
              <thead><tr><th>Kind</th><th>Replica</th><th>Role</th><th>Sync</th><th>Lag ms</th></tr></thead>
              <tbody>
                ${this.hadr.map((h) => html`<tr><td>${String(h['ha_kind'] ?? '')}</td><td>${String(h['replica_name'] ?? '')}</td><td>${String(h['role'] ?? '')}</td><td>${String(h['sync_state'] ?? '')}</td><td>${String(h['lag_ms'] ?? 0)}</td></tr>`)}
              </tbody>
            </table>
          </div>
        </div>
        <div class="card">
          <h2>SQL Agent Jobs &amp; Anomaly Flags</h2>
          <div class="table-wrapper" tabindex="0" role="region" aria-label="SQL Agent jobs">
            <table>
              <thead><tr><th>Job</th><th>Status</th><th>Duration s</th><th>p95 s</th><th>Anomaly</th></tr></thead>
              <tbody>
                ${this.jobs.map((j) => html`<tr><td>${String(j['job_name'] ?? '')}</td><td>${String(j['status'] ?? '')}</td><td>${String(j['run_duration_s'] ?? 0)}</td><td>${Number(j['p95_duration_s'] ?? 0).toFixed(1)}</td><td>${j['is_anomaly'] ? html`<span class="badge badge-warning">anomaly</span>` : 'ok'}</td></tr>`)}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    `;
  }
}
