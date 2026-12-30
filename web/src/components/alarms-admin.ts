import { LitElement, html } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { SignalWatcher } from '@lit-labs/signals';
import { activeTargetId, securityStatus, targetsList } from '../state/store';
import type { Alarm, CollectorHealthRow, Target } from '../state/types';
import { apiFetch } from '../api/client';

@customElement('alarms-admin')
export class AlarmsAdmin extends SignalWatcher(LitElement) {
  createRenderRoot() {
    return this;
  }

  @state() private tab: 'alarms' | 'targets' | 'health' | 'security' = 'alarms';
  @state() private alarms: Alarm[] = [];
  @state() private runs: CollectorHealthRow[] = [];
  @state() private auditLog: Record<string, unknown>[] = [];
  @state() private newId = '';
  @state() private newName = '';
  @state() private newEngine: 'mssql' | 'postgres' = 'postgres';
  @state() private newEnvVar = 'DB_VITALS_TARGET_PG_DSN';
  @state() private statusMsg = '';

  override connectedCallback() {
    super.connectedCallback();
    void this.load();
  }

  private async load() {
    const tid = activeTargetId.get();
    const [alarms, audit] = await Promise.all([
      apiFetch<Alarm[]>('/api/v1/alarms').catch(() => []),
      apiFetch<Record<string, unknown>[]>('/api/v1/security/audit-log?limit=100').catch(() => []),
    ]);
    this.alarms = alarms || [];
    this.auditLog = audit || [];
    if (tid) {
      this.runs = await apiFetch<CollectorHealthRow[]>(`/api/v1/targets/${encodeURIComponent(tid)}/collection-health`).catch(() => []);
    }
  }

  private async createTarget(ev: Event) {
    ev.preventDefault();
    try {
      await apiFetch('/api/v1/targets', {
        method: 'POST',
        body: JSON.stringify({
          id: this.newId,
          name: this.newName,
          engine: this.newEngine,
          dsn_env_var: this.newEnvVar,
          tls_mode: 'verify-full',
          enabled: true,
        }),
      });
      this.statusMsg = `Created target ${this.newId}`;
      this.newId = '';
      this.newName = '';
      const list = await apiFetch<Target[]>('/api/v1/targets');
      targetsList.set(list);
      if (!activeTargetId.get() && list.length > 0) activeTargetId.set(list[0].id);
      await this.load();
    } catch (err) {
      this.statusMsg = err instanceof Error ? err.message : String(err);
    }
  }

  private async snooze(id: number) {
    await apiFetch(`/api/v1/alarms/${id}/snooze`, { method: 'POST', body: JSON.stringify({ duration_m: 60, note: 'Snoozed from UI' }) });
    await this.load();
  }

  private async ack(id: number) {
    await apiFetch(`/api/v1/alarms/${id}/acknowledge`, { method: 'POST', body: JSON.stringify({ note: 'Acked from UI' }) });
    await this.load();
  }

  override render() {
    const sec = securityStatus.get();
    return html`
      <div class="card">
        <div class="subtabs" role="tablist">
          <button type="button" role="tab" aria-selected=${this.tab === 'alarms' ? 'true' : 'false'} @click=${() => (this.tab = 'alarms')}>Alarms</button>
          <button type="button" role="tab" aria-selected=${this.tab === 'targets' ? 'true' : 'false'} @click=${() => (this.tab = 'targets')}>Targets &amp; Admin</button>
          <button type="button" role="tab" aria-selected=${this.tab === 'health' ? 'true' : 'false'} @click=${() => (this.tab = 'health')}>Collection Health</button>
          <button type="button" role="tab" aria-selected=${this.tab === 'security' ? 'true' : 'false'} @click=${() => (this.tab = 'security')}>Security &amp; Audit Log</button>
        </div>

        ${this.statusMsg ? html`<p class="muted">${this.statusMsg}</p>` : ''}

        ${this.tab === 'alarms'
          ? html`
              <div class="table-wrapper" tabindex="0" role="region" aria-label="Alarms">
                <table>
                  <thead><tr><th>Target</th><th>Severity</th><th>State</th><th>Summary</th><th>Actions</th></tr></thead>
                  <tbody>
                    ${this.alarms.map(
                      (a) => html`
                        <tr>
                          <td>${a.target_id}</td>
                          <td><span class="badge badge-${a.severity === 'critical' || a.severity === 'high' ? 'critical' : 'warning'}">${a.severity}</span></td>
                          <td>${a.state}</td>
                          <td>${a.summary}</td>
                          <td>
                            <button class="btn" type="button" @click=${() => void this.snooze(a.id)}>Snooze 1h</button>
                            <button class="btn" type="button" @click=${() => void this.ack(a.id)}>Ack</button>
                          </td>
                        </tr>
                      `,
                    )}
                  </tbody>
                </table>
              </div>
            `
          : this.tab === 'targets'
            ? html`
                <form class="toolbar" @submit=${this.createTarget}>
                  <input required pattern="^[a-z0-9-]+$" placeholder="target-id-slug" .value=${this.newId} @input=${(e: Event) => (this.newId = (e.target as HTMLInputElement).value)} />
                  <input required placeholder="Display Name" .value=${this.newName} @input=${(e: Event) => (this.newName = (e.target as HTMLInputElement).value)} />
                  <select .value=${this.newEngine} @change=${(e: Event) => (this.newEngine = (e.target as HTMLSelectElement).value as 'mssql' | 'postgres')}>
                    <option value="postgres">PostgreSQL</option>
                    <option value="mssql">SQL Server</option>
                  </select>
                  <input required placeholder="DSN_ENV_VAR (never plaintext)" .value=${this.newEnvVar} @input=${(e: Event) => (this.newEnvVar = (e.target as HTMLInputElement).value)} />
                  <button class="btn btn-primary" type="submit">Add Target</button>
                </form>
                <p class="muted">Targets reference environment variable names only — zero plaintext credentials are persisted.</p>
              `
            : this.tab === 'health'
              ? html`
                  <div class="table-wrapper" tabindex="0" role="region" aria-label="Collection health">
                    <table>
                      <thead><tr><th>Collector</th><th>Status</th><th>Duration ms</th><th>Rows</th><th>Code / Error</th></tr></thead>
                      <tbody>
                        ${this.runs.map((r) => html`<tr><td>${r.collector_name}</td><td>${r.status}</td><td>${r.duration_ms}</td><td>${r.rows_collected}</td><td>${r.error_code} ${r.error_message}</td></tr>`)}
                      </tbody>
                    </table>
                  </div>
                `
              : html`
                  ${sec
                    ? html`
                        <div class="grid grid-4" style="margin-bottom:0.85rem">
                          <div class="card"><span class="muted">Redaction</span><div class="kpi">${sec.redactionEnabled ? 'ON' : 'OFF'}</div></div>
                          <div class="card"><span class="muted">TLS</span><div class="kpi">${sec.tlsActive ? 'ACTIVE' : 'OFF'}</div></div>
                          <div class="card"><span class="muted">Auth Mode</span><div class="kpi">${sec.authMode}</div></div>
                          <div class="card"><span class="muted">Encryption at Rest</span><div class="kpi">${sec.encryptionAtRest ? 'AES-GCM' : 'OFF'}</div></div>
                        </div>
                      `
                    : ''}
                  <div class="table-wrapper" tabindex="0" role="region" aria-label="Security audit log">
                    <table>
                      <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Resource</th><th>Outcome</th></tr></thead>
                      <tbody>
                        ${this.auditLog.map((e) => html`<tr><td>${new Date(Number(e['ts_ms'] ?? 0)).toISOString()}</td><td>${String(e['actor'] ?? '')}</td><td>${String(e['action'] ?? '')}</td><td>${String(e['resource_id'] ?? '')}</td><td>${String(e['outcome'] ?? '')}</td></tr>`)}
                      </tbody>
                    </table>
                  </div>
                `}
      </div>
    `;
  }
}
