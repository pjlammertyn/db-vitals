import { LitElement, html } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { SignalWatcher } from '@lit-labs/signals';
import { activeTargetId, securityStatus, targetsList } from '../state/store';
import type { Alarm, CollectorHealthRow, Target } from '../state/types';
import { apiFetch } from '../api/client';
import type { DataTableColumn } from './dv-data-table-helper';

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

  private alarmColumns(): DataTableColumn<Alarm>[] {
    return [
      { id: 'target_id', label: 'Target', defaultWidth: 145 },
      {
        id: 'severity',
        label: 'Severity',
        defaultWidth: 105,
        render: (a) => html`<span class="badge badge-${a.severity === 'critical' || a.severity === 'high' ? 'critical' : 'warning'}">${a.severity}</span>`,
      },
      { id: 'state', label: 'State', defaultWidth: 115 },
      { id: 'summary', label: 'Summary', defaultWidth: 320 },
      {
        id: 'actions',
        label: 'Actions',
        defaultWidth: 170,
        sortable: false,
        render: (a) => html`
          <button class="btn" type="button" @click=${() => void this.snooze(a.id)}>Snooze 1h</button>
          <button class="btn" type="button" @click=${() => void this.ack(a.id)}>Ack</button>
        `,
      },
    ];
  }

  private healthColumns(): DataTableColumn<CollectorHealthRow>[] {
    return [
      { id: 'collector_name', label: 'Collector', defaultWidth: 190 },
      { id: 'status', label: 'Status', defaultWidth: 105 },
      { id: 'duration_ms', label: 'Duration ms', defaultWidth: 115, type: 'number', align: 'end' },
      { id: 'rows_collected', label: 'Rows', defaultWidth: 95, type: 'number', align: 'end' },
      {
        id: 'error_message',
        label: 'Code / Error',
        defaultWidth: 320,
        render: (r) => `${r.error_code} ${r.error_message}`.trim() || '—',
        title: (r) => `${r.error_code} ${r.error_message}`.trim(),
        searchValue: (r) => `${r.error_code} ${r.error_message}`,
      },
    ];
  }

  private auditColumns(): DataTableColumn<Record<string, unknown>>[] {
    return [
      { id: 'ts_ms', label: 'Time', defaultWidth: 195, type: 'date', render: (e) => new Date(Number(e['ts_ms'] ?? 0)).toISOString() },
      { id: 'actor', label: 'Actor', defaultWidth: 120 },
      { id: 'action', label: 'Action', defaultWidth: 185 },
      { id: 'resource_id', label: 'Resource', defaultWidth: 160 },
      { id: 'outcome', label: 'Outcome', defaultWidth: 100 },
    ];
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
              <dv-data-table
                caption="Alarms"
                storageKey="admin-alarms"
                .columns=${this.alarmColumns()}
                .rows=${this.alarms}
                defaultSortKey="severity"
                defaultSortDir="asc"
                rowKey="id"
                emptyText="No alarms."
              ></dv-data-table>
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
                  <dv-data-table
                    caption="Collection health"
                    storageKey="admin-collection-health"
                    .columns=${this.healthColumns()}
                    .rows=${this.runs}
                    defaultSortKey="duration_ms"
                    defaultSortDir="desc"
                    rowKey="id"
                    emptyText="No collector runs recorded."
                  ></dv-data-table>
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
                  <dv-data-table
                    caption="Security audit log"
                    storageKey="admin-audit-log"
                    .columns=${this.auditColumns()}
                    .rows=${this.auditLog}
                    defaultSortKey="ts_ms"
                    defaultSortDir="desc"
                    .getRowKey=${(e: Record<string, unknown>, i: number) => `${String(e['ts_ms'] ?? '')}:${i}`}
                    emptyText="No audit log entries."
                  ></dv-data-table>
                `}
      </div>
    `;
  }
}
