import { LitElement, html } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { SignalWatcher } from '@lit-labs/signals';
import { activeTargetId } from '../state/store';
import { apiFetch, downloadWithAuth } from '../api/client';
import type { DataTableColumn } from './dv-data-table-helper';

@customElement('audit-finops')
export class AuditFinops extends SignalWatcher(LitElement) {
  createRenderRoot() {
    return this;
  }

  @state() private score = 100;
  @state() private findings: Record<string, unknown>[] = [];
  @state() private configs: Record<string, unknown>[] = [];
  @state() private diffOnly = true;
  @state() private schemaObjects: Record<string, unknown>[] = [];
  @state() private schemaDiffOnly = false;
  @state() private finops: Record<string, unknown> | null = null;
  @state() private reportType = 'executive_summary';

  override connectedCallback() {
    super.connectedCallback();
    void this.load();
  }

  private findingColumns(): DataTableColumn<Record<string, unknown>>[] {
    return [
      { id: 'rule_id', label: 'Rule', defaultWidth: 165 },
      {
        id: 'severity',
        label: 'Severity',
        defaultWidth: 105,
        render: (f) => html`<span class="badge badge-${f['severity'] === 'critical' || f['severity'] === 'high' ? 'critical' : 'warning'}">${String(f['severity'] ?? '')}</span>`,
      },
      { id: 'title', label: 'Title', defaultWidth: 220 },
      { id: 'recommendation', label: 'Recommendation', defaultWidth: 300 },
    ];
  }

  private configColumns(): DataTableColumn<Record<string, unknown>>[] {
    return [
      { id: 'scope', label: 'Scope', defaultWidth: 120 },
      { id: 'config_key', label: 'Key', defaultWidth: 220 },
      { id: 'prev_value', label: 'Prev', defaultWidth: 140, render: (c) => String(c['prev_value'] ?? '—') },
      { id: 'config_value', label: 'Current', defaultWidth: 160 },
    ];
  }

  private schemaColumns(): DataTableColumn<Record<string, unknown>>[] {
    return [
      { id: 'entity_name', label: 'Schema', defaultWidth: 160 },
      { id: 'config_key', label: 'Object', defaultWidth: 210 },
      { id: 'prev_value', label: 'Prev Fingerprint', defaultWidth: 160, render: (c) => String(c['prev_value'] ?? '—') },
      {
        id: 'config_value',
        label: 'Current / Status',
        defaultWidth: 160,
        render: (c) => (c['config_value'] === 'DROPPED' ? html`<span class="badge badge-critical">DROPPED</span>` : String(c['config_value'] ?? '')),
      },
      { id: 'ts_ms', label: 'Seen At', defaultWidth: 170, type: 'date', render: (c) => new Date(Number(c['ts_ms'] ?? 0)).toLocaleString() },
    ];
  }

  private async load() {
    const tid = activeTargetId.get();
    if (!tid) return;
    const [hc, cfg, sc, fo] = await Promise.all([
      apiFetch<{ overall_score: number; findings: Record<string, unknown>[] }>(`/api/v1/targets/${encodeURIComponent(tid)}/health-checks`).catch(() => ({ overall_score: 100, findings: [] })),
      apiFetch<Record<string, unknown>[]>(`/api/v1/targets/${encodeURIComponent(tid)}/config?diff_only=${this.diffOnly}`).catch(() => []),
      apiFetch<Record<string, unknown>[]>(`/api/v1/targets/${encodeURIComponent(tid)}/schema-objects?diff_only=${this.schemaDiffOnly}`).catch(() => []),
      apiFetch<Record<string, unknown>>(`/api/v1/targets/${encodeURIComponent(tid)}/finops/insights`).catch(() => null),
    ]);
    this.score = hc.overall_score;
    this.findings = hc.findings || [];
    this.configs = cfg || [];
    this.schemaObjects = sc || [];
    this.finops = fo;
  }

  private async runHealthChecks() {
    const tid = activeTargetId.get();
    if (!tid) return;
    await apiFetch(`/api/v1/targets/${encodeURIComponent(tid)}/health-checks/run`, { method: 'POST', body: '{}' });
    await this.load();
  }

  override render() {
    const tid = activeTargetId.get() || '';
    return html`
      <div class="grid grid-2">
        <div class="card">
          <div class="toolbar">
            <h2 style="margin:0">Health Check Score: ${this.score.toFixed(0)} / 100</h2>
            <span class="spacer"></span>
            <button class="btn btn-primary" type="button" @click=${() => void this.runHealthChecks()}>Re-run Checks</button>
          </div>
          <div class="meter" style="margin-bottom:0.65rem"><span style="width:${Math.max(0, Math.min(100, this.score))}%"></span></div>
          <dv-data-table
            caption="Health checks"
            storageKey="audit-health-checks"
            .columns=${this.findingColumns()}
            .rows=${this.findings}
            defaultSortKey="severity"
            defaultSortDir="asc"
            .getRowKey=${(f: Record<string, unknown>, i: number) => `${String(f['rule_id'] ?? '')}:${i}`}
            emptyText="No health check findings."
          ></dv-data-table>
        </div>
        <div class="card">
          <h2>Reports &amp; FinOps Insights</h2>
          <div class="toolbar">
            <select .value=${this.reportType} @change=${(e: Event) => (this.reportType = (e.target as HTMLSelectElement).value)}>
              <option value="executive_summary">Executive Summary</option>
              <option value="capacity">Capacity Forecast</option>
              <option value="top_workload">Top Workload</option>
              <option value="availability">Availability Audit</option>
              <option value="health_audit">Health Audit</option>
            </select>
            <button class="btn" type="button" @click=${() => void downloadWithAuth(`/api/v1/targets/${encodeURIComponent(tid)}/reports/${this.reportType}?format=csv`, `${this.reportType}.csv`)}>CSV</button>
            <button class="btn" type="button" @click=${() => void downloadWithAuth(`/api/v1/targets/${encodeURIComponent(tid)}/reports/${this.reportType}?format=html`, `${this.reportType}.html`)}>Print HTML</button>
          </div>
          ${this.finops
            ? html`
                <p>Right-sizing: <strong>${String(this.finops['right_sizing_status'] ?? 'n/a')}</strong></p>
                <p class="muted">Est. monthly savings: $${Number(this.finops['est_monthly_savings_usd'] ?? 0).toFixed(2)} · Unused index waste: ${Number(this.finops['unused_index_waste_gb'] ?? 0).toFixed(2)} GB</p>
              `
            : html`<p class="muted">Configure a FinOps profile via API to view cost attribution.</p>`}
        </div>
        <div class="card">
          <div class="toolbar">
            <h2 style="margin:0">Config &amp; Trace Flag Drift</h2>
            <span class="spacer"></span>
            <label><input type="checkbox" .checked=${this.diffOnly} @change=${(e: Event) => { this.diffOnly = (e.target as HTMLInputElement).checked; void this.load(); }} /> Diff only</label>
          </div>
          <dv-data-table
            caption="Config snapshots"
            storageKey="audit-config-drift"
            .columns=${this.configColumns()}
            .rows=${this.configs}
            defaultSortKey="config_key"
            defaultSortDir="asc"
            .getRowKey=${(c: Record<string, unknown>, i: number) => `${String(c['scope'] ?? '')}:${String(c['config_key'] ?? '')}:${i}`}
            emptyText="No configuration changes detected."
          ></dv-data-table>
        </div>
        <div class="card">
          <div class="toolbar">
            <h2 style="margin:0">Schema Inventory &amp; DDL Drift</h2>
            <span class="spacer"></span>
            <label><input type="checkbox" .checked=${this.schemaDiffOnly} @change=${(e: Event) => { this.schemaDiffOnly = (e.target as HTMLInputElement).checked; void this.load(); }} /> Diff only</label>
          </div>
          <dv-data-table
            caption="Schema objects"
            storageKey="audit-schema-objects"
            .columns=${this.schemaColumns()}
            .rows=${this.schemaObjects}
            defaultSortKey="ts_ms"
            defaultSortDir="desc"
            .getRowKey=${(c: Record<string, unknown>, i: number) => `${String(c['entity_name'] ?? '')}:${String(c['config_key'] ?? '')}:${i}`}
            emptyText="No schema objects recorded yet."
          ></dv-data-table>
        </div>
      </div>
    `;
  }
}
