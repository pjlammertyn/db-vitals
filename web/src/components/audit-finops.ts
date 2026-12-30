import { LitElement, html } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { SignalWatcher } from '@lit-labs/signals';
import { activeTargetId } from '../state/store';
import { apiFetch, downloadWithAuth } from '../api/client';

@customElement('audit-finops')
export class AuditFinops extends SignalWatcher(LitElement) {
  createRenderRoot() {
    return this;
  }

  @state() private score = 100;
  @state() private findings: Record<string, unknown>[] = [];
  @state() private configs: Record<string, unknown>[] = [];
  @state() private diffOnly = true;
  @state() private finops: Record<string, unknown> | null = null;
  @state() private reportType = 'executive_summary';

  override connectedCallback() {
    super.connectedCallback();
    void this.load();
  }

  private async load() {
    const tid = activeTargetId.get();
    if (!tid) return;
    const [hc, cfg, fo] = await Promise.all([
      apiFetch<{ overall_score: number; findings: Record<string, unknown>[] }>(`/api/v1/targets/${encodeURIComponent(tid)}/health-checks`).catch(() => ({ overall_score: 100, findings: [] })),
      apiFetch<Record<string, unknown>[]>(`/api/v1/targets/${encodeURIComponent(tid)}/config?diff_only=${this.diffOnly}`).catch(() => []),
      apiFetch<Record<string, unknown>>(`/api/v1/targets/${encodeURIComponent(tid)}/finops/insights`).catch(() => null),
    ]);
    this.score = hc.overall_score;
    this.findings = hc.findings || [];
    this.configs = cfg || [];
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
          <div class="meter"><span style="width:${Math.max(0, Math.min(100, this.score))}%"></span></div>
          <div class="table-wrapper" style="margin-top:0.6rem" tabindex="0" role="region" aria-label="Health checks">
            <table>
              <thead><tr><th>Rule</th><th>Severity</th><th>Title</th><th>Recommendation</th></tr></thead>
              <tbody>
                ${this.findings.map((f) => html`<tr><td>${String(f['rule_id'] ?? '')}</td><td><span class="badge badge-${f['severity'] === 'critical' || f['severity'] === 'high' ? 'critical' : 'warning'}">${String(f['severity'] ?? '')}</span></td><td>${String(f['title'] ?? '')}</td><td>${String(f['recommendation'] ?? '')}</td></tr>`)}
              </tbody>
            </table>
          </div>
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
          <div class="table-wrapper" tabindex="0" role="region" aria-label="Config snapshots">
            <table>
              <thead><tr><th>Scope</th><th>Key</th><th>Prev</th><th>Current</th></tr></thead>
              <tbody>
                ${this.configs.map((c) => html`<tr><td>${String(c['scope'] ?? '')}</td><td>${String(c['config_key'] ?? '')}</td><td>${String(c['prev_value'] ?? '—')}</td><td>${String(c['config_value'] ?? '')}</td></tr>`)}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    `;
  }
}
