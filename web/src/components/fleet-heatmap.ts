import { LitElement, html } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { SignalWatcher } from '@lit-labs/signals';
import { activeGroupId, activeTargetId, activeWorkspace } from '../state/store';
import { normalizeSnapshot, type Target } from '../state/types';
import { apiFetch, connectTargetSSE } from '../api/client';

interface FleetRow {
  target: Target;
  health: string;
  alarm_counts: Record<string, number>;
  snapshot: Record<string, unknown> | null;
}

@customElement('fleet-heatmap')
export class FleetHeatmap extends SignalWatcher(LitElement) {
  createRenderRoot() {
    return this;
  }

  @state() private rows: FleetRow[] = [];
  @state() private loading = false;

  override connectedCallback() {
    super.connectedCallback();
    void this.load();
  }

  private async load() {
    this.loading = true;
    try {
      const g = activeGroupId.get();
      const q = g ? `?group_id=${encodeURIComponent(g)}` : '';
      this.rows = await apiFetch<FleetRow[]>(`/api/v1/fleet${q}`);
    } catch {
      this.rows = [];
    } finally {
      this.loading = false;
    }
  }

  private openTarget(id: string) {
    activeTargetId.set(id);
    activeWorkspace.set('overview');
    void connectTargetSSE(id);
  }

  override render() {
    return html`
      <div class="toolbar">
        <h2 style="margin:0">Fleet Heat Map</h2>
        <span class="spacer"></span>
        <button class="btn" type="button" @click=${() => void this.load()}>${this.loading ? 'Loading…' : 'Refresh'}</button>
      </div>
      ${this.rows.length === 0
        ? html`<div class="card">No targets registered yet. Open <strong>Alarms &amp; Admin</strong> to add a read-only SQL Server or PostgreSQL target.</div>`
        : html`
            <div class="grid grid-3">
              ${this.rows.map((r) => {
                const s = normalizeSnapshot(r.snapshot);
                return html`
                  <div class="card" style="cursor:pointer" @click=${() => this.openTarget(r.target.id)}>
                    <div class="toolbar" style="margin-bottom:0.4rem">
                      <strong>${r.target.name}</strong>
                      <span class="spacer"></span>
                      <span class="badge badge-${r.health}">${r.health}</span>
                    </div>
                    <div class="muted">${r.target.engine.toUpperCase()} · ${r.target.platform} · TLS: ${r.target.tls_mode}</div>
                    <div class="grid grid-2" style="margin-top:0.6rem">
                      <div><span class="muted">CPU</span><div class="kpi">${s ? s.cpuPct.toFixed(1) : '—'}%</div></div>
                      <div><span class="muted">Mem</span><div class="kpi">${s ? s.memUsedPct.toFixed(1) : '—'}%</div></div>
                      <div><span class="muted">Blocked</span><div>${s ? s.blockedCount : '—'}</div></div>
                      <div><span class="muted">Alarms</span><div>${r.alarm_counts['critical'] || 0}C / ${r.alarm_counts['medium'] || 0}W</div></div>
                    </div>
                  </div>
                `;
              })}
            </div>
          `}
    `;
  }
}
