import { LitElement, html } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { SignalWatcher } from '@lit-labs/signals';
import { activeTargetId, timeRange } from '../state/store';
import { apiFetch } from '../api/client';

const DIMS = ['wait_category', 'wait_event', 'sql_hash', 'database_name', 'login_name', 'app_name', 'host_name'];

@customElement('ash-explorer')
export class AshExplorer extends SignalWatcher(LitElement) {
  createRenderRoot() {
    return this;
  }

  @state() private tab: 'ash' | 'sessions' = 'ash';
  @state() private groupBy = 'wait_category';
  @state() private filter = '';
  @state() private top: { key: string; count: number }[] = [];
  @state() private total = 0;
  @state() private sessions: Record<string, unknown>[] = [];

  override connectedCallback() {
    super.connectedCallback();
    void this.load();
  }

  private async load() {
    const tid = activeTargetId.get();
    if (!tid) return;
    const tr = timeRange.get();
    if (this.tab === 'ash') {
      const res = await apiFetch<{ total: number; top: { key: string; count: number }[] }>(
        `/api/v1/targets/${encodeURIComponent(tid)}/ash?from=${tr.fromMs}&to=${tr.toMs}&group_by=${encodeURIComponent(this.groupBy)}&filter=${encodeURIComponent(this.filter)}`,
      ).catch(() => ({ total: 0, top: [] }));
      this.total = res.total;
      this.top = res.top || [];
    } else {
      const res = await apiFetch<{ sessions: Record<string, unknown>[] }>(
        `/api/v1/targets/${encodeURIComponent(tid)}/sessions`,
      ).catch(() => ({ sessions: [] }));
      this.sessions = res.sessions || [];
    }
  }

  override render() {
    return html`
      <div class="card">
        <div class="subtabs" role="tablist">
          <button type="button" role="tab" aria-selected=${this.tab === 'ash' ? 'true' : 'false'} @click=${() => { this.tab = 'ash'; void this.load(); }}>1s ASH (7-Dim)</button>
          <button type="button" role="tab" aria-selected=${this.tab === 'sessions' ? 'true' : 'false'} @click=${() => { this.tab = 'sessions'; void this.load(); }}>Active Sessions &amp; Locks</button>
        </div>
        ${this.tab === 'ash'
          ? html`
              <div class="toolbar">
                <label>Group by:
                  <select .value=${this.groupBy} @change=${(e: Event) => { this.groupBy = (e.target as HTMLSelectElement).value; void this.load(); }}>
                    ${DIMS.map((d) => html`<option value=${d}>${d}</option>`)}
                  </select>
                </label>
                <input placeholder="Cross-filter k:v,k:v" .value=${this.filter} @change=${(e: Event) => (this.filter = (e.target as HTMLInputElement).value)} />
                <button class="btn" type="button" @click=${() => void this.load()}>Apply</button>
                <span class="muted">Samples: ${this.total}</span>
              </div>
              <div class="table-wrapper" tabindex="0" role="region" aria-label="ASH breakdown">
                <table>
                  <thead><tr><th>${this.groupBy}</th><th>Samples</th><th>Share</th></tr></thead>
                  <tbody>
                    ${this.top.map(
                      (row) => html`
                        <tr style="cursor:pointer" @click=${() => { this.filter = `${this.groupBy}:${row.key}`; void this.load(); }}>
                          <td>${row.key || '(none)'}</td>
                          <td>${row.count}</td>
                          <td>${this.total > 0 ? ((row.count / this.total) * 100).toFixed(1) : '0.0'}%</td>
                        </tr>
                      `,
                    )}
                  </tbody>
                </table>
              </div>
            `
          : html`
              <div class="table-wrapper" tabindex="0" role="region" aria-label="Active sessions">
                <table>
                  <thead><tr><th>Session</th><th>Blocking</th><th>Wait</th><th>Database</th><th>Login</th><th>SQL Hash</th></tr></thead>
                  <tbody>
                    ${this.sessions.map(
                      (s) => html`
                        <tr>
                          <td>${String(s['session_id'] ?? '')}</td>
                          <td>${String(s['blocking_pid'] ?? '')}</td>
                          <td>${String(s['wait_event'] ?? '')}</td>
                          <td>${String(s['database_name'] ?? '')}</td>
                          <td>${String(s['login_name'] ?? '')}</td>
                          <td>${String(s['sql_hash'] ?? '').slice(0, 12)}</td>
                        </tr>
                      `,
                    )}
                  </tbody>
                </table>
              </div>
            `}
      </div>
    `;
  }
}
