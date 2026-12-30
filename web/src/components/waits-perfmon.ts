import { LitElement, html } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { SignalWatcher } from '@lit-labs/signals';
import { activeTargetId, timeRange } from '../state/store';
import { apiFetch } from '../api/client';

@customElement('waits-perfmon')
export class WaitsPerfmon extends SignalWatcher(LitElement) {
  createRenderRoot() {
    return this;
  }

  @state() private waits: Record<string, unknown>[] = [];
  @state() private counters: Record<string, unknown>[] = [];
  @state() private includeBenign = false;
  @state() private poisonOnly = false;

  override connectedCallback() {
    super.connectedCallback();
    void this.load();
  }

  private async load() {
    const tid = activeTargetId.get();
    if (!tid) return;
    const tr = timeRange.get();
    const [w, p] = await Promise.all([
      apiFetch<Record<string, unknown>[]>(
        `/api/v1/targets/${encodeURIComponent(tid)}/waits?from=${tr.fromMs}&to=${tr.toMs}&include_benign=${this.includeBenign}&poison_only=${this.poisonOnly}`,
      ).catch(() => []),
      apiFetch<{ counters: Record<string, unknown>[] }>(
        `/api/v1/targets/${encodeURIComponent(tid)}/perfmon?from=${tr.fromMs}&to=${tr.toMs}&include_baseline=true`,
      ).catch(() => ({ counters: [] })),
    ]);
    this.waits = w || [];
    this.counters = p.counters || [];
  }

  override render() {
    return html`
      <div class="grid grid-2">
        <div class="card">
          <div class="toolbar">
            <h2 style="margin:0">Wait Statistics</h2>
            <span class="spacer"></span>
            <label><input type="checkbox" .checked=${this.includeBenign} @change=${(e: Event) => { this.includeBenign = (e.target as HTMLInputElement).checked; void this.load(); }} /> Benign</label>
            <label><input type="checkbox" .checked=${this.poisonOnly} @change=${(e: Event) => { this.poisonOnly = (e.target as HTMLInputElement).checked; void this.load(); }} /> Poison only</label>
          </div>
          <div class="table-wrapper" tabindex="0" role="region" aria-label="Wait stats">
            <table>
              <thead><tr><th>Wait Type</th><th>Category</th><th>Poison</th><th>Wait ms Δ</th><th>Signal ms Δ</th></tr></thead>
              <tbody>
                ${this.waits.map(
                  (w) => html`
                    <tr>
                      <td>${String(w['wait_type'] ?? '')}</td>
                      <td>${String(w['wait_category'] ?? '')}</td>
                      <td>${w['is_poison'] ? html`<span class="badge badge-critical">POISON</span>` : 'no'}</td>
                      <td>${String(w['wait_time_ms_delta'] ?? 0)}</td>
                      <td>${String(w['signal_wait_ms_delta'] ?? 0)}</td>
                    </tr>
                  `,
                )}
              </tbody>
            </table>
          </div>
        </div>
        <div class="card">
          <h2>Perfmon / OS Counters (with 14-day Baseline)</h2>
          <div class="table-wrapper" tabindex="0" role="region" aria-label="Perfmon counters">
            <table>
              <thead><tr><th>Object</th><th>Counter</th><th>Instance</th><th>Value</th><th>Δ/sec</th></tr></thead>
              <tbody>
                ${this.counters.map(
                  (c) => html`
                    <tr>
                      <td>${String(c['object_name'] ?? '')}</td>
                      <td>${String(c['counter_name'] ?? '')}</td>
                      <td>${String(c['instance_name'] ?? '')}</td>
                      <td>${String(c['cntr_value'] ?? 0)}</td>
                      <td>${Number(c['delta_per_sec'] ?? 0).toFixed(2)}</td>
                    </tr>
                  `,
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    `;
  }
}
