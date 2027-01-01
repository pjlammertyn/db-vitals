import { LitElement, html, nothing } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { SignalWatcher } from '@lit-labs/signals';
import { activeTargetId, timeRange } from '../state/store';
import { apiFetch, downloadWithAuth } from '../api/client';
import type { DataTableColumn } from './dv-data-table-helper';

@customElement('query-analytics')
export class QueryAnalytics extends SignalWatcher(LitElement) {
  createRenderRoot() {
    return this;
  }

  @state() private source = 'plan_cache';
  @state() private sortBy = 'duration';
  @state() private regressionsOnly = false;
  @state() private queries: Record<string, unknown>[] = [];
  @state() private selectedHash = '';
  @state() private sqlDetail = '';
  @state() private reproScript = '';
  @state() private plans: { id: number; plan_kind: string; plan_format: string }[] = [];

  override connectedCallback() {
    super.connectedCallback();
    void this.load();
  }

  private columns(): DataTableColumn<Record<string, unknown>>[] {
    return [
      {
        id: 'sql_hash',
        label: 'SQL Hash',
        defaultWidth: 140,
        render: (q) => html`<span class="detail-hash">${String(q['sql_hash'] ?? '').slice(0, 12)}</span>`,
        title: (q) => String(q['sql_hash'] ?? ''),
      },
      { id: 'database_name', label: 'Database', defaultWidth: 140 },
      { id: 'exec_count_delta', label: 'Execs', defaultWidth: 100, type: 'number', align: 'end', render: (q) => String(q['exec_count_delta'] ?? 0) },
      { id: 'total_duration_ms', label: 'Duration ms', defaultWidth: 120, type: 'number', align: 'end', render: (q) => Number(q['total_duration_ms'] ?? 0).toFixed(1) },
      { id: 'total_cpu_ms', label: 'CPU ms', defaultWidth: 110, type: 'number', align: 'end', render: (q) => Number(q['total_cpu_ms'] ?? 0).toFixed(1) },
      { id: 'total_logical_reads', label: 'Reads', defaultWidth: 115, type: 'number', align: 'end', render: (q) => String(q['total_logical_reads'] ?? 0) },
      { id: 'total_spills', label: 'Spills', defaultWidth: 95, type: 'number', align: 'end', render: (q) => String(q['total_spills'] ?? 0) },
    ];
  }

  private async load() {
    const tid = activeTargetId.get();
    if (!tid) return;
    const tr = timeRange.get();
    this.queries = await apiFetch<Record<string, unknown>[]>(
      `/api/v1/targets/${encodeURIComponent(tid)}/queries?source=${this.source}&sort=${this.sortBy}&regressions_only=${this.regressionsOnly}&from=${tr.fromMs}&to=${tr.toMs}`,
    ).catch(() => []);
  }

  private async inspect(hash: string) {
    const tid = activeTargetId.get();
    if (!tid) return;
    this.selectedHash = hash;
    this.reproScript = '';
    const res = await apiFetch<{ sql: { sql_text: string }; plans: { id: number; plan_kind: string; plan_format: string }[] }>(
      `/api/v1/targets/${encodeURIComponent(tid)}/sql/${encodeURIComponent(hash)}`,
    ).catch(() => null);
    if (res) {
      this.sqlDetail = res.sql.sql_text;
      this.plans = res.plans || [];
    }
  }

  private async fetchPlan() {
    const tid = activeTargetId.get();
    if (!tid || !this.selectedHash) return;
    await apiFetch(`/api/v1/targets/${encodeURIComponent(tid)}/sql/${encodeURIComponent(this.selectedHash)}/fetch-plan`, {
      method: 'POST',
      body: JSON.stringify({ actual: false }),
    });
    await this.inspect(this.selectedHash);
  }

  private async copyRepro() {
    const tid = activeTargetId.get();
    if (!tid || !this.selectedHash) return;
    const res = await apiFetch<{ script: string }>(
      `/api/v1/targets/${encodeURIComponent(tid)}/sql/${encodeURIComponent(this.selectedHash)}/repro`,
    );
    this.reproScript = res.script;
    await navigator.clipboard?.writeText(res.script).catch(() => undefined);
  }

  override render() {
    const tid = activeTargetId.get() || '';
    return html`
      <div class="card">
        <div class="subtabs" role="tablist">
          ${[
            ['plan_cache', 'Plan Cache'],
            ['procedure_stats', 'Procedures'],
            ['query_store', 'Query Store'],
            ['pg_stat_statements', 'pg_stat_statements'],
          ].map(
            ([id, label]) => html`
              <button type="button" role="tab" aria-selected=${this.source === id ? 'true' : 'false'} @click=${() => { this.source = id; void this.load(); }}>
                ${label}
              </button>
            `,
          )}
        </div>
        <div class="toolbar">
          <select .value=${this.sortBy} @change=${(e: Event) => { this.sortBy = (e.target as HTMLSelectElement).value; void this.load(); }}>
            <option value="duration">Sort: Duration</option>
            <option value="cpu">Sort: CPU</option>
            <option value="reads">Sort: Logical Reads</option>
            <option value="writes">Sort: Writes</option>
            <option value="executions">Sort: Executions</option>
            <option value="grants">Sort: Grants</option>
            <option value="spills">Sort: Spills</option>
          </select>
          <label><input type="checkbox" .checked=${this.regressionsOnly} @change=${(e: Event) => { this.regressionsOnly = (e.target as HTMLInputElement).checked; void this.load(); }} /> Regressions only</label>
          <button class="btn" type="button" @click=${() => void this.load()}>Refresh</button>
        </div>
        <dv-data-table
          caption="Top queries"
          storageKey="top-queries"
          .columns=${this.columns()}
          .rows=${this.queries}
          defaultSortKey="total_duration_ms"
          defaultSortDir="desc"
          rowKey="sql_hash"
          .selectedRowKey=${this.selectedHash}
          .clickable=${true}
          emptyText="No queries recorded for this source and time window."
          @dv-row-activate=${(e: CustomEvent<{ row: Record<string, unknown> }>) => void this.inspect(String(e.detail.row['sql_hash'] ?? ''))}
        ></dv-data-table>
      </div>

      ${this.selectedHash
        ? html`
            <div class="card" style="margin-top:0.85rem">
              <div class="toolbar">
                <h3 style="margin:0">Plan Inspector — ${this.selectedHash.slice(0, 16)}</h3>
                <span class="spacer"></span>
                <button class="btn" type="button" @click=${() => void this.fetchPlan()}>Fetch Plan (On-Demand)</button>
                <button class="btn btn-primary" type="button" @click=${() => void this.copyRepro()}>Copy Repro Script</button>
                ${this.plans.map(
                  (p) => html`
                    <button
                      class="btn"
                      type="button"
                      @click=${() => void downloadWithAuth(`/api/v1/targets/${encodeURIComponent(tid)}/plans/${p.id}/download`, `plan-${p.id}.${p.plan_format === 'pg_json' ? 'json' : 'sqlplan'}`)}
                    >
                      Download #${p.id} (${p.plan_format})
                    </button>
                  `,
                )}
              </div>
              <pre class="code-box">${this.sqlDetail}</pre>
              ${this.reproScript ? html`<h4>Repro Script (Redacted unless unsafe flag set)</h4><pre class="code-box">${this.reproScript}</pre>` : nothing}
            </div>
          `
        : nothing}
    `;
  }
}
