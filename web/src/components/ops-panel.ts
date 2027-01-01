import { LitElement, html } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { SignalWatcher } from '@lit-labs/signals';
import { activeTargetId, timeRange } from '../state/store';
import type { IndexUsageRow, TableGrowthRow } from '../state/types';
import { apiFetch } from '../api/client';
import type { DataTableColumn } from './dv-data-table-helper';

@customElement('ops-panel')
export class OpsPanel extends SignalWatcher(LitElement) {
  createRenderRoot() {
    return this;
  }

  @state() private databases: Record<string, unknown>[] = [];
  @state() private hadr: Record<string, unknown>[] = [];
  @state() private jobs: Record<string, unknown>[] = [];
  @state() private tableGrowth: TableGrowthRow[] = [];
  @state() private indexUsage: IndexUsageRow[] = [];

  override connectedCallback() {
    super.connectedCallback();
    void this.load();
  }

  private dbColumns(): DataTableColumn<Record<string, unknown>>[] {
    return [
      { id: 'database_name', label: 'Database', defaultWidth: 160 },
      { id: 'state_desc', label: 'State', defaultWidth: 110 },
      { id: 'data_size_mb', label: 'Data MB', defaultWidth: 105, type: 'number', align: 'end', render: (d) => Number(d['data_size_mb'] ?? 0).toFixed(1) },
      { id: 'log_size_mb', label: 'Log MB', defaultWidth: 105, type: 'number', align: 'end', render: (d) => Number(d['log_size_mb'] ?? 0).toFixed(1) },
      { id: 'vlf_count', label: 'VLF', defaultWidth: 80, type: 'number', align: 'end', render: (d) => String(d['vlf_count'] ?? 0) },
      { id: 'autovacuum_age', label: 'XID Age', defaultWidth: 110, type: 'number', align: 'end', render: (d) => String(d['autovacuum_age'] ?? 0) },
    ];
  }

  private hadrColumns(): DataTableColumn<Record<string, unknown>>[] {
    return [
      { id: 'ha_kind', label: 'Kind', defaultWidth: 120 },
      { id: 'replica_name', label: 'Replica', defaultWidth: 160 },
      { id: 'role', label: 'Role', defaultWidth: 110 },
      { id: 'sync_state', label: 'Sync', defaultWidth: 120 },
      { id: 'lag_ms', label: 'Lag ms', defaultWidth: 100, type: 'number', align: 'end', render: (h) => String(h['lag_ms'] ?? 0) },
    ];
  }

  private jobColumns(): DataTableColumn<Record<string, unknown>>[] {
    return [
      { id: 'job_name', label: 'Job', defaultWidth: 200 },
      { id: 'status', label: 'Status', defaultWidth: 110 },
      { id: 'run_duration_s', label: 'Duration s', defaultWidth: 105, type: 'number', align: 'end', render: (j) => String(j['run_duration_s'] ?? 0) },
      { id: 'p95_duration_s', label: 'p95 s', defaultWidth: 95, type: 'number', align: 'end', render: (j) => Number(j['p95_duration_s'] ?? 0).toFixed(1) },
      {
        id: 'is_anomaly',
        label: 'Anomaly',
        defaultWidth: 105,
        align: 'center',
        render: (j) => (j['is_anomaly'] ? html`<span class="badge badge-warning">anomaly</span>` : 'ok'),
        searchValue: (j) => (j['is_anomaly'] ? 'anomaly' : 'ok'),
      },
    ];
  }

  private tableGrowthColumns(): DataTableColumn<TableGrowthRow>[] {
    return [
      { id: 'database_name', label: 'Database', defaultWidth: 120 },
      { id: 'schema_name', label: 'Schema', defaultWidth: 100 },
      { id: 'table_name', label: 'Table', defaultWidth: 170 },
      { id: 'row_count', label: 'Rows', defaultWidth: 105, type: 'number', align: 'end', render: (r) => r.row_count.toLocaleString() },
      { id: 'rows_delta', label: 'Rows Δ', defaultWidth: 95, type: 'number', align: 'end', render: (r) => `${r.rows_delta >= 0 ? '+' : ''}${r.rows_delta.toLocaleString()}` },
      { id: 'reserved_mb', label: 'Reserved MB', defaultWidth: 110, type: 'number', align: 'end', render: (r) => r.reserved_mb.toFixed(2) },
      { id: 'reserved_mb_delta', label: 'MB Δ', defaultWidth: 90, type: 'number', align: 'end', render: (r) => `${r.reserved_mb_delta >= 0 ? '+' : ''}${r.reserved_mb_delta.toFixed(2)}` },
      { id: 'data_mb', label: 'Data MB', defaultWidth: 95, type: 'number', align: 'end', render: (r) => r.data_mb.toFixed(2) },
      { id: 'index_mb', label: 'Index MB', defaultWidth: 95, type: 'number', align: 'end', render: (r) => r.index_mb.toFixed(2) },
    ];
  }

  private indexUsageColumns(): DataTableColumn<IndexUsageRow>[] {
    return [
      { id: 'database_name', label: 'Database', defaultWidth: 115 },
      { id: 'table_name', label: 'Table', defaultWidth: 145 },
      { id: 'index_name', label: 'Index', defaultWidth: 180 },
      { id: 'reads_delta', label: 'Reads Δ', defaultWidth: 95, type: 'number', align: 'end', render: (r) => r.reads_delta.toLocaleString() },
      { id: 'writes_delta', label: 'Writes Δ', defaultWidth: 95, type: 'number', align: 'end', render: (r) => r.writes_delta.toLocaleString() },
      { id: 'seeks_delta', label: 'Seeks Δ', defaultWidth: 90, type: 'number', align: 'end', render: (r) => r.seeks_delta.toLocaleString() },
      { id: 'scans_delta', label: 'Scans Δ', defaultWidth: 90, type: 'number', align: 'end', render: (r) => r.scans_delta.toLocaleString() },
      { id: 'total_reads', label: 'Total Reads', defaultWidth: 110, type: 'number', align: 'end', render: (r) => r.total_reads.toLocaleString() },
      { id: 'size_mb', label: 'Size MB', defaultWidth: 90, type: 'number', align: 'end', render: (r) => r.size_mb.toFixed(2) },
    ];
  }

  private async load() {
    const tid = activeTargetId.get();
    if (!tid) return;
    const tr = timeRange.get();
    const q = `?from=${tr.fromMs}&to=${tr.toMs}`;
    const [d, h, j, tg, iu] = await Promise.all([
      apiFetch<Record<string, unknown>[]>(`/api/v1/targets/${encodeURIComponent(tid)}/databases`).catch(() => []),
      apiFetch<Record<string, unknown>[]>(`/api/v1/targets/${encodeURIComponent(tid)}/hadr`).catch(() => []),
      apiFetch<Record<string, unknown>[]>(`/api/v1/targets/${encodeURIComponent(tid)}/jobs`).catch(() => []),
      apiFetch<TableGrowthRow[]>(`/api/v1/targets/${encodeURIComponent(tid)}/table-growth${q}&latest_only=true`).catch(() => []),
      apiFetch<IndexUsageRow[]>(`/api/v1/targets/${encodeURIComponent(tid)}/index-usage${q}&aggregate=true`).catch(() => []),
    ]);
    this.databases = d || [];
    this.hadr = h || [];
    this.jobs = j || [];
    this.tableGrowth = tg || [];
    this.indexUsage = iu || [];
  }

  override render() {
    return html`
      <div class="grid grid-2">
        <div class="card">
          <h2>Databases &amp; Backup / Autovacuum Health</h2>
          <dv-data-table
            caption="Databases"
            storageKey="ops-databases"
            .columns=${this.dbColumns()}
            .rows=${this.databases}
            defaultSortKey="data_size_mb"
            defaultSortDir="desc"
            .getRowKey=${(d: Record<string, unknown>, i: number) => `${String(d['database_name'] ?? '')}:${i}`}
            emptyText="No database inventory recorded."
          ></dv-data-table>
        </div>
        <div class="card">
          <h2>HA / DR &amp; Replication</h2>
          <dv-data-table
            caption="HA DR status"
            storageKey="ops-hadr"
            .columns=${this.hadrColumns()}
            .rows=${this.hadr}
            defaultSortKey="lag_ms"
            defaultSortDir="desc"
            .getRowKey=${(h: Record<string, unknown>, i: number) => `${String(h['replica_name'] ?? '')}:${i}`}
            emptyText="No HA/DR replicas reported."
          ></dv-data-table>
        </div>
        <div class="card">
          <h2>SQL Agent Jobs &amp; Anomaly Flags</h2>
          <dv-data-table
            caption="SQL Agent jobs"
            storageKey="ops-jobs"
            .columns=${this.jobColumns()}
            .rows=${this.jobs}
            defaultSortKey="run_duration_s"
            defaultSortDir="desc"
            .getRowKey=${(j: Record<string, unknown>, i: number) => `${String(j['job_name'] ?? '')}:${i}`}
            emptyText="No jobs recorded."
          ></dv-data-table>
        </div>
        <div class="card">
          <h2>Table Size &amp; Growth History</h2>
          <dv-data-table
            caption="Table growth"
            storageKey="ops-table-growth"
            .columns=${this.tableGrowthColumns()}
            .rows=${this.tableGrowth}
            defaultSortKey="reserved_mb"
            defaultSortDir="desc"
            .getRowKey=${(r: TableGrowthRow) => `${r.database_name}.${r.schema_name}.${r.table_name}`}
            emptyText="No table growth snapshots recorded yet."
          ></dv-data-table>
        </div>
        <div class="card" style="grid-column:1 / -1">
          <h2>Index Usage History (Deltas)</h2>
          <dv-data-table
            caption="Index usage deltas"
            storageKey="ops-index-usage"
            .columns=${this.indexUsageColumns()}
            .rows=${this.indexUsage}
            defaultSortKey="reads_delta"
            defaultSortDir="desc"
            .getRowKey=${(r: IndexUsageRow) => `${r.database_name}.${r.schema_name}.${r.table_name}.${r.index_name}`}
            emptyText="No index usage deltas recorded yet."
          ></dv-data-table>
        </div>
      </div>
    `;
  }
}
