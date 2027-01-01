// SPDX-License-Identifier: MPL-2.0

import { LitElement, html, nothing } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import {
  DATA_TABLE_PAGE_SIZES,
  DEFAULT_DATA_TABLE_PAGE_SIZE,
  MAX_DATA_TABLE_COL_WIDTH,
  MIN_DATA_TABLE_COL_WIDTH,
  clampDataTableWidth,
  defaultDataTablePrefs,
  filterAndSortRows,
  getOrderedDataTableColumns,
  getVisibleDataTableColumns,
  loadDataTablePrefs,
  moveDataTableColumnBy,
  reorderDataTableColumn,
  resetDataTablePrefs,
  saveDataTablePrefs,
  type DataTableColumn,
  type DataTablePrefs,
  type DataTableSortDir,
} from './dv-data-table-helper';

let nextCapId = 0;

interface ActiveResize {
  colId: string;
  startX: number;
  startWidth: number;
  pointerId: number;
  target: HTMLElement;
}

@customElement('dv-data-table')
export class DvDataTable<T = Record<string, unknown>> extends LitElement {
  createRenderRoot() {
    return this;
  }

  @property({ type: String }) caption = 'Data table';
  @property({ type: String }) storageKey = '';
  @property({ attribute: false }) columns: DataTableColumn<T>[] = [];
  @property({ attribute: false }) rows: T[] = [];
  @property({ type: Number }) page = 1;
  @property({ type: Number }) pageSize = DEFAULT_DATA_TABLE_PAGE_SIZE;
  @property({ type: String }) sortKey = '';
  @property({ type: String }) sortDir: DataTableSortDir = 'desc';
  @property({ type: String }) defaultSortKey = '';
  @property({ type: String }) defaultSortDir: DataTableSortDir = 'desc';
  @property({ type: Boolean }) loading = false;
  @property({ type: String }) emptyText = 'No records found.';
  @property({ type: String }) rowKey = 'id';
  @property({ attribute: false }) getRowKey?: (row: T, index: number) => string;
  @property({ type: String }) selectedRowKey = '';
  @property({ type: Boolean }) clickable = false;
  @property({ type: Boolean }) searchable = true;
  @property({ type: String }) searchPlaceholder = 'Filter rows…';

  @state() private prefs: DataTablePrefs = defaultDataTablePrefs([], '', 'desc', DEFAULT_DATA_TABLE_PAGE_SIZE);
  @state() private colMenuOpen = false;
  @state() private dragColId = '';
  @state() private dragOverColId = '';
  @state() private searchQuery = '';
  @state() private statusAnnouncement = '';

  private readonly capID = `dv-dt-${++nextCapId}`;
  private prefsLoadedFor = '';
  private activeResize: ActiveResize | null = null;

  private readonly handleDocClick = (e: MouseEvent) => {
    if (!this.colMenuOpen) return;
    const wrap = this.querySelector('.dv-col-menu-wrap');
    if (wrap && !e.composedPath().includes(wrap)) {
      this.colMenuOpen = false;
    }
  };

  private readonly handleDocKeyDown = (e: KeyboardEvent) => {
    if (e.key === 'Escape' && this.colMenuOpen) {
      this.colMenuOpen = false;
    }
  };

  override connectedCallback() {
    super.connectedCallback();
    document.addEventListener('click', this.handleDocClick);
    document.addEventListener('keydown', this.handleDocKeyDown);
  }

  override disconnectedCallback() {
    super.disconnectedCallback();
    document.removeEventListener('click', this.handleDocClick);
    document.removeEventListener('keydown', this.handleDocKeyDown);
  }

  protected override willUpdate(changed: Map<string, unknown>) {
    if (
      changed.has('storageKey') ||
      changed.has('columns') ||
      (!this.prefsLoadedFor && this.columns.length > 0)
    ) {
      const key = this.storageKey || '__default__';
      if (this.prefsLoadedFor !== key || this.prefs.order.length === 0) {
        const defSort = this.defaultSortKey || this.sortKey || this.columns[0]?.id || '';
        this.prefs = loadDataTablePrefs(
          this.storageKey,
          this.columns,
          defSort,
          this.defaultSortDir,
          this.pageSize,
        );
        this.sortKey = this.prefs.sortKey;
        this.sortDir = this.prefs.sortDir;
        this.pageSize = this.prefs.pageSize;
        this.prefsLoadedFor = key;
      }
    }
  }

  protected override updated() {
    this.syncColumnWidthsToDOM();
  }

  private syncColumnWidthsToDOM() {
    const cols = this.querySelectorAll<HTMLTableColElement>('col[data-col-id]');
    const colMap = new Map(this.columns.map((c) => [c.id, c]));
    for (const colEl of cols) {
      const id = colEl.dataset.colId;
      if (!id) continue;
      const w = this.prefs.widths[id] ?? colMap.get(id)?.defaultWidth;
      if (typeof w === 'number' && Number.isFinite(w)) {
        colEl.style.inlineSize = `${clampDataTableWidth(w)}px`;
      }
    }
  }

  private updatePrefs(next: DataTablePrefs) {
    this.prefs = next;
    saveDataTablePrefs(this.storageKey, next);
  }

  private get effectiveSortKey(): string {
    return this.sortKey || this.prefs.sortKey || this.defaultSortKey || this.columns[0]?.id || '';
  }

  private get effectiveSortDir(): DataTableSortDir {
    return this.sortDir === 'asc' || this.sortDir === 'desc' ? this.sortDir : this.prefs.sortDir;
  }

  private get effectivePageSize(): number {
    return this.pageSize > 0 ? this.pageSize : this.prefs.pageSize;
  }

  private resolveRowKey(row: T, index: number): string {
    if (this.getRowKey) return this.getRowKey(row, index);
    const val = (row as Record<string, unknown>)[this.rowKey];
    return val !== undefined && val !== null && val !== '' ? String(val) : String(index);
  }

  private onToggleSort(col: DataTableColumn<T>) {
    if (col.sortable === false) return;
    const curKey = this.effectiveSortKey;
    const curDir = this.effectiveSortDir;
    const nextDir: DataTableSortDir = curKey === col.id && curDir === 'desc' ? 'asc' : 'desc';
    this.sortKey = col.id;
    this.sortDir = nextDir;
    this.page = 1;
    this.updatePrefs({ ...this.prefs, sortKey: col.id, sortDir: nextDir });
    this.statusAnnouncement = `Sorted by ${col.label}, ${nextDir === 'asc' ? 'ascending' : 'descending'}.`;
    this.dispatchEvent(
      new CustomEvent('dv-sort-change', {
        detail: { sortKey: col.id, sortDir: nextDir },
        bubbles: true,
        composed: true,
      }),
    );
  }

  private setPage(page: number, pageSize: number, totalPages: number) {
    const safePage = Math.max(1, Math.min(totalPages, page));
    this.page = safePage;
    this.pageSize = pageSize;
    this.updatePrefs({ ...this.prefs, pageSize });
    this.statusAnnouncement = `Page ${safePage} of ${totalPages}.`;
    this.dispatchEvent(
      new CustomEvent('dv-page-change', {
        detail: { page: safePage, pageSize },
        bubbles: true,
        composed: true,
      }),
    );
  }

  private onResizerPointerDown(e: PointerEvent, col: DataTableColumn<T>) {
    e.preventDefault();
    e.stopPropagation();
    const target = e.currentTarget as HTMLElement;
    const startWidth = this.prefs.widths[col.id] ?? col.defaultWidth;
    this.activeResize = {
      colId: col.id,
      startX: e.clientX,
      startWidth,
      pointerId: e.pointerId,
      target,
    };
    target.setPointerCapture?.(e.pointerId);
  }

  private onResizerPointerMove(e: PointerEvent) {
    if (!this.activeResize || e.pointerId !== this.activeResize.pointerId) return;
    const dx = e.clientX - this.activeResize.startX;
    const nextWidth = clampDataTableWidth(this.activeResize.startWidth + dx);
    this.prefs = {
      ...this.prefs,
      widths: { ...this.prefs.widths, [this.activeResize.colId]: nextWidth },
    };
    this.syncColumnWidthsToDOM();
  }

  private onResizerPointerUp(e: PointerEvent) {
    if (!this.activeResize || e.pointerId !== this.activeResize.pointerId) return;
    this.activeResize.target.releasePointerCapture?.(e.pointerId);
    saveDataTablePrefs(this.storageKey, this.prefs);
    this.activeResize = null;
  }

  private onResizerKeyDown(e: KeyboardEvent, col: DataTableColumn<T>) {
    if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
    e.preventDefault();
    e.stopPropagation();
    const step = e.shiftKey ? 32 : 12;
    const delta = e.key === 'ArrowRight' ? step : -step;
    const cur = this.prefs.widths[col.id] ?? col.defaultWidth;
    const nextWidth = clampDataTableWidth(cur + delta);
    this.updatePrefs({
      ...this.prefs,
      widths: { ...this.prefs.widths, [col.id]: nextWidth },
    });
  }

  private onColDragStart(e: DragEvent, colId: string) {
    this.dragColId = colId;
    if (e.dataTransfer) {
      e.dataTransfer.effectAllowed = 'move';
      e.dataTransfer.setData('text/plain', colId);
    }
  }

  private onColDragOver(e: DragEvent, colId: string) {
    if (!this.dragColId || this.dragColId === colId) return;
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = 'move';
    this.dragOverColId = colId;
  }

  private onColDrop(e: DragEvent, targetColId: string) {
    e.preventDefault();
    const fromId = this.dragColId || e.dataTransfer?.getData('text/plain') || '';
    this.dragColId = '';
    this.dragOverColId = '';
    if (!fromId || fromId === targetColId) return;
    this.updatePrefs({
      ...this.prefs,
      order: reorderDataTableColumn(this.prefs.order, fromId, targetColId),
    });
  }

  private onColDragEnd() {
    this.dragColId = '';
    this.dragOverColId = '';
  }

  private toggleColumnVisible(colId: string, visible: boolean) {
    const curHidden = new Set(this.prefs.hidden);
    if (visible) {
      curHidden.delete(colId);
    } else {
      const remaining = this.columns.filter((c) => c.id !== colId && !curHidden.has(c.id));
      if (remaining.length === 0) return;
      curHidden.add(colId);
    }
    this.updatePrefs({ ...this.prefs, hidden: Array.from(curHidden) });
  }

  private moveColumn(colId: string, delta: number) {
    this.updatePrefs({
      ...this.prefs,
      order: moveDataTableColumnBy(this.prefs.order, colId, delta),
    });
  }

  private resetLayout() {
    const defSort = this.defaultSortKey || this.columns[0]?.id || '';
    const reset = resetDataTablePrefs(
      this.storageKey,
      this.columns,
      defSort,
      this.defaultSortDir,
      DEFAULT_DATA_TABLE_PAGE_SIZE,
    );
    this.prefs = reset;
    this.sortKey = reset.sortKey;
    this.sortDir = reset.sortDir;
    this.pageSize = reset.pageSize;
    this.page = 1;
    this.searchQuery = '';
    this.colMenuOpen = false;
    this.syncColumnWidthsToDOM();
    this.statusAnnouncement = 'Table layout reset.';
  }

  private activateRow(row: T, index: number, key: string) {
    if (!this.clickable) return;
    this.dispatchEvent(
      new CustomEvent('dv-row-activate', {
        detail: { row, index, key },
        bubbles: true,
        composed: true,
      }),
    );
  }

  private onRowClick(e: MouseEvent, row: T, index: number, key: string) {
    if (!this.clickable) return;
    const target = e.target as HTMLElement | null;
    if (target?.closest('button, a, input, select, label, textarea')) {
      return;
    }
    this.activateRow(row, index, key);
  }

  private onRowKeyDown(e: KeyboardEvent, pageRows: T[], index: number, key: string) {
    if (!this.clickable) return;
    const row = pageRows[index];
    if (!row) return;
    if (e.key === 'Enter' || e.key === ' ') {
      const target = e.target as HTMLElement | null;
      if (target?.closest('button, a, input, select, textarea')) return;
      e.preventDefault();
      this.activateRow(row, index, key);
      return;
    }
    const trs = Array.from(this.querySelectorAll<HTMLTableRowElement>('tbody tr[data-row]'));
    if (e.key === 'ArrowDown' && index + 1 < trs.length) {
      e.preventDefault();
      trs[index + 1]?.focus();
    } else if (e.key === 'ArrowUp' && index > 0) {
      e.preventDefault();
      trs[index - 1]?.focus();
    }
  }

  override render() {
    const orderedCols = getOrderedDataTableColumns(this.columns, this.prefs);
    const visibleCols = getVisibleDataTableColumns(this.columns, this.prefs);
    const hiddenSet = new Set(this.prefs.hidden);
    const activeSortKey = this.effectiveSortKey;
    const activeSortDir = this.effectiveSortDir;
    const pageSize = this.effectivePageSize;

    const processedRows = filterAndSortRows(
      this.rows,
      this.columns,
      this.searchQuery,
      activeSortKey,
      activeSortDir,
    );
    const total = processedRows.length;
    const unfilteredTotal = this.rows.length;
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const currentPage = Math.max(1, Math.min(totalPages, this.page));
    const offset = (currentPage - 1) * pageSize;
    const pageRows = processedRows.slice(offset, offset + pageSize);
    const startIdx = total === 0 ? 0 : offset + 1;
    const endIdx = total === 0 ? 0 : Math.min(total, offset + pageRows.length);

    return html`
      <div class="dv-dt-head">
        <div class="dv-dt-title-wrap">
          <span id=${this.capID} class="dv-dt-caption">${this.caption}</span>
          <span class="dv-dt-summary">
            ${total > 0
              ? `Showing ${startIdx.toLocaleString()}–${endIdx.toLocaleString()} of ${total.toLocaleString()}${
                  this.searchQuery.trim() && total !== unfilteredTotal
                    ? ` (filtered from ${unfilteredTotal.toLocaleString()})`
                    : ''
                }`
              : this.searchQuery.trim() && unfilteredTotal > 0
                ? `0 matching (of ${unfilteredTotal.toLocaleString()})`
                : '0 records'}
          </span>
        </div>

        <div class="dv-dt-controls">
          ${this.searchable
            ? html`
                <input
                  type="search"
                  class="dv-dt-search"
                  aria-label=${`Filter ${this.caption}`}
                  placeholder=${this.searchPlaceholder}
                  .value=${this.searchQuery}
                  @input=${(e: Event) => {
                    this.searchQuery = (e.target as HTMLInputElement).value;
                    this.page = 1;
                  }}
                />
              `
            : nothing}

          <div class="dv-col-menu-wrap">
            <button
              type="button"
              class="dv-col-btn"
              aria-expanded=${this.colMenuOpen ? 'true' : 'false'}
              aria-haspopup="true"
              @click=${() => {
                this.colMenuOpen = !this.colMenuOpen;
              }}
            >
              Columns (${visibleCols.length})
            </button>
            ${this.colMenuOpen
              ? html`
                  <div class="dv-col-popover" role="dialog" aria-label="Configure columns">
                    <div class="dv-col-pop-title">Visible &amp; order</div>
                    ${orderedCols.map((col, idx) => {
                      const isVisible = !hiddenSet.has(col.id);
                      const isLastVisible = isVisible && visibleCols.length <= 1;
                      return html`
                        <div class="dv-col-pop-row">
                          <label>
                            <input
                              type="checkbox"
                              .checked=${isVisible}
                              ?disabled=${isLastVisible}
                              @change=${(e: Event) => {
                                this.toggleColumnVisible(col.id, (e.target as HTMLInputElement).checked);
                              }}
                            />
                            <span>${col.label}</span>
                          </label>
                          <div class="dv-col-move-btns">
                            <button
                              type="button"
                              class="dv-mini-icon-btn"
                              title=${`Move ${col.label} left`}
                              aria-label=${`Move ${col.label} left`}
                              ?disabled=${idx === 0}
                              @click=${() => this.moveColumn(col.id, -1)}
                            >
                              ←
                            </button>
                            <button
                              type="button"
                              class="dv-mini-icon-btn"
                              title=${`Move ${col.label} right`}
                              aria-label=${`Move ${col.label} right`}
                              ?disabled=${idx === orderedCols.length - 1}
                              @click=${() => this.moveColumn(col.id, 1)}
                            >
                              →
                            </button>
                          </div>
                        </div>
                      `;
                    })}
                    <div class="dv-col-pop-footer">
                      <button type="button" class="dv-col-btn" @click=${() => this.resetLayout()}>
                        Reset layout
                      </button>
                    </div>
                  </div>
                `
              : nothing}
          </div>
        </div>
      </div>

      <span class="visually-hidden" role="status">${this.statusAnnouncement}</span>

      <div tabindex="0" role="region" aria-labelledby=${this.capID} class="dv-table-scroll">
        ${this.loading
          ? html`<p class="muted" style="padding:1rem;margin:0">Loading…</p>`
          : html`
              <table class="dv-dt-table">
                <colgroup>
                  ${visibleCols.map((col) => html`<col data-col-id=${col.id} />`)}
                </colgroup>
                <thead>
                  <tr>
                    ${visibleCols.map((col) => {
                      const sortable = col.sortable !== false;
                      const isSorted = sortable && activeSortKey === col.id;
                      const ariaSort = isSorted
                        ? activeSortDir === 'asc'
                          ? 'ascending'
                          : 'descending'
                        : nothing;
                      const arrow = isSorted ? (activeSortDir === 'asc' ? '▲' : '▼') : '⇅';
                      const colWidth = this.prefs.widths[col.id] ?? col.defaultWidth;
                      return html`
                        <th
                          scope="col"
                          data-col-id=${col.id}
                          data-align=${col.align ?? 'start'}
                          data-drag-over=${this.dragOverColId === col.id ? 'true' : 'false'}
                          aria-sort=${ariaSort}
                          draggable="true"
                          @dragstart=${(e: DragEvent) => this.onColDragStart(e, col.id)}
                          @dragover=${(e: DragEvent) => this.onColDragOver(e, col.id)}
                          @drop=${(e: DragEvent) => this.onColDrop(e, col.id)}
                          @dragend=${() => this.onColDragEnd()}
                        >
                          <div class="dv-th-inner">
                            ${sortable
                              ? html`
                                  <button
                                    type="button"
                                    class="dv-th-sort"
                                    aria-description="Sortable"
                                    @click=${() => this.onToggleSort(col)}
                                  >
                                    <span class="dv-th-label">${col.label}</span>
                                    <span class=${isSorted ? 'dv-sort-arrow active' : 'dv-sort-arrow'} aria-hidden="true">${arrow}</span>
                                  </button>
                                `
                              : html`<span class="dv-th-static"><span class="dv-th-label">${col.label}</span></span>`}
                            <div
                              class="dv-col-resizer"
                              role="separator"
                              aria-orientation="vertical"
                              aria-label=${`Resize ${col.label} column`}
                              aria-valuemin=${MIN_DATA_TABLE_COL_WIDTH}
                              aria-valuemax=${MAX_DATA_TABLE_COL_WIDTH}
                              aria-valuenow=${colWidth}
                              tabindex="0"
                              @pointerdown=${(e: PointerEvent) => this.onResizerPointerDown(e, col)}
                              @pointermove=${(e: PointerEvent) => this.onResizerPointerMove(e)}
                              @pointerup=${(e: PointerEvent) => this.onResizerPointerUp(e)}
                              @pointercancel=${(e: PointerEvent) => this.onResizerPointerUp(e)}
                              @keydown=${(e: KeyboardEvent) => this.onResizerKeyDown(e, col)}
                              @click=${(e: Event) => e.stopPropagation()}
                            ></div>
                          </div>
                        </th>
                      `;
                    })}
                  </tr>
                </thead>
                <tbody>
                  ${pageRows.length === 0
                    ? html`<tr>
                        <td colspan=${visibleCols.length} class="dv-empty-row">${this.emptyText}</td>
                      </tr>`
                    : pageRows.map((row, idx) => {
                        const rowId = this.resolveRowKey(row, offset + idx);
                        const isSelected = Boolean(this.selectedRowKey) && rowId === this.selectedRowKey;
                        return html`
                          <tr
                            data-row=${rowId}
                            data-clickable=${this.clickable ? 'true' : 'false'}
                            data-selected=${isSelected ? 'true' : 'false'}
                            aria-selected=${this.clickable && isSelected ? 'true' : nothing}
                            tabindex=${this.clickable ? '0' : nothing}
                            @click=${(e: MouseEvent) => this.onRowClick(e, row, offset + idx, rowId)}
                            @keydown=${(e: KeyboardEvent) => this.onRowKeyDown(e, pageRows, idx, rowId)}
                          >
                            ${visibleCols.map((col) => {
                              const content = col.render
                                ? col.render(row)
                                : String((row as Record<string, unknown>)[col.id] ?? '');
                              const titleText = col.title
                                ? col.title(row)
                                : typeof content === 'string' || typeof content === 'number'
                                  ? String(content)
                                  : '';
                              return html`<td data-align=${col.align ?? 'start'} title=${titleText || nothing}>${content}</td>`;
                            })}
                          </tr>
                        `;
                      })}
                </tbody>
              </table>
            `}
      </div>

      <div class="dv-dt-pager">
        <div class="dv-pager-group">
          <label for=${`${this.capID}-ps`}>Rows per page</label>
          <select
            id=${`${this.capID}-ps`}
            class="dv-pager-select"
            .value=${String(pageSize)}
            @change=${(e: Event) => {
              const nextSize = Number((e.target as HTMLSelectElement).value) || DEFAULT_DATA_TABLE_PAGE_SIZE;
              const nextTotalPages = Math.max(1, Math.ceil(total / nextSize));
              this.setPage(1, nextSize, nextTotalPages);
            }}
          >
            ${DATA_TABLE_PAGE_SIZES.map(
              (sz) => html`<option value=${String(sz)} ?selected=${sz === pageSize}>${sz}</option>`,
            )}
          </select>
        </div>

        <div class="dv-pager-group">
          <span class="dv-pager-info">Page ${currentPage} of ${totalPages}</span>
          <button
            type="button"
            class="dv-pager-btn"
            ?disabled=${currentPage <= 1 || this.loading}
            aria-label="First page"
            @click=${() => this.setPage(1, pageSize, totalPages)}
          >
            First
          </button>
          <button
            type="button"
            class="dv-pager-btn"
            ?disabled=${currentPage <= 1 || this.loading}
            aria-label="Previous page"
            @click=${() => this.setPage(currentPage - 1, pageSize, totalPages)}
          >
            Prev
          </button>
          <button
            type="button"
            class="dv-pager-btn"
            ?disabled=${currentPage >= totalPages || this.loading}
            aria-label="Next page"
            @click=${() => this.setPage(currentPage + 1, pageSize, totalPages)}
          >
            Next
          </button>
          <button
            type="button"
            class="dv-pager-btn"
            ?disabled=${currentPage >= totalPages || this.loading}
            aria-label="Last page"
            @click=${() => this.setPage(totalPages, pageSize, totalPages)}
          >
            Last
          </button>
        </div>
      </div>
    `;
  }
}
