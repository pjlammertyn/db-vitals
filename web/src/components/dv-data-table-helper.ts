// SPDX-License-Identifier: MPL-2.0

import type { TemplateResult } from 'lit';

export type DataTableSortDir = 'asc' | 'desc';

export interface DataTableColumn<T = Record<string, unknown>> {
  id: string;
  label: string;
  defaultWidth: number;
  sortable?: boolean;
  align?: 'start' | 'center' | 'end';
  type?: 'string' | 'number' | 'date';
  sortValue?: (row: T) => string | number;
  searchValue?: (row: T) => string;
  render?: (row: T) => TemplateResult | string | number;
  title?: (row: T) => string;
}

export interface DataTablePrefs {
  order: string[];
  widths: Record<string, number>;
  hidden: string[];
  pageSize: number;
  sortKey: string;
  sortDir: DataTableSortDir;
}

export const DATA_TABLE_PAGE_SIZES = [10, 25, 50, 100] as const;
export const DEFAULT_DATA_TABLE_PAGE_SIZE = 25;
export const MIN_DATA_TABLE_COL_WIDTH = 60;
export const MAX_DATA_TABLE_COL_WIDTH = 600;

// In-memory preferences store (avoids browser web storage APIs per security policy).
const prefsStore = new Map<string, DataTablePrefs>();

const textCollator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });

export function clampDataTableWidth(width: number): number {
  if (!Number.isFinite(width)) return 140;
  return Math.max(MIN_DATA_TABLE_COL_WIDTH, Math.min(MAX_DATA_TABLE_COL_WIDTH, Math.round(width)));
}

export function defaultDataTablePrefs<T>(
  columns: readonly DataTableColumn<T>[],
  defaultSortKey: string,
  defaultSortDir: DataTableSortDir = 'desc',
  defaultPageSize: number = DEFAULT_DATA_TABLE_PAGE_SIZE,
): DataTablePrefs {
  return {
    order: columns.map((c) => c.id),
    widths: Object.fromEntries(columns.map((c) => [c.id, clampDataTableWidth(c.defaultWidth)])),
    hidden: [],
    pageSize: (DATA_TABLE_PAGE_SIZES as readonly number[]).includes(defaultPageSize)
      ? defaultPageSize
      : DEFAULT_DATA_TABLE_PAGE_SIZE,
    sortKey: defaultSortKey || columns[0]?.id || '',
    sortDir: defaultSortDir === 'asc' ? 'asc' : 'desc',
  };
}

export function loadDataTablePrefs<T>(
  storageKey: string,
  columns: readonly DataTableColumn<T>[],
  defaultSortKey: string,
  defaultSortDir: DataTableSortDir = 'desc',
  defaultPageSize: number = DEFAULT_DATA_TABLE_PAGE_SIZE,
): DataTablePrefs {
  const def = defaultDataTablePrefs(columns, defaultSortKey, defaultSortDir, defaultPageSize);
  if (!storageKey) return def;
  const saved = prefsStore.get(storageKey);
  if (!saved) return def;

  const validIds = new Set(columns.map((c) => c.id));
  const order: string[] = [];
  for (const id of saved.order) {
    if (validIds.has(id) && !order.includes(id)) order.push(id);
  }
  for (const c of columns) {
    if (!order.includes(c.id)) order.push(c.id);
  }

  const widths: Record<string, number> = { ...def.widths };
  for (const [k, v] of Object.entries(saved.widths)) {
    if (validIds.has(k) && typeof v === 'number' && Number.isFinite(v)) {
      widths[k] = clampDataTableWidth(v);
    }
  }

  const hiddenRaw = Array.from(new Set(saved.hidden.filter((id) => validIds.has(id))));
  const hidden = hiddenRaw.length >= columns.length ? [] : hiddenRaw;
  const pageSize = (DATA_TABLE_PAGE_SIZES as readonly number[]).includes(saved.pageSize)
    ? saved.pageSize
    : def.pageSize;
  const sortKey = validIds.has(saved.sortKey) ? saved.sortKey : def.sortKey;
  const sortDir: DataTableSortDir = saved.sortDir === 'asc' ? 'asc' : 'desc';

  return { order, widths, hidden, pageSize, sortKey, sortDir };
}

export function saveDataTablePrefs(storageKey: string, prefs: DataTablePrefs): void {
  if (!storageKey) return;
  prefsStore.set(storageKey, {
    order: [...prefs.order],
    widths: { ...prefs.widths },
    hidden: [...prefs.hidden],
    pageSize: prefs.pageSize,
    sortKey: prefs.sortKey,
    sortDir: prefs.sortDir,
  });
}

export function resetDataTablePrefs<T>(
  storageKey: string,
  columns: readonly DataTableColumn<T>[],
  defaultSortKey: string,
  defaultSortDir: DataTableSortDir = 'desc',
  defaultPageSize: number = DEFAULT_DATA_TABLE_PAGE_SIZE,
): DataTablePrefs {
  if (storageKey) {
    prefsStore.delete(storageKey);
  }
  return defaultDataTablePrefs(columns, defaultSortKey, defaultSortDir, defaultPageSize);
}

export function getOrderedDataTableColumns<T>(
  columns: readonly DataTableColumn<T>[],
  prefs: DataTablePrefs,
): DataTableColumn<T>[] {
  const byId = new Map<string, DataTableColumn<T>>();
  for (const col of columns) {
    byId.set(col.id, col);
  }
  const ordered: DataTableColumn<T>[] = [];
  const seen = new Set<string>();
  for (const id of prefs.order) {
    const col = byId.get(id);
    if (col && !seen.has(id)) {
      ordered.push(col);
      seen.add(id);
    }
  }
  for (const col of columns) {
    if (!seen.has(col.id)) {
      ordered.push(col);
      seen.add(col.id);
    }
  }
  return ordered;
}

export function getVisibleDataTableColumns<T>(
  columns: readonly DataTableColumn<T>[],
  prefs: DataTablePrefs,
): DataTableColumn<T>[] {
  const hiddenSet = new Set(prefs.hidden);
  const visible = getOrderedDataTableColumns(columns, prefs).filter((c) => !hiddenSet.has(c.id));
  return visible.length > 0 ? visible : getOrderedDataTableColumns(columns, prefs);
}

export function reorderDataTableColumn(order: readonly string[], fromId: string, toId: string): string[] {
  if (fromId === toId) return [...order];
  const fromIdx = order.indexOf(fromId);
  const toIdx = order.indexOf(toId);
  if (fromIdx < 0 || toIdx < 0) return [...order];
  const next = [...order];
  const [moved] = next.splice(fromIdx, 1);
  next.splice(toIdx, 0, moved);
  return next;
}

export function moveDataTableColumnBy(order: readonly string[], id: string, delta: number): string[] {
  const idx = order.indexOf(id);
  if (idx < 0) return [...order];
  const target = Math.max(0, Math.min(order.length - 1, idx + delta));
  return reorderDataTableColumn(order, id, order[target]);
}

function rawCellValue<T>(row: T, col: DataTableColumn<T>): string | number {
  if (col.sortValue) {
    return col.sortValue(row);
  }
  const val = (row as Record<string, unknown>)[col.id];
  if (typeof val === 'number' && Number.isFinite(val)) return val;
  if (typeof val === 'boolean') return val ? 1 : 0;
  if (val === null || val === undefined) return '';
  return String(val);
}

function cellSearchText<T>(row: T, col: DataTableColumn<T>): string {
  if (col.searchValue) return col.searchValue(row);
  if (col.title) return col.title(row);
  const v = rawCellValue(row, col);
  return String(v);
}

export function filterAndSortRows<T>(
  rows: readonly T[],
  columns: readonly DataTableColumn<T>[],
  query: string,
  sortKey: string,
  sortDir: DataTableSortDir,
): T[] {
  const q = query.trim().toLowerCase();
  const filtered = q
    ? rows.filter((row) =>
        columns.some((col) => cellSearchText(row, col).toLowerCase().includes(q)),
      )
    : [...rows];

  const sortCol = columns.find((c) => c.id === sortKey && c.sortable !== false);
  if (!sortCol) return filtered;

  const factor = sortDir === 'asc' ? 1 : -1;
  return filtered.sort((a, b) => {
    const va = rawCellValue(a, sortCol);
    const vb = rawCellValue(b, sortCol);
    if (sortCol.type === 'number' || sortCol.type === 'date') {
      const na = typeof va === 'number' ? va : Number(va);
      const nb = typeof vb === 'number' ? vb : Number(vb);
      const aValid = Number.isFinite(na);
      const bValid = Number.isFinite(nb);
      if (aValid && bValid) return factor * (na - nb);
      if (aValid) return -1;
      if (bValid) return 1;
    }
    if (typeof va === 'number' && typeof vb === 'number') {
      return factor * (va - vb);
    }
    return factor * textCollator.compare(String(va), String(vb));
  });
}
