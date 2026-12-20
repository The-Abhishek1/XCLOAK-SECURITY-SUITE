'use client';

import type { CSSProperties, ReactNode } from 'react';
import { LoadingSkeleton } from './LoadingSkeleton';
import { EmptyState } from './EmptyState';

export interface DataTableColumn<T> {
  key: string;
  header: ReactNode;
  render?: (row: T) => ReactNode;
  align?: 'left' | 'right' | 'center';
  width?: string;
}

interface DataTableProps<T> {
  columns: DataTableColumn<T>[];
  rows: T[];
  rowKey: (row: T, index: number) => string | number;
  onRowClick?: (row: T) => void;
  rowStyle?: (row: T) => CSSProperties | undefined;
  loading?: boolean;
  emptyState?: ReactNode;
  footer?: ReactNode;
  className?: string;
}

export function DataTable<T>({ columns, rows, rowKey, onRowClick, rowStyle, loading, emptyState, footer, className = '' }: DataTableProps<T>) {
  if (loading) {
    return (
      <div className={`g-table ${className}`}>
        <LoadingSkeleton variant="table-row" count={6} />
      </div>
    );
  }

  const safeRows = Array.isArray(rows) ? rows : [];

  if (safeRows.length === 0) {
    return (
      <div className={`g-table ${className}`}>
        {emptyState ?? <EmptyState title="No records" />}
      </div>
    );
  }

  return (
    <div className={`g-table overflow-x-auto ${className}`}>
      <table className="w-full border-collapse">
        <thead>
          <tr style={{ background: 'var(--thead-bg)', borderBottom: '1px solid var(--border)' }}>
            {columns.map(col => (
              <th
                key={col.key}
                className="font-semibold uppercase whitespace-nowrap"
                style={{
                  padding: '9px 14px',
                  color: 'var(--text-3)',
                  fontSize: '10.5px',
                  letterSpacing: '0.05em',
                  textAlign: col.align ?? 'left',
                  width: col.width,
                }}
              >
                {col.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {safeRows.map((row, index) => (
            <tr
              key={rowKey(row, index)}
              onClick={() => onRowClick?.(row)}
              className="transition-colors border-b last:border-b-0 [border-color:var(--border)] hover:bg-[var(--row-hover)]"
              style={{ cursor: onRowClick ? 'pointer' : undefined, ...rowStyle?.(row) }}
            >
              {columns.map(col => {
                const raw = col.render ? null : (row as Record<string, unknown>)[col.key];
                const fallback =
                  raw === null ||
                  raw === undefined ||
                  raw === '' ||
                  raw === 'null' ||
                  raw === 'undefined' ||
                  (typeof raw === 'number' && !Number.isFinite(raw))
                    ? '—'
                    : String(raw);
                return (
                  <td
                    key={col.key}
                    className="text-[12.5px]"
                    style={{ padding: '10px 14px', color: 'var(--text-1)', textAlign: col.align ?? 'left' }}
                  >
                    {col.render ? col.render(row) : fallback}
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
      {footer && (
        <div className="px-4 py-2.5" style={{ borderTop: '1px solid var(--border)', background: 'var(--bg-1)' }}>
          {footer}
        </div>
      )}
    </div>
  );
}
