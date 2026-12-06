import type { KeyboardEvent, ReactNode } from 'react'

export interface Column<T> {
  key: string
  header: ReactNode
  render: (row: T, index: number) => ReactNode
  className?: string
  headerClassName?: string
  align?: 'left' | 'right' | 'center'
}

interface DataTableProps<T> {
  columns: Column<T>[]
  rows: T[]
  rowKey: (row: T, index: number) => string
  caption: string
  onRowClick?: (row: T) => void
  selectedKey?: string | null
  empty?: ReactNode
  dense?: boolean
  maxHeight?: number
  renderExpanded?: (row: T) => ReactNode
  expandedKey?: string | null
}

/** Accessible, horizontally scrollable table. Cell content is always rendered as React text. */
export default function DataTable<T>({
  columns,
  rows,
  rowKey,
  caption,
  onRowClick,
  selectedKey,
  empty,
  dense,
  maxHeight,
  renderExpanded,
  expandedKey,
}: DataTableProps<T>) {
  if (rows.length === 0 && empty) return <>{empty}</>

  const onKey = (event: KeyboardEvent<HTMLTableRowElement>, row: T) => {
    if (!onRowClick) return
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault()
      onRowClick(row)
    }
  }

  const alignClass = (align?: Column<T>['align']) =>
    align === 'right' ? 'text-right' : align === 'center' ? 'text-center' : 'text-left'

  return (
    <div className="table-wrap scroll-panel" style={maxHeight ? { maxHeight } : undefined}>
      <table className={`data-table ${dense ? '[&_td]:py-2' : ''}`}>
        <caption className="sr-only">{caption}</caption>
        <thead>
          <tr>
            {columns.map((col) => (
              <th key={col.key} scope="col" className={`${alignClass(col.align)} ${col.headerClassName ?? ''}`}>
                {col.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, index) => {
            const key = rowKey(row, index)
            const selected = selectedKey === key
            const expanded = renderExpanded && expandedKey === key
            return (
              <FragmentRow key={key}>
                <tr
                  className={onRowClick ? 'row-interactive' : undefined}
                  onClick={onRowClick ? () => onRowClick(row) : undefined}
                  onKeyDown={onRowClick ? (e) => onKey(e, row) : undefined}
                  tabIndex={onRowClick ? 0 : undefined}
                  aria-selected={onRowClick ? selected || !!expanded : undefined}
                >
                  {columns.map((col) => (
                    <td key={col.key} className={`${alignClass(col.align)} ${col.className ?? ''}`}>
                      {col.render(row, index)}
                    </td>
                  ))}
                </tr>
                {expanded && (
                  <tr>
                    <td colSpan={columns.length} className="!bg-surface/60">
                      {renderExpanded(row)}
                    </td>
                  </tr>
                )}
              </FragmentRow>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

function FragmentRow({ children }: { children: ReactNode }) {
  return <>{children}</>
}
