import { useState } from 'react'
import { Download, LoaderCircle } from 'lucide-react'
import Panel from './Panel'
import QueryView from './QueryView'
import { endpoints } from '../api/endpoints'
import { useReports } from '../hooks/useApi'
import { downloadBlob, safeFilenamePart } from '../utils/download'

/** CSV / JSON exports of stored data (/api/reports/export). Files are built by the backend from real records. */
export default function ExportPanel() {
  const reports = useReports()
  const [busy, setBusy] = useState<string | null>(null)
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null)

  const download = async (type: string, format: 'csv' | 'json') => {
    setBusy(`${type}-${format}`)
    setMessage(null)
    try {
      const blob = await endpoints.exportBlob(type, format)
      const stamp = new Date().toISOString().slice(0, 10)
      downloadBlob(blob, `cybertrap-${safeFilenamePart(type)}-${stamp}.${format}`)
      setMessage({ ok: true, text: `Downloaded ${type} (${format.toUpperCase()}).` })
    } catch (error) {
      setMessage({ ok: false, text: error instanceof Error ? error.message : 'Export failed.' })
    } finally {
      setBusy(null)
    }
  }

  return (
    <Panel
      className="no-print mb-4 md:mb-6"
      title="Data exports"
      description="Download stored records as CSV (spreadsheets; cells that could start a formula are prefixed with ') or JSON. Passwords and token values are never stored, so they never appear in exports."
    >
      <QueryView query={reports} compact>
        {(data) => (
          <div className="p-4 md:p-5">
            <ul className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">
              {data.items.map((report) => (
                <li key={report.type} className="soft-panel flex flex-col gap-2 px-3 py-3">
                  <p className="text-[13px] font-semibold capitalize text-fg">{report.type}</p>
                  <p className="text-xs text-muted">{report.description}</p>
                  <div className="mt-auto flex gap-2">
                    {report.formats.map((format) => (
                      <button
                        key={format}
                        type="button"
                        className="btn btn-sm"
                        disabled={busy !== null}
                        onClick={() => void download(report.type, format)}
                        aria-label={`Download ${report.type} as ${format.toUpperCase()}`}
                      >
                        {busy === `${report.type}-${format}` ? (
                          <LoaderCircle size={13} className="animate-spin" aria-hidden="true" />
                        ) : (
                          <Download size={13} aria-hidden="true" />
                        )}
                        {format.toUpperCase()}
                      </button>
                    ))}
                  </div>
                </li>
              ))}
            </ul>
            {message && (
              <p role={message.ok ? 'status' : 'alert'} className={`mt-3 text-xs ${message.ok ? 'text-risk-low' : 'text-risk-critical'}`}>
                {message.text}
              </p>
            )}
          </div>
        )}
      </QueryView>
    </Panel>
  )
}
