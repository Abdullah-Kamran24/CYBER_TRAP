import { formatNumber } from '../utils/format'

/**
 * Confusion matrix in scikit-learn layout [[TN, FP], [FN, TP]].
 * Rows are the actual class, columns the predicted class.
 */
export default function ConfusionMatrix({ matrix }: { matrix: number[][] | null | undefined }) {
  const valid =
    Array.isArray(matrix) && matrix.length === 2 && matrix.every((row) => Array.isArray(row) && row.length === 2)
  if (!valid) return <p className="text-sm text-muted">Confusion matrix not available in the evaluation file.</p>
  const [[tn, fp], [fn, tp]] = matrix as number[][]
  const max = Math.max(tn, fp, fn, tp, 1)
  const cell = (value: number, label: string, good: boolean) => {
    const intensity = 0.12 + (value / max) * 0.45
    const base = good ? '56 189 248' : '249 115 22'
    return (
      <td
        className="h-[84px] rounded-lg border border-line-soft text-center align-middle"
        style={{ backgroundColor: `rgb(${base} / ${intensity})` }}
      >
        <div className="font-mono text-2xl font-semibold text-fg">{formatNumber(value)}</div>
        <div className="mt-0.5 text-[11px] text-fg-soft">{label}</div>
      </td>
    )
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[320px] border-separate border-spacing-2" aria-label="Confusion matrix">
        <caption className="sr-only">
          Rows are actual classes and columns are predicted classes. True negatives {tn}, false positives {fp}, false
          negatives {fn}, true positives {tp}.
        </caption>
        <thead>
          <tr>
            <th scope="col" className="w-28" />
            <th scope="col" className="text-[11px] font-medium uppercase tracking-wider text-muted">
              Predicted normal (0)
            </th>
            <th scope="col" className="text-[11px] font-medium uppercase tracking-wider text-muted">
              Predicted anomaly (1)
            </th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <th scope="row" className="pr-2 text-right text-[11px] font-medium uppercase tracking-wider text-muted">
              Actual normal (0)
            </th>
            {cell(tn, 'True negative', true)}
            {cell(fp, 'False positive', false)}
          </tr>
          <tr>
            <th scope="row" className="pr-2 text-right text-[11px] font-medium uppercase tracking-wider text-muted">
              Actual anomaly (1)
            </th>
            {cell(fn, 'False negative', false)}
            {cell(tp, 'True positive', true)}
          </tr>
        </tbody>
      </table>
    </div>
  )
}
