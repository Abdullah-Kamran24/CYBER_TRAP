import { useMemo } from 'react'
import { Bar, BarChart, CartesianGrid, Cell, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { BrainCircuit, CircleCheck, Crosshair, FlaskConical, Gauge, Target } from 'lucide-react'
import PageHeader from '../components/PageHeader'
import ModelStatusPanel from '../components/intelligence/ModelStatusPanel'
import Panel from '../components/Panel'
import MetricCard from '../components/MetricCard'
import DataTable from '../components/DataTable'
import Pagination from '../components/Pagination'
import EmptyState from '../components/EmptyState'
import ErrorState from '../components/ErrorState'
import LoadingSkeleton from '../components/LoadingSkeleton'
import QueryView from '../components/QueryView'
import SessionLink from '../components/SessionLink'
import Timestamp from '../components/Timestamp'
import StatusBadge from '../components/StatusBadge'
import KeyValuePanel from '../components/KeyValuePanel'
import ConfusionMatrix from '../components/ConfusionMatrix'
import CommandBlock from '../components/CommandBlock'
import { AXIS_TICK, ChartSummary, ChartTooltip, GRID_STROKE } from '../components/ChartKit'
import { useHealth, useMlEvaluation, useMlResults, usePagination } from '../hooks/useApi'
import { ApiError } from '../api/client'
import type { Evaluation, MLResult } from '../types/api'
import { formatNumber, formatPercent, formatSigned, truncateMiddle } from '../utils/format'
import { scoreDirection } from '../utils/risk'

function OriginBadge({ origin }: { origin: string | null | undefined }) {
  const synthetic = (origin ?? '').toLowerCase().includes('synthetic')
  return (
    <span
      className="badge"
      style={
        synthetic
          ? { color: '#D97706', backgroundColor: '#D977061A', borderColor: '#D9770655' }
          : { color: '#22D3EE', backgroundColor: '#22D3EE1A', borderColor: '#22D3EE55' }
      }
    >
      <FlaskConical size={12} aria-hidden="true" />
      {synthetic ? 'Synthetic evaluation data' : origin ? `Origin: ${origin}` : 'Origin not recorded'}
    </span>
  )
}

function EvaluationMetrics({ evaluation }: { evaluation: Evaluation }) {
  const m = evaluation.metrics ?? {}
  const anomaly = m['1']
  return (
    <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4" aria-label="Evaluation metrics">
      <MetricCard label="Agreement on test set" value={formatPercent(m.accuracy, { fraction: true })} icon={Gauge} accent="#38BDF8" hint={`Labelled synthetic test rows: ${formatNumber(evaluation.test_rows)} (not real-world accuracy)`} />
      <MetricCard label="Anomaly precision" value={formatPercent(anomaly?.precision, { fraction: true })} icon={Crosshair} accent="#818CF8" hint="On the synthetic test set" />
      <MetricCard label="Anomaly recall" value={formatPercent(anomaly?.recall, { fraction: true })} icon={Target} accent="#22D3EE" hint="On the synthetic test set" />
      <MetricCard label="Anomaly F1-score" value={formatPercent(anomaly?.['f1-score'], { fraction: true })} icon={CircleCheck} accent="#EA580C" hint={`Support: ${formatNumber(anomaly?.support)}`} />
    </section>
  )
}

function ScoreChart({ results, total }: { results: MLResult[]; total: number }) {
  const data = useMemo(
    () =>
      results
        .filter((r) => typeof r.decision_score === 'number')
        .map((r) => ({ id: truncateMiddle(r.session_id, 12), session: r.session_id, score: r.decision_score as number }))
        .sort((a, b) => a.score - b.score),
    [results],
  )
  if (data.length === 0) return <EmptyState compact title="No scores to chart" />
  return (
    <div>
      <div className="h-[240px]">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{ top: 10, right: 12, bottom: 4, left: 0 }}>
            <CartesianGrid stroke={GRID_STROKE} vertical={false} />
            <XAxis dataKey="id" tick={AXIS_TICK} axisLine={{ stroke: GRID_STROKE }} tickLine={false} interval="preserveStartEnd" />
            <YAxis tick={AXIS_TICK} axisLine={false} tickLine={false} width={56} tickFormatter={(v: number) => v.toFixed(2)} />
            <ReferenceLine y={0} stroke="#7D8FA9" strokeOpacity={0.8} strokeDasharray="4 4" label={{ value: 'decision threshold 0', fill: '#7D8FA9', fontSize: 10, position: 'insideTopRight' }} />
            <Tooltip cursor={{ fill: 'rgb(148 163 184 / 0.06)' }} content={<ChartTooltip />} />
            <Bar dataKey="score" name="Decision score" radius={[4, 4, 4, 4]} maxBarSize={40} isAnimationActive={false}>
              {data.map((d) => (
                <Cell key={d.session} fill={d.score < 0 ? '#818CF8' : '#5F7594'} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
      <p className="mt-2 text-xs text-faint">
        Scope: {data.length} score{data.length === 1 ? '' : 's'} from the current page ({total} stored in total). Bars below zero
        (violet) are unusual relative to the training baseline.
      </p>
      <ChartSummary title="Signed decision scores" items={data.map((d) => ({ label: d.session, value: formatSigned(d.score) }))} />
    </div>
  )
}

export default function AIDetection() {
  const pagination = usePagination(50)
  const results = useMlResults(pagination.params)
  const evaluation = useMlEvaluation()
  const health = useHealth()

  const evalMissing = evaluation.isError && evaluation.error instanceof ApiError && evaluation.error.status === 404

  return (
    <div>
      <PageHeader
        eyebrow="Detection"
        title="AI/ML Detection"
        description="An unsupervised Isolation Forest ranks SSH sessions by how unusual their behaviour is compared with its training baseline (failed-login rate, duration, commands, risky commands and other behaviour features). A negative decision score means unusual; it is not a probability, not an attack classification, and it is kept separate from confirmed detections (decoy access, honeytoken use). Sessions with too little activity to build a complete profile are not scored."
        actions={evaluation.data ? <OriginBadge origin={evaluation.data.origin} /> : undefined}
      />

      <div className="space-y-4 md:space-y-6">
        <ModelStatusPanel />
        {evaluation.isPending ? (
          <LoadingSkeleton variant="cards" />
        ) : evaluation.data ? (
          <EvaluationMetrics evaluation={evaluation.data} />
        ) : (
          <div className="card">
            {evalMissing ? (
              <EmptyState
                icon={BrainCircuit}
                title="Model evaluation unavailable"
                message="ml/saved_model/evaluation.json was not found. Predictions below are still shown. Train or restore the evaluation file from a terminal."
              />
            ) : (
              <ErrorState error={evaluation.error} onRetry={() => void evaluation.refetch()} compact />
            )}
          </div>
        )}

        <div className="grid grid-cols-1 gap-4 md:gap-6 xl:grid-cols-3">
          <Panel title="Model metadata" description="From evaluation.json and /api/health.">
            <div className="space-y-4 p-4 md:p-5">
              <KeyValuePanel
                columns={1}
                items={[
                  { label: 'Model version', value: evaluation.data?.model_version ?? null, mono: true },
                  { label: 'scikit-learn version', value: evaluation.data?.sklearn_version ?? null, mono: true },
                  { label: 'Training rows', value: evaluation.data ? formatNumber(evaluation.data.training_rows) : null },
                  { label: 'Test rows', value: evaluation.data ? formatNumber(evaluation.data.test_rows) : null },
                  {
                    label: 'Model artifact',
                    value: health.data ? (
                      <StatusBadge state={health.data.model_file_exists ? 'ok' : 'warn'} label={health.data.model_file_exists ? 'isolation_forest.joblib present' : 'Model file missing'} />
                    ) : null,
                    hint: 'File presence does not prove successful training or library compatibility.',
                  },
                ]}
              />
              {evaluation.data && <OriginBadge origin={evaluation.data.origin} />}
              {(evaluation.data?.origin ?? '').toLowerCase().includes('synthetic') && (
                <p className="text-xs leading-relaxed text-risk-medium">
                  These metrics were measured on synthetic data generated for training. They describe the model on that
                  dataset only and do not measure real-world detection performance.
                </p>
              )}
            </div>
          </Panel>

          <Panel className="xl:col-span-2" title="Confusion matrix" description="Rows: actual class. Columns: predicted class. Class 1 = anomaly.">
            <div className="p-4 md:p-5">
              {evaluation.data ? <ConfusionMatrix matrix={evaluation.data.confusion_matrix} /> : <p className="text-sm text-muted">Not available without the evaluation file.</p>}
            </div>
          </Panel>
        </div>

        <Panel title="Signed decision scores" description="Sorted from most unusual to most typical. Zero is the model's decision threshold.">
          <div className="p-4 md:p-5">
            <QueryView query={results} loading={<LoadingSkeleton variant="chart" height={240} />} compact>
              {(page) => <ScoreChart results={page.items} total={page.total} />}
            </QueryView>
          </div>
        </Panel>

        <Panel title="Predictions (SSH sessions)" description="Sorted by signed score, most unusual first.">
          <QueryView query={results}>
            {(page) => (
              <>
                <DataTable<MLResult>
                  caption="Isolation Forest predictions"
                  rows={page.items}
                  rowKey={(r) => r.session_id}
                  empty={<EmptyState icon={BrainCircuit} title="No predictions stored" message="Predictions are produced by the machine learning phase of ./run_pipeline.sh (SSH only)." />}
                  columns={[
                    { key: 'session', header: 'Session', render: (r) => <SessionLink sessionId={r.session_id} /> },
                    {
                      key: 'score',
                      header: 'Decision score',
                      align: 'right',
                      render: (r) => (
                        <span className={`font-mono ${scoreDirection(r.decision_score) === 'unusual' ? 'text-accent2' : 'text-fg-soft'}`}>{formatSigned(r.decision_score)}</span>
                      ),
                    },
                    {
                      key: 'label',
                      header: 'Model label',
                      render: (r) =>
                        r.is_anomaly === 1 ? (
                          <span className="badge border-accent2/50 bg-accent2/10 text-accent2">Anomaly</span>
                        ) : r.is_anomaly === 0 ? (
                          <span className="badge border-line bg-surface text-muted">Normal</span>
                        ) : (
                          <span className="text-faint">Unknown</span>
                        ),
                    },
                    { key: 'version', header: 'Model', render: (r) => <span className="mono text-xs">{r.model_version ?? '—'}</span> },
                    { key: 'why', header: 'Explanation', render: (r) => <span className="text-xs">{r.explanation ?? '—'}</span> },
                    { key: 'time', header: 'Scored', render: (r) => <Timestamp value={r.updated_at} /> },
                  ]}
                />
                {page.total > 0 && <Pagination total={page.total} limit={pagination.limit} offset={pagination.offset} onChange={pagination.setOffset} onLimitChange={pagination.setLimit} label="predictions" />}
              </>
            )}
          </QueryView>
        </Panel>

        <Panel title="Retraining (terminal only)" description="The console has no retrain button. Run these on the lab machine when the model is missing or incompatible.">
          <div className="grid grid-cols-1 gap-4 p-4 md:grid-cols-2 md:p-5">
            <CommandBlock description="Train the Isolation Forest locally" command="cd ~/CyberTrap && source venv/bin/activate && python3 ml/train_model.py" />
            <CommandBlock description="Re-score sessions with the existing pipeline" command="cd ~/CyberTrap && ./run_pipeline.sh" />
          </div>
        </Panel>
      </div>
    </div>
  )
}
