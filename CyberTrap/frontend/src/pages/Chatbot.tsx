import { useEffect, useRef, useState, type FormEvent, type KeyboardEvent } from 'react'
import { useMutation } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import { Bot, Eraser, Info, LoaderCircle, SendHorizontal, Sparkles } from 'lucide-react'
import PageHeader from '../components/PageHeader'
import Panel from '../components/Panel'
import ChatMessage, { type ChatEntry } from '../components/ChatMessage'
import RiskBadge from '../components/RiskBadge'
import { endpoints } from '../api/endpoints'
import { useSessions } from '../hooks/useApi'
import type { ChatRequest, Session } from '../types/api'

const MAX_LENGTH = 500

const SUGGESTIONS: { label: string; question: string; needsSession?: boolean }[] = [
  { label: 'Top source IP', question: 'Which source IP generated the most events?' },
  { label: 'Critical sessions', question: 'Which sessions have Critical risk?' },
  { label: 'Latest SSH activity', question: 'Show the latest SSH activity' },
  { label: 'Decoy files accessed', question: 'Which decoy files were accessed?' },
  { label: 'Honeytoken triggered?', question: 'Has any honeytoken been triggered?' },
  { label: "Attacker's score evidence", question: "What evidence contributed to this attacker's score?" },
  { label: 'Attacks today', question: 'How many attacks occurred today?' },
  { label: 'Highest-risk session', question: 'Which session has the highest risk?' },
  { label: 'Latest brute force', question: 'Show the latest SSH brute-force simulation' },
  { label: 'Most failed logins', question: 'Which IP generated the most failed logins?' },
  { label: 'Honeytoken access', question: 'Which attacker accessed a honeytoken?' },
  { label: 'HTTP reconnaissance', question: 'Show HTTP reconnaissance activity' },
  { label: 'Similar fingerprints', question: 'Which sessions have similar fingerprints?' },
  { label: 'ML anomaly triggers', question: 'Which events triggered ML anomaly detection?' },
  { label: 'Lab attackers', question: 'Which lab attackers are recorded?' },
  { label: 'Why this risk?', question: 'Explain why this session received its risk score', needsSession: true },
  { label: 'Suspicious commands', question: 'Show suspicious commands from this session', needsSession: true },
  { label: 'Attack chain', question: 'What happened during the attack chain?', needsSession: true },
  { label: 'Related sessions', question: 'Which sessions are related to this one?', needsSession: true },
  { label: 'Decoy files accessed?', question: 'Did this session access any decoy files?', needsSession: true },
  { label: 'Where from?', question: 'Where did it come from?', needsSession: true },
]

let counter = 0
const nextId = () => `msg-${Date.now()}-${++counter}`

function SessionPicker({ value, onChange }: { value: string; onChange: (id: string) => void }) {
  const [limit, setLimit] = useState(50)
  const sessions = useSessions({ limit, offset: 0 }, { poll: false })
  const items: Session[] = sessions.data?.items ?? []
  const total = sessions.data?.total ?? 0
  const knownSelected = !value || items.some((s) => s.session_id === value)
  return (
    <div className="space-y-2">
      <label htmlFor="chat-session" className="label">
        Session context (optional)
      </label>
      <select id="chat-session" className="select" value={value} onChange={(e) => onChange(e.target.value)} disabled={sessions.isPending}>
        <option value="">No session selected</option>
        {!knownSelected && <option value={value}>{value}</option>}
        {items.map((s) => (
          <option key={`${s.service}-${s.session_id}`} value={s.session_id}>
            {s.service} · {s.source_ip ?? 'unknown'} · {s.risk_level ?? 'Unassessed'} · {s.session_id.slice(0, 14)}
          </option>
        ))}
      </select>
      <div className="flex items-center justify-between text-[11px] text-faint">
        <span>
          {sessions.isError ? 'Could not load sessions.' : `${items.length} of ${total} sessions loaded`}
        </span>
        {items.length < total && limit < 200 && (
          <button type="button" className="text-accent hover:underline" onClick={() => setLimit(200)}>
            Load up to 200
          </button>
        )}
      </div>
      {value && (
        <div className="flex items-center gap-2 text-xs">
          {(() => {
            const s = items.find((x) => x.session_id === value)
            return s ? <RiskBadge level={s.risk_level} score={s.risk_score} showScore /> : null
          })()}
          <button type="button" className="text-muted hover:text-fg" onClick={() => onChange('')}>
            Clear session
          </button>
        </div>
      )}
    </div>
  )
}

export default function Chatbot() {
  const [params, setParams] = useSearchParams()
  const [sessionId, setSessionId] = useState(params.get('session') ?? '')
  // A question can be pre-filled from another page (?q=...); it is never sent automatically.
  const [draft, setDraft] = useState(() => (params.get('q') ?? '').slice(0, MAX_LENGTH))
  const [entries, setEntries] = useState<ChatEntry[]>([])
  const scrollRef = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLTextAreaElement>(null)

  const mutation = useMutation({ mutationFn: (request: ChatRequest) => endpoints.chatbot(request) })

  useEffect(() => {
    const el = scrollRef.current
    if (el) el.scrollTo({ top: el.scrollHeight, behavior: 'smooth' })
  }, [entries.length, mutation.isPending])

  const changeSession = (id: string) => {
    setSessionId(id)
    const next = new URLSearchParams(params)
    if (id) next.set('session', id)
    else next.delete('session')
    setParams(next, { replace: true })
  }

  const ask = (raw: string) => {
    const question = raw.trim()
    if (!question || question.length > MAX_LENGTH || mutation.isPending) return
    const sid = sessionId || undefined
    setEntries((prev) => [...prev, { id: nextId(), role: 'user', text: question, time: new Date().toISOString(), sessionId: sid }])
    setDraft('')
    mutation.mutate(
      { question, session_id: sid },
      {
        onSuccess: (data) =>
          setEntries((prev) => [
            ...prev,
            { id: nextId(), role: 'assistant', text: data.answer, evidence: data.evidence, sessionId: data.session_id, time: new Date().toISOString() },
          ]),
        onError: (error) =>
          setEntries((prev) => [
            ...prev,
            { id: nextId(), role: 'error', text: error.message || 'The chatbot request failed.', question, time: new Date().toISOString() },
          ]),
      },
    )
  }

  const submit = (event: FormEvent) => {
    event.preventDefault()
    ask(draft)
  }

  const onKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing) {
      event.preventDefault()
      ask(draft)
    }
  }

  const remaining = MAX_LENGTH - draft.length

  return (
    <div>
      <PageHeader
        eyebrow="Investigation"
        title="Investigation Chatbot"
        description="A local, deterministic assistant (no external or paid AI service). It matches your question to read-only database queries and returns the stored records as evidence, with session references. Shared IPs or similar behaviour are always described as leads, never as proof of the same person. To compare two sessions, include both IDs: “Compare session A and session B”."
        actions={
          <button type="button" className="btn" onClick={() => setEntries([])} disabled={entries.length === 0}>
            <Eraser size={15} aria-hidden="true" /> Clear conversation
          </button>
        }
      />

      <div className="grid grid-cols-1 gap-4 md:gap-6 xl:grid-cols-[minmax(0,1fr)_320px]">
        <Panel
          title={
            <span className="flex items-center gap-2">
              <Bot size={16} className="text-accent2" aria-hidden="true" /> Investigation assistant
            </span>
          }
          description="Answers and evidence are shown exactly as returned by POST /api/chatbot."
          bodyClassName="flex flex-col"
        >
          <div ref={scrollRef} className="scroll-panel h-[min(60vh,560px)] space-y-4 p-4 md:p-5" aria-live="polite" aria-label="Conversation">
            {entries.length === 0 ? (
              <div className="flex h-full flex-col items-center justify-center gap-3 text-center">
                <span className="grid h-12 w-12 place-items-center rounded-2xl border border-accent2/40 bg-accent2/10 text-accent2" aria-hidden="true">
                  <Sparkles size={22} />
                </span>
                <p className="text-sm font-semibold text-fg-soft">Ask about stored investigation data</p>
                <p className="max-w-md text-[13px] text-muted">
                  Try a suggested prompt. Select a session to ask about its risk or timeline. Conversation history stays in
                  this tab only and is cleared when you leave.
                </p>
              </div>
            ) : (
              entries.map((entry) => <ChatMessage key={entry.id} entry={entry} onRetry={ask} retryDisabled={mutation.isPending} />)
            )}
            {mutation.isPending && (
              <div className="flex items-center gap-2 text-xs text-muted" role="status">
                <LoaderCircle size={14} className="animate-spin" aria-hidden="true" /> Querying the database…
              </div>
            )}
          </div>

          <form onSubmit={submit} className="border-t border-line-soft p-3 md:p-4">
            <label htmlFor="chat-input" className="sr-only">
              Question
            </label>
            <div className="flex items-end gap-2">
              <textarea
                id="chat-input"
                ref={inputRef}
                className="textarea min-h-[48px]"
                rows={2}
                maxLength={MAX_LENGTH}
                placeholder={sessionId ? 'Ask about the selected session…' : 'Ask about sessions, risk, anomalies, similarity or decoys…'}
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                onKeyDown={onKeyDown}
                disabled={mutation.isPending}
                aria-describedby="chat-help"
              />
              <button type="submit" className="btn btn-primary h-12 px-4" disabled={mutation.isPending || !draft.trim()} aria-label="Send question">
                {mutation.isPending ? <LoaderCircle size={16} className="animate-spin" aria-hidden="true" /> : <SendHorizontal size={16} aria-hidden="true" />}
              </button>
            </div>
            <p id="chat-help" className="mt-1.5 flex justify-between text-[11px] text-faint">
              <span>Enter to send · Shift+Enter for a new line</span>
              <span className={remaining < 50 ? 'text-risk-medium' : ''}>{remaining} characters left</span>
            </p>
          </form>
        </Panel>

        <aside className="space-y-4" aria-label="Chat options">
          <section className="card card-pad">
            <SessionPicker value={sessionId} onChange={changeSession} />
          </section>
          <section className="card card-pad">
            <p className="eyebrow mb-2">Suggested prompts</p>
            <div className="flex flex-col gap-1.5">
              {SUGGESTIONS.map((s) => (
                <button
                  key={s.label}
                  type="button"
                  className="btn btn-sm justify-start"
                  onClick={() => ask(s.question)}
                  disabled={mutation.isPending}
                  title={s.needsSession && !sessionId ? 'Uses the highest-risk session when none is selected' : s.question}
                >
                  {s.label}
                </button>
              ))}
            </div>
          </section>
          <section className="card card-pad text-xs leading-relaxed text-muted">
            <p className="mb-1 flex items-center gap-2 font-semibold text-fg-soft">
              <Info size={14} aria-hidden="true" /> What it can answer
            </p>
            The highest-risk session and why; the commands a session executed; why it was classified as suspicious
            (rules, evidence and ML result); decoy files it or its source IP accessed; what happened first and the full
            stage order; login attempts; client fingerprint; location; similar sessions; anomalies and overview
            statistics. Every answer is built from stored records, and the evidence table shows them. Without a
            selected session, session questions use the highest-risk session and say so.
          </section>
        </aside>
      </div>
    </div>
  )
}
