import { useState } from 'react'
import { Check, Copy } from 'lucide-react'
import { copyText } from '../utils/download'

export default function CopyButton({ value, label = 'Copy', compact = false }: { value: string; label?: string; compact?: boolean }) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle')
  const onClick = async () => {
    const ok = await copyText(value)
    setState(ok ? 'copied' : 'failed')
    window.setTimeout(() => setState('idle'), 1600)
  }
  const text = state === 'copied' ? 'Copied' : state === 'failed' ? 'Copy failed' : label
  return (
    <button
      type="button"
      onClick={onClick}
      className={`btn btn-ghost ${compact ? 'btn-icon h-7 w-7' : 'btn-sm'}`}
      aria-label={`${label}: ${value.length > 60 ? `${value.slice(0, 60)}…` : value}`}
      title={text}
    >
      {state === 'copied' ? <Check size={14} aria-hidden="true" className="text-risk-low" /> : <Copy size={14} aria-hidden="true" />}
      {!compact && <span>{text}</span>}
      <span className="sr-only" aria-live="polite">
        {state === 'idle' ? '' : text}
      </span>
    </button>
  )
}
