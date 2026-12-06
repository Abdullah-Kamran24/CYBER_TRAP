import CopyButton from './CopyButton'

/** Copyable terminal command for a human to run. The browser never executes it. */
export default function CommandBlock({ command, description }: { command: string; description?: string }) {
  return (
    <div className="min-w-0">
      {description && <p className="mb-1.5 text-xs text-muted">{description}</p>}
      <div className="flex items-start gap-2 rounded-lg border border-line-soft bg-[var(--code-bg)] px-3 py-2">
        <code className="mono min-w-0 flex-1 whitespace-pre-wrap break-all pt-1 text-[var(--code-fg)]">
          <span className="select-none text-teal">$ </span>
          {command}
        </code>
        <CopyButton value={command} label="Copy command" compact />
      </div>
    </div>
  )
}
