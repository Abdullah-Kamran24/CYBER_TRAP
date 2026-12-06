/** Safe client-side downloads of data that was actually retrieved from the API. */

/** Restricts a session ID to characters that are safe in a filename. */
export function safeFilenamePart(value: string): string {
  const cleaned = value.replace(/[^A-Za-z0-9_-]+/g, '_').replace(/_+/g, '_').replace(/^_|_$/g, '')
  return (cleaned || 'session').slice(0, 80)
}

export function reportFilename(sessionId: string, date: Date = new Date()): string {
  const stamp = date.toISOString().slice(0, 10)
  return `cybertrap-investigation-${safeFilenamePart(sessionId)}-${stamp}.json`
}

export function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob)
  try {
    const link = document.createElement('a')
    link.href = url
    link.download = filename
    link.rel = 'noopener'
    link.style.display = 'none'
    document.body.appendChild(link)
    link.click()
    link.remove()
  } finally {
    // Revoke after the click has been processed.
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
}

/** Serialises already-retrieved data and downloads it as pretty JSON. */
export function downloadJson(data: unknown, filename: string): void {
  if (data === undefined) throw new Error('Nothing to export.')
  const text = JSON.stringify(data, null, 2)
  downloadBlob(new Blob([text], { type: 'application/json' }), filename)
}

export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text)
      return true
    }
  } catch {
    // fall back below
  }
  try {
    const area = document.createElement('textarea')
    area.value = text
    area.setAttribute('readonly', '')
    area.style.position = 'fixed'
    area.style.opacity = '0'
    document.body.appendChild(area)
    area.select()
    const ok = document.execCommand('copy')
    area.remove()
    return ok
  } catch {
    return false
  }
}
