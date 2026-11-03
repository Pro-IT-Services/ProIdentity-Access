import { useEffect, useRef, useState } from 'react'
import { Check, KeyRound } from 'lucide-react'
import { Button } from '@/components/ui/button'

// btoa only takes Latin-1, so go through the UTF-8 bytes.
function textToBase64(text: string): string {
  let binary = ''
  new TextEncoder().encode(text).forEach(b => { binary += String.fromCharCode(b) })
  return btoa(binary)
}

interface ConfigEditorProps {
  /** The tab is showing. The file is only fetched then, because each read is audit-logged. */
  active: boolean
  /** Name of the file type, used in messages, e.g. ".ovpn". */
  label: string
  maxBytes: number
  hint: string
  load: () => Promise<string>
  /** Saves the edited file, given as base64. Rejects with the server's message. */
  save: (configBase64: string) => Promise<void>
  onDirtyChange?: (dirty: boolean) => void
}

export function ConfigEditor({ active, label, maxBytes, hint, load, save, onDirtyChange }: ConfigEditorProps) {
  const [original, setOriginal] = useState<string | null>(null)
  const [text, setText] = useState('')
  const [loadError, setLoadError] = useState('')
  const [saveError, setSaveError] = useState('')
  const [busy, setBusy] = useState(false)
  const [saved, setSaved] = useState(false)
  const loading = useRef(false)

  const fetchConfig = async () => {
    if (loading.current) return
    loading.current = true
    setLoadError('')
    try {
      // A textarea always reports LF, so normalise now or a CRLF file would
      // look edited straight away.
      const config = (await load()).replace(/\r\n/g, '\n')
      setOriginal(config)
      setText(config)
    } catch (err: any) {
      setLoadError(err.message ?? 'Could not load the file')
    } finally {
      loading.current = false
    }
  }

  useEffect(() => {
    if (active && original === null && !loadError) fetchConfig()
  }, [active])

  const dirty = original !== null && text !== original
  useEffect(() => { onDirtyChange?.(dirty) }, [dirty])

  const submit = async () => {
    if (new TextEncoder().encode(text).length > maxBytes) {
      setSaveError(`The file is larger than the ${Math.round(maxBytes / 1024)} KiB limit.`)
      return
    }
    setBusy(true); setSaveError(''); setSaved(false)
    try {
      await save(textToBase64(text))
      setOriginal(text)
      setSaved(true)
    } catch (err: any) {
      setSaveError(err.message ?? 'Save failed')
    } finally {
      setBusy(false)
    }
  }

  if (loadError) {
    return (
      <div className="space-y-3">
        <p className="text-sm text-destructive">{loadError}</p>
        <Button type="button" size="sm" variant="outline" onClick={fetchConfig}>Try again</Button>
      </div>
    )
  }
  if (original === null) return <p className="text-sm text-muted-foreground">Loading…</p>

  return (
    <div className="space-y-3">
      <p className="flex items-start gap-1.5 text-[11px] text-muted-foreground">
        <KeyRound className="w-3.5 h-3.5 shrink-0 mt-px" />
        <span>This file can hold private keys. Each time it is opened here, the read is recorded in the audit log.</span>
      </p>
      <textarea
        value={text}
        onChange={e => { setText(e.target.value); setSaved(false); setSaveError('') }}
        aria-label={`${label} file contents`}
        spellCheck={false}
        autoComplete="off"
        autoCorrect="off"
        autoCapitalize="off"
        wrap="off"
        className="w-full h-[55vh] min-h-[240px] resize-y rounded-md border border-border bg-background p-3 font-mono text-xs leading-relaxed outline-none focus-visible:ring-2 focus-visible:ring-ring overflow-auto"
      />
      {saveError && <p className="text-sm text-destructive">{saveError}</p>}
      <p className="text-[11px] text-muted-foreground">{hint}</p>
      <div className="flex items-center justify-end gap-2">
        {saved && !dirty && <span className="inline-flex items-center gap-1 text-xs text-muted-foreground"><Check className="w-3.5 h-3.5" /> Saved</span>}
        {dirty && <Button type="button" variant="ghost" onClick={() => { setText(original); setSaveError('') }} disabled={busy}>Discard changes</Button>}
        <Button type="button" onClick={submit} disabled={busy || !dirty || !text.trim()}>{busy ? 'Saving…' : `Save ${label}`}</Button>
      </div>
    </div>
  )
}
