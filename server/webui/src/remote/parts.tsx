import { useCallback, useEffect, useState } from 'react'
import { Check, Copy } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Table, TableBody, TableHead, TableHeader, TableRow } from '@/components/ui/table'

const REFRESH_MS = 5000

/** Tells the menu that its number has changed. */
export const ALERTS_SEEN = 'remote-alerts-seen'
/** Tells it that somebody has switched it on or off. */
export const SWITCHED = 'remote-switched'

/** Something that stays up to date while the page is open. What was shown stays if a call fails. */
export function useFresh<T>(load: () => Promise<T>, always: boolean): [T | null, string, () => void] {
  const [list, setList] = useState<T | null>(null)
  const [error, setError] = useState('')
  const reload = useCallback(() => {
    load().then(l => { setList(l); setError('') }).catch(e => setError(e instanceof Error ? e.message : String(e)))
  }, [load])
  useEffect(() => {
    reload()
    const timer = setInterval(() => { if (!document.hidden) reload() }, always ? REFRESH_MS : 6 * REFRESH_MS)
    return () => clearInterval(timer)
  }, [reload, always])
  return [list, error, reload]
}

export function Problem({ text }: { text: string }) {
  if (!text) return null
  return <div role="alert" className="mb-4 rounded-md border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive">{text}</div>
}

export function Frame({ heads, children }: { heads: string[]; children: React.ReactNode }) {
  return (
    <div className="rounded-xl border border-border bg-card overflow-hidden">
      <Table>
        <TableHeader><TableRow>{heads.map((h, i) => <TableHead key={i}>{h || <span className="sr-only">Actions</span>}</TableHead>)}</TableRow></TableHeader>
        <TableBody>{children}</TableBody>
      </Table>
    </div>
  )
}

export function Two({ first, second }: { first: string; second: string }) {
  return (
    <>
      <p className="font-medium">{first}</p>
      {second && <p className="text-xs text-muted-foreground">{second}</p>}
    </>
  )
}

/** A line that somebody runs elsewhere. */
export function CopyLine({ text }: { text: string }) {
  const [copied, setCopied] = useState(false)
  useEffect(() => setCopied(false), [text])
  return (
    <div className="mt-1.5 flex items-start gap-2">
      <code className="min-w-0 flex-1 select-all break-all rounded-md border border-border bg-secondary/60 p-3 font-mono text-xs">{text}</code>
      <Button variant="outline" size="sm" onClick={() => navigator.clipboard.writeText(text).then(() => setCopied(true)).catch(() => {})}>
        {copied ? <Check className="w-4 h-4" /> : <Copy className="w-4 h-4" />}{copied ? 'Copied' : 'Copy'}
      </Button>
    </div>
  )
}

export const through = (d: { through?: string }) => (d.through ? `through ${d.through}` : '')

export const time = (unix: number) => new Date(unix * 1000).toLocaleString()
