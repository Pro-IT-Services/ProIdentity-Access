import { createContext, useContext, useEffect, useState } from 'react'
import { Loader2, Smartphone } from 'lucide-react'
import { Input } from '../components/ui/Input'
import { service } from './api'
import { rt } from './texts'

/** What the app asks for at the moment, for a security key on a Mac or the code from the phone: the event 'remote.key'. */
export interface KeyAsks { do: 'which' | 'pin' | 'touch' | 'finger' | 'code' | ''; tries?: number; why?: string; sent?: boolean }
export const Asked = createContext<KeyAsks | null>(null)

/** The field for the 6 digits, below what they are for. The sixth one sends them. */
export function CodeNow() {
  const asks = useContext(Asked)
  const [code, setCode] = useState('')
  const [left, setLeft] = useState(0) // seconds until the phone shows the next one
  const used = asks?.why === 'used-code'
  useEffect(() => {
    if (!asks?.sent) setCode('')
    if (!used || asks?.sent) return
    const end = (Math.floor(Date.now() / 30_000) + 1) * 30_000, tick = () => setLeft(Math.max(0, Math.ceil((end - Date.now()) / 1000)))
    tick()
    const timer = setInterval(tick, 500)
    return () => clearInterval(timer)
  }, [asks])
  const type = (text: string) => {
    const digits = text.replace(/\D/g, '').slice(0, 6)
    setCode(digits)
    if (digits.length === 6 && code.length < 6) void service.PIN(digits)
  }
  const ready = asks?.do === 'code' && !asks.sent
  return (
    <div className="px-4 py-3 rounded-lg border border-primary/40 bg-primary/10">
      <label className="flex items-center gap-3 text-sm font-medium text-foreground"><Smartphone className="w-4 h-4 shrink-0 text-primary" /><span className="min-w-0 flex-1">{rt('typeCode')}</span>
        {asks?.sent ? <span role="status" aria-label={rt('codeChecked')}><Loader2 className="w-4 h-4 animate-spin text-primary" /></span> : null}
        <span className="w-32 shrink-0"><Input key={`${asks?.do}${asks?.why}`} autoFocus inputMode="numeric" autoComplete="off" aria-label={rt('typeCode')} disabled={!ready} className="text-center font-mono text-lg tracking-widest" value={code} onChange={e => type(e.target.value)} /></span>
      </label>
      {asks?.why && !asks.sent && <p role="alert" className="mt-2 text-xs text-warning">{used ? left > 0 ? rt('codeUsed', { n: left }) : rt('codeNext') : rt('codeWrong')}</p>}
    </div>
  )
}
