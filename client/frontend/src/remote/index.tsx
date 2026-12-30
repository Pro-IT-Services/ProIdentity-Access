import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { MonitorCog, MonitorDown } from 'lucide-react'
import type { useRemote as off } from '../remote-off'
import { toast } from '../components/ui/Toast'
import { cn } from '../lib/cn'
import { service, type State } from './api'
import { OwnPage } from './Own'
import { LeavePrompt } from './parts'
import { RemotePage, type Holds } from './RemotePage'
import { rt } from './texts'

// Somebody can get or lose a right, or remote management be switched on, at any time. While the page is there, it notices the end of the last
// right itself (askAgain), within seconds if it is open.
const ASK_EVERY_MS = 5 * 60_000
// A server that is just starting says for some seconds that there is none. What somebody has open mustn't close for that.
const SURE_AFTER_MS = 20_000

/** The icon in the top bar, with a number if somebody waits for this person or there are alerts: also while the page isn't open. */
const withNumber = (n: number) => function Icon({ className }: { className?: string }) {
  return <span className={cn('relative inline-flex', n > 0 && 'mr-1.5')}><MonitorCog className={className} />
    {n > 0 && <span className="absolute -top-1.5 -right-1.5 min-w-3.5 h-3.5 px-0.5 rounded-full bg-primary text-primary-foreground text-[9px] leading-[14px] font-semibold text-center">{n > 9 ? '9+' : n}</span>}</span>
}

/** Remote management, if there is any for this person. See ../remote-off.tsx. */
export const useRemote: typeof off = username => {
  const [state, setState] = useState<State | null>(null)
  const [news, setNews] = useState(0)
  const icon = useMemo(() => withNumber(news), [news])

  const shown = useRef(false), off = useRef(0), later = useRef(0)
  const open = useRef<(() => void) | null>(null) // closes the page, if it is open
  const page = useRef<Holds>({ busy: false, registered: true })
  const ask = useCallback(async () => {
    try {
      const next = await service.State()
      if (next.show) off.current = 0
      else if (next.none) { // there is no right, or the last one has just ended
        off.current = 0
        setNews(0)
        if (shown.current && page.current.busy) { // what is open there says why it has ended. The page closes with it
          setState(s => s && { ...s, none: true })
          return
        }
        if (shown.current && open.current) { open.current(); toast(rt(page.current.registered ? 'rightsOver' : 'rightsNone')) }
      }
      else if (shown.current) {
        off.current ||= Date.now()
        const left = off.current + SURE_AFTER_MS - Date.now()
        if (left > 0) {
          clearTimeout(later.current)
          later.current = window.setTimeout(ask, left + 100)
          return
        }
      }
      shown.current = !!next.show
      setState(next)
    } catch {
      /* The server can't be asked right now: what was shown stays. */
    }
  }, [])
  useEffect(() => {
    setState(null)
    setNews(0)
    shown.current = false
    page.current = { busy: false, registered: true }
    if (!username) return
    void ask()
    const timer = setInterval(ask, ASK_EVERY_MS)
    // Who comes back to this window has perhaps just switched it on in the panel.
    const back = () => { if (!shown.current) void ask() }
    window.addEventListener('focus', back)
    return () => { clearInterval(timer); clearTimeout(later.current); window.removeEventListener('focus', back) }
  }, [username, ask])

  if (username && state?.own && !state.show) return { title: rt('ownTitle'), icon: MonitorDown, page: (visible, onClose) => <OwnPage key={username} visible={visible} onClose={() => { onClose(); void ask() }} /> }
  if (!username || !state?.show) return null
  return {
    title: rt('title'),
    icon,
    page: (visible, onClose) => (open.current = visible ? onClose : null, <>
      <RemotePage key={username} state={state} askAgain={ask} visible={visible} onNews={setNews} onHolds={holds => { page.current = holds }} onClose={onClose} />
      <LeavePrompt />
    </>),
  }
}
