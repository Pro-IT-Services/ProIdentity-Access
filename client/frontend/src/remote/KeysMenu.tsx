import { useEffect, useRef, useState, type RefObject } from 'react'
import { Keyboard } from 'lucide-react'
import { cn } from '../lib/cn'
import { isMac } from '../lib/platform'
import { EventsOn } from '../../wailsjs/runtime/runtime'
import { service, type Combo } from './api'
import type { Hands } from './hands'
import { keepFocus, Tool } from './parts'
import { rt } from './texts'

/** What leads out of the picture: Home, and Break as in Windows' own Remote Desktop, which many laptops don't have. On a Mac as everywhere there. */
export const leadsOut = (e: KeyboardEvent) => isMac ? e.code === 'KeyF' && e.ctrlKey && e.metaKey : (e.code === 'Pause' || e.key === 'Home') && e.ctrlKey && e.altKey

const KEYS: [string, string[]][] = [
  ['Windows', ['Meta']], ['Windows + E', ['Meta', 'e']], ['Windows + R', ['Meta', 'r']], ['Windows + X', ['Meta', 'x']], ['Alt + Tab', ['Alt', 'Tab']], ['Alt + F4', ['Alt', 'F4']],
  ['ctrlShiftEsc', ['Control', 'Shift', 'Escape']], ['printScreen', ['PrintScreen']],
]

/** When combinations that this computer would keep for itself go to the other one. For all screens, and remembered here. */
const WHEN = [['always', 'combosAlways'], ['full', 'combosFull'], ['never', 'combosNever']] as const
type When = typeof WHEN[number][0]
const WHEN_KEY = 'proidentity:remoteCombos'
const wanted = (): When => { try { return WHEN.find(([w]) => w === localStorage.getItem(WHEN_KEY))?.[0] ?? 'full' } catch { return 'full' } }
const ASK_MS = 1_000 // the app gives the keys back if nobody has asked for two seconds

/** focus: the picture has the keys. Says when the combinations go there, and brings them. */
export function useCombos({ session, hands, active, focus, full, onOut }: { session: RefObject<string | null>; hands: RefObject<Hands | null>; active: boolean; focus: boolean; full: boolean; onOut: () => void }) {
  const [when, setWhen] = useState(wanted)
  useEffect(() => { if (active) setWhen(wanted()) }, [active]) // another screen may have changed it
  const go = active && focus && (when === 'always' || when === 'full' && full)
  const out = useRef(onOut)
  out.current = onOut
  useEffect(() => {
    if (!go) return
    const id = session.current, mine = hands.current
    if (!id || !mine) return
    mine.combos = true
    let row = Promise.resolve() // one after the other: Wails doesn't keep the order
    const take = (on: boolean) => { row = row.then(() => service.TakeCombos(id, on)).catch(() => {}) } // the session has just ended
    take(true)
    const timer = setInterval(() => take(true), ASK_MS)
    const off = EventsOn('remote.combo', (k: Combo) => {
      if (k.session !== id) return
      if (k.do === 'out') out.current()
      else if (k.do === 'over') mine.letGo()
      else mine.combo(k)
    })
    return () => { mine.combos = false; clearInterval(timer); off(); take(false) }
  }, [go])
  const choose = (w: When) => { setWhen(w); try { localStorage.setItem(WHEN_KEY, w) } catch { /* only for this time then */ } }
  return { when, choose, go }
}

/** What this computer never gives away, what it takes for itself, and when it doesn't. */
export function KeysMenu({ name, disabled, when, onWhen, onAttention, onPress }: { name: string; disabled: boolean; when: When; onWhen: (w: When) => void; onAttention: () => void; onPress: (keys: string[]) => void }) {
  const [open, setOpen] = useState(false)
  const place = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!open) return
    const away = (e: PointerEvent) => { if (!place.current?.contains(e.target as Node)) setOpen(false) }
    addEventListener('pointerdown', away, true)
    return () => removeEventListener('pointerdown', away, true)
  }, [open])
  const item = (label: string, onClick: () => void) => (
    <button key={label} type="button" role="menuitem" onMouseDown={keepFocus} onClick={() => { setOpen(false); onClick() }}
      className="block w-full px-3 py-1.5 text-left text-xs text-foreground hover:bg-secondary cursor-pointer">{label}</button>
  )
  return (
    <div ref={place} className="relative">
      <Tool icon={Keyboard} label={rt('otherKeys')} disabled={disabled} onClick={() => setOpen(o => !o)} />
      {open && (
        <div role="menu" className="absolute top-full right-0 mt-1 z-20 w-60 max-h-[calc(100vh-6rem)] overflow-y-auto py-1 rounded-md border border-border bg-popover shadow-xl whitespace-normal">
          {item(rt('ctrlAltDel'), onAttention)}
          {item(rt('lockThere'), () => onPress(['Meta', 'l']))}
          <hr className="my-1 border-border" />
          {KEYS.map(([label, keys]) => item(label === 'ctrlShiftEsc' || label === 'printScreen' ? rt(label) : label, () => onPress([...keys])))}
          <hr className="my-1 border-border" />
          <div role="group" aria-label={rt(isMac ? 'combosMac' : 'combos', { name })}>
            <p className="px-3 pt-1.5 pb-1 text-xs leading-snug text-muted-foreground break-words">{rt(isMac ? 'combosMac' : 'combos', { name })}</p>
            {WHEN.map(([w, label]) => (
              <button key={w} type="button" role="menuitemradio" aria-checked={when === w} onMouseDown={keepFocus} onClick={() => { setOpen(false); onWhen(w) }}
                className="flex items-center gap-2 w-full px-3 py-1.5 text-left text-xs text-foreground hover:bg-secondary cursor-pointer">
                <span className={cn('w-3 h-3 rounded-full border shrink-0', when === w ? 'border-4 border-primary' : 'border-muted-foreground')} />{rt(label)}
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
