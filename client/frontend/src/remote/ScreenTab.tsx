import { useCallback, useEffect, useRef, useState } from 'react'
import { CircleDot, ArrowDownUp, ClipboardPaste, Copy, Expand, Eye, FileUp, Loader2, Power, Shrink, X } from 'lucide-react'
import { Button } from '../components/ui/Button'
import { StatusDot } from '../components/ui/StatusDot'
import { toast } from '../components/ui/Toast'
import { cn } from '../lib/cn'
import { t } from '../i18n'
import { isMac } from '../lib/platform'
import { WindowFullscreen, WindowUnfullscreen } from '../../wailsjs/runtime/runtime'
import { problemOf, service, type Approve, type Other, type Room, type ScreenState } from './api'
import { Copies, failed, useCopies, useDrop } from './Copies'
import { DesktopLogin } from './DesktopLogin'
import { FilesButton, FilesSide } from './Files'
import { DesktopHands, Hands, NOWHERE } from './hands'
import { KeysMenu, leadsOut, useCombos } from './KeysMenu'
import { Again, Approving, Code, Ended, keepFocus, nobody, Notice, Tool, watchedNow, WatchedBefore, WatchedBy, wantsPhone, type Watch } from './parts'
import { Picture, Still, ZoomButton, type PictureHandle, type Size, type Zoom } from './Picture'
import { LookAgain } from './Target'
import { rt, why } from './texts'

/** The screen of a PC that somebody has asked for. Lives as long as its tab. control: not only seeing it.
 *  desktop: a Remote Desktop instead, a desktop of one's own. through: as with a page. */
export interface ScreenOf { device: string; name: string; control: boolean; desktop?: boolean; through?: string; why?: string /* for others who have to agree */; files?: boolean /* also those for which somebody has to agree */; code?: string /* nobody has compared it yet */ }

type Phase = { at: 'connecting' | 'asking' | 'login' | 'logging-in' | 'open' } | { at: 'approve'; approve: Approve } | { at: 'end'; why: string; code: number; detail: string; other?: Other }

const STANDS_MS = 5_000
const TOOK_MS = 30_000
const RESIZE_MS = 300 // the window stands still for so long
const HINT_MS = 6_000 // how to leave full screen
const STILL_MS = 5_000 // then it says that Windows is still opening the desktop
const BUTTONS = [1, 3, 2, 4, 5] // from the browser's numbers to those of the device
/** The PC's own pointer is in the picture. This is only where ours is meanwhile. */
const DOT = `url("data:image/svg+xml,${encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" width="9" height="9"><circle cx="4.5" cy="4.5" r="3" fill="#111" stroke="#fff" stroke-width="1.5"/></svg>')}") 4 4, crosshair`

/** Whether the person can see the window at all. Minimised or in the tray it gets no frames. */
function useInSight(active: boolean) {
  const [sees, setSees] = useState(true)
  useEffect(() => {
    if (!active) return
    let waits = false
    const look = () => {
      if (!waits) requestAnimationFrame(() => { waits = false; setSees(!document.hidden && innerWidth > 0) })
      waits = true
      setTimeout(() => { if (waits || document.hidden || !innerWidth) setSees(false) }, 1_000)
    }
    const timer = setInterval(look, 2_000)
    document.addEventListener('visibilitychange', look)
    addEventListener('resize', look)
    return () => { clearInterval(timer); document.removeEventListener('visibilitychange', look); removeEventListener('resize', look); setSees(true) }
  }, [active])
  return sees
}

/** shown: this tab is on the screen of the app. active: and nothing lies above it, so the keys belong here. */
export function ScreenTab({ tab, visible, shown, active, onLook, onChange }: {
  tab: ScreenOf; visible: boolean; shown: boolean; active: boolean; onLook?: () => void; onChange: (now: { running: boolean; watched: boolean }) => void
}) {
  const [phase, setPhase] = useState<Phase>({ at: 'connecting' })
  const [state, setState] = useState<ScreenState | null>(null)
  const [watch, setWatch] = useState<Watch>(nobody)
  const [zoom, setZoom] = useState<Zoom>('fit')
  const [size, setSize] = useState<Size | null>(null)
  const [took, setTook] = useState(0) // milliseconds until something that was done can be seen
  const [stands, setStands] = useState(false) // nothing comes any more
  const came = useRef(0) // when the last part of a picture did
  const tookAt = useRef(0) // when took was measured
  const [focus, setFocus] = useState(false)
  const [full, setFull] = useState(false)
  const [bar, setBar] = useState(true) // in full screen
  const barSince = useRef(0)
  const picture = useRef<PictureHandle>(null)
  const keys = useRef<HTMLTextAreaElement>(null)
  const place = useRef<HTMLDivElement>(null) // for the picture
  const user = useRef('') // that was typed last
  const session = useRef('')
  const hands = useRef<Hands | null>(null)
  const asksText = useRef(false) // with the button, so nothing there needs an answer, too
  const [may, setMay] = useState({ to: false, from: false }) // copy files: what the person has approved
  const { list: copies, before, begins } = useCopies()
  const [showsCopies, setShowsCopies] = useState(false)
  const newest = copies.at(-1)?.id
  useEffect(() => { setShowsCopies(!!newest) }, [newest])
  const [folders, setFolders] = useState(false) // it shows the folders there, too
  const [files, setFiles] = useState<boolean | null>(null) // as in TerminalTab
  const lastFolder = useRef('')
  const there = copies.filter(c => c.to && c.state === 'done').length
  useEffect(() => { hands.current?.filesCame() }, [there])
  const run = useRef(0) // grows with every try: what an earlier one still hears doesn't count

  const connect = useCallback(async () => {
    const mine = ++run.current, times: number[] = []
    if (session.current) void service.Close(session.current) // it was waiting to be approved
    session.current = ''
    setPhase({ at: 'connecting' })
    setWatch(nobody)
    setState(null)
    setTook(0)
    picture.current?.clear()
    let id: string
    const over = (why: string, code = 0, detail = '', other?: Other) => {
      const time = Date.now()
      session.current = ''
      hands.current?.end()
      hands.current = null
      setWatch(w => watchedNow(w, [], time))
      setFull(false)
      setPhase({ at: 'end', why, code, detail, other })
    }
    let from = false
    try {
      id = await (tab.desktop ? service.Desktop(tab.device, wantsPhone(), before(), tab.why ?? '', !!tab.files) : service.Screen(tab.device, tab.control, wantsPhone(), before(), tab.why ?? '', !!tab.files))
    } catch (e) {
      const p = problemOf(e)
      if (mine === run.current) over(p.code, 0, p.detail)
      return
    }
    if (mine !== run.current) { void service.Close(id); return }
    session.current = id
    begins(id)
    let h = hands.current = tab.desktop ? new DesktopHands(id, failed) : new Hands(id, failed)
    for (;;) {
      const step = await service.Next(id)
      if (mine !== run.current) return
      switch (step.do) {
        case 'approve': {
          const a = step.approve
          if (!a) break
          setPhase({ at: 'approve', approve: a })
          setMay({ to: !!a.copy_to, from: from = !!a.copy_from })
          setFolders(false)
          h = hands.current = tab.desktop ? new DesktopHands(id, failed, from) : new Hands(id, failed, from)
          break
        }
        case 'approved': setPhase({ at: 'connecting' }); break
        case 'login': setPhase({ at: 'login' }); break
        case 'ready': if (tab.desktop) setFolders(!!step.folders); break
        case 'state':
          setState(step.state!)
          setPhase({ at: step.state!.now === 'asking' ? 'asking' : 'open' })
          if (!tab.desktop) setFolders(tab.control && step.state!.now !== 'asking') // not before somebody there has said yes
          break
        case 'pictures':
          came.current = performance.now()
          try {
            for (const p of step.pictures ?? []) {
              if (!await picture.current!.take(p) || mine !== run.current) continue
              void service.Seen(id, p.number).catch(() => {}) // only then further ones come
              const ms = h.saw()
              if (ms) { tookAt.current = came.current; times.push(ms); times.splice(0, times.length - 5); setTook(times.length > 2 ? [...times].sort((a, b) => a - b)[times.length >> 1] : 0) } // one alone says nothing, least of all the first
            }
          } catch {
            void service.Close(id)
            over('picture')
            return
          }
          break
        case 'copied':
          void h.copied(step.text ?? '').then(any => {
            if (step.why) toast(rt('copiedTooLong'), 'warning')
            else if (asksText.current && !any) toast(rt(from ? 'nothingCopiedAtAll' : 'nothingCopied'), 'info')
            asksText.current = false
          })
          break
        case 'watched': { // before anything is shown to them
          const time = Date.now()
          setWatch(w => watchedNow(w, step.watchers ?? [], time))
          break
        }
        case 'end': over(step.why ?? 'error', step.code, step.detail, step.other); return
      }
    }
  }, [tab])

  useEffect(() => {
    void connect()
    return () => {
      run.current++
      hands.current?.end()
      if (session.current) void service.Close(session.current)
      session.current = ''
    }
  }, [connect])

  // A slow server needs a while from the login to its first picture. Nobody may take that for hanging.
  const [still, setStill] = useState(false)
  const loggingIn = phase.at === 'logging-in'
  useEffect(() => {
    if (!loggingIn) return
    const timer = setTimeout(() => setStill(true), STILL_MS)
    return () => { clearTimeout(timer); setStill(false) }
  }, [loggingIn])

  const running = phase.at === 'open', open = running && state?.now === 'open', control = open && tab.control
  useEffect(() => { onChange({ running, watched: watch.now.length > 0 }) }, [running, watch.now.length > 0])
  useEffect(() => { if (active && control) keys.current?.focus(); else keys.current?.blur() }, [active, control])
  // Nobody has to send pictures that nobody sees. The window counts, and the tab in it.
  const inSight = useInSight(running) && shown
  useEffect(() => { if (running) hands.current?.act({ do: 'show', monitor: state?.monitor ?? 0, hidden: !inSight }) }, [running, inSight])
  useEffect(() => {
    if (!full) return
    if (!shown) { setFull(false); return }
    WindowFullscreen()
    setBar(true)
    barSince.current = performance.now()
    return () => WindowUnfullscreen()
  }, [full, shown])
  const [hint, setHint] = useState(false)
  useEffect(() => {
    if (!full) return
    setHint(true)
    const timer = setTimeout(() => setHint(false), HINT_MS)
    return () => { clearTimeout(timer); setHint(false) }
  }, [full])
  // Out of the picture, and out of full screen. It works wherever the focus is there. On a Mac it leads in, too, as everywhere.
  const leave = () => { setFull(false); keys.current?.blur() }
  useEffect(() => {
    if (!full && !focus) return
    const key = (e: KeyboardEvent) => {
      if (!leadsOut(e)) return
      e.preventDefault()
      e.stopPropagation()
      if (isMac) setFull(f => !f)
      else leave()
    }
    addEventListener('keydown', key, true)
    return () => removeEventListener('keydown', key, true)
  }, [full, focus])
  const combos = useCombos({ session, hands, active: active && control, focus, full, onOut: leave })

  // A desktop is as large as its place in the window.
  const room = (): Room => {
    const { clientWidth: w, clientHeight: h } = place.current!
    return { width: Math.round(w * devicePixelRatio), height: Math.round(h * devicePixelRatio), scale: Math.round(devicePixelRatio * 100) }
  }
  useEffect(() => {
    if (!running || !tab.desktop) return
    let timer = 0, now = ''
    const fits = () => {
      const { width: x, height: y } = room()
      if (!x || !y || now === `${x} ${y}`) return // another tab is in front
      now = `${x} ${y}`
      hands.current?.act({ do: 'size', x, y })
    }
    const size = new ResizeObserver(() => { clearTimeout(timer); timer = window.setTimeout(fits, RESIZE_MS) })
    size.observe(place.current!)
    return () => { clearTimeout(timer); size.disconnect() }
  }, [running])
  const logIn = (name: string, password: string) => {
    user.current = name
    setPhase({ at: 'logging-in' })
    void service.LogIn(session.current, name, password, room()).catch(() => {}) // it has ended, and next says why
  }

  const monitors = state?.monitors ?? []
  // The clock in the bar there makes a new picture every second.
  const ticks = open && inSight && !tab.desktop && !!monitors[state!.monitor]?.primary
  useEffect(() => {
    if (!ticks) return
    came.current = performance.now()
    const timer = setInterval(() => {
      const now = performance.now()
      setStands(now - came.current > STANDS_MS)
      if (now - tookAt.current > TOOK_MS) setTook(0) // the line may be another one by now
    }, 500)
    return () => { clearInterval(timer); setStands(false) }
  }, [ticks])
  useEffect(() => {
    const c = picture.current?.canvas
    if (!c || !control) return
    const monitor = state!.monitor
    const wheel = (e: WheelEvent) => { // the browser wouldn't let React stop its own scrolling
      e.preventDefault()
      const { wheelDeltaX: across, wheelDeltaY: up } = e as WheelEvent & { wheelDeltaX: number; wheelDeltaY: number }
      const at = { monitor, ...picture.current!.at(e) }, most = (n: number) => Math.min(Math.max(Math.round(n), -2400), 2400)
      if (up) hands.current?.act({ do: 'wheel', ...at, code: most(up) })
      if (across) hands.current?.act({ do: 'across', ...at, code: most(-across) })
    }
    c.addEventListener('wheel', wheel, { passive: false })
    return () => c.removeEventListener('wheel', wheel)
  }, [control, state?.monitor])

  const button = (e: React.MouseEvent, down: boolean) => {
    e.preventDefault()
    if (!control || !BUTTONS[e.button]) return
    if (down) keys.current?.focus()
    hands.current?.act({ do: 'button', monitor: state!.monitor, ...picture.current!.at(e), code: BUTTONS[e.button], down })
  }
  // Dropped where the mouse is: the PC clicks there and pastes them.
  const { over, events } = useDrop(session, control && may.to ? e => {
    const c = picture.current!.canvas!.getBoundingClientRect()
    if (e.clientX < c.left || e.clientX >= c.right || e.clientY < c.top || e.clientY >= c.bottom) return null
    return { where: { list: 0, entry: -1, drop: true, monitor: state!.monitor, ...picture.current!.at(e) }, label: '' }
  } : null, where => hands.current?.offered(where))
  const type = () => {
    const area = keys.current!
    hands.current?.type(area.value.replace(/[\r\n]/g, ''))
    area.value = ''
  }

  const recorded = running && <span className="flex items-center gap-1 shrink-0" title={rt('recordedHintScreen')}><CircleDot className="w-3 h-3 text-destructive" />{rt('recorded')}</span>
  const looks = folders && (may.to || may.from)
  const tools = <>
    {looks && <FilesButton on={!!files} copies={files ? [] : copies} onClick={() => setFiles(f => !f)} />}
    {monitors.length > 1 && (
      <div role="radiogroup" aria-label={rt('monitors')} className="flex gap-0.5 p-0.5 mr-1 rounded-md bg-secondary/60">
        {monitors.map((m, i) => (
          <button key={i} type="button" role="radio" aria-checked={state!.monitor === i} disabled={!open} onMouseDown={keepFocus} title={rt('monitor', { n: i + 1, size: `${m.width} × ${m.height}` })} aria-label={rt('monitor', { n: i + 1, size: `${m.width} × ${m.height}` })}
            onClick={() => hands.current?.act({ do: 'show', monitor: i, hidden: false })}
            className={cn('h-6 min-w-6 px-1.5 rounded text-xs font-medium tabular-nums cursor-pointer', state!.monitor === i ? 'bg-card text-foreground shadow-sm' : 'text-muted-foreground hover:text-foreground')}>{i + 1}</button>
        ))}
      </div>
    )}
    {tab.control && <>
      <KeysMenu name={tab.name} disabled={!control} when={combos.when} onWhen={combos.choose} onAttention={() => hands.current?.act({ do: 'attention' })} onPress={k => hands.current?.press(...k)} />
      <Tool icon={Copy} label={rt('copyThere')} disabled={!control} onClick={() => { asksText.current = true; hands.current?.copy('') }} />
      <Tool icon={ClipboardPaste} label={rt('paste')} disabled={!control} onClick={() => hands.current?.paste()} />
      {may.to && <Tool icon={FileUp} label={rt('uploadThere')} disabled={!control} onClick={() => service.Put(session.current, 'files', NOWHERE).then(how => { if (how === 'press') hands.current?.offered(NOWHERE) }, failed)} />}
    </>}
    {!files && copies.length > 0 && <Tool icon={ArrowDownUp} label={rt('copies')} onClick={() => setShowsCopies(s => !s)} />}
    {!tab.desktop && <ZoomButton zoom={zoom} onChange={setZoom} />}
    <Tool icon={full ? Shrink : Expand} label={full ? rt('leaveFull') : rt('full')} onClick={() => setFull(f => !f)} />
    <Tool icon={Power} label={rt('disconnect')} onClick={() => { if (session.current) void service.Close(session.current) }} />
  </>

  // In full screen there is no window that somebody could move, so it needs no WindowDragStrip.
  return (
    <div className={cn(full ? 'inset-0 fixed z-[55] bg-background no-drag' : 'flex-1 min-h-0', 'flex-col', visible ? 'flex' : 'hidden')}
      onPointerMove={full ? e => {
        const now = performance.now()
        if (e.clientY <= 2) { barSince.current = now; setBar(true) } else if (e.clientY > 64 && now - barSince.current > 2_500 && !(e.target as Element).closest('[data-bar]')) setBar(false) // the menu hangs on it
      } : undefined}>
      {full ? <>
        <div data-bar className={cn('absolute top-0 left-1/2 z-10 flex items-center gap-2 h-10 max-w-[calc(100%-2rem)] pl-3 pr-1.5 rounded-b-lg border border-t-0 border-border bg-card shadow-lg text-xs text-muted-foreground -translate-x-1/2 transition-transform duration-200', !bar && '-translate-y-full invisible')}>
          <span className="font-medium text-foreground truncate">{tab.name}</span>{recorded}
          {watch.now.length > 0 && <WatchedBy names={watch.now} />}
          <div className="flex items-center gap-0.5 shrink-0">{tools}</div>
        </div>
        {!bar && watch.now.length > 0 && <div className="absolute top-1.5 right-2 z-10 max-w-sm text-xs rounded-full bg-card pointer-events-none"><WatchedBy names={watch.now} /></div>}
      </> : (
        <div className="flex items-center gap-2 h-9 px-4 border-b border-border text-xs text-muted-foreground shrink-0">
          <StatusDot status={running ? 'connected' : phase.at === 'end' ? 'disconnected' : 'connecting'} />
          <span className="font-mono truncate selectable">{tab.name}</span>
          {tab.through && <span className="truncate">{rt('through', { name: tab.through })}</span>}
          <span className="shrink-0">{running ? rt('running') : phase.at === 'end' ? rt('ended') : ''}</span>
          {running && !tab.control && <span className="flex items-center gap-1 shrink-0"><Eye className="w-3 h-3" />{rt('youOnlySee')}</span>}
          {recorded}
          {watch.now.length > 0 && <WatchedBy names={watch.now} />}
          {watch.before.length > 0 && <WatchedBefore list={watch.before} />}
          {running && <div className="ml-auto flex items-center gap-0.5 shrink-0">{tools}</div>}
        </div>
      )}
      <div className="flex flex-1 min-h-0">
      <div ref={place} className="relative flex-1 min-w-0" {...events}>
        <Picture ref={picture} zoom={zoom} onSize={setSize} style={control ? { cursor: DOT, touchAction: 'none' } : undefined}
          onPointerDown={e => { if (control) e.currentTarget.setPointerCapture(e.pointerId) }}
          onPointerMove={e => { if (control) hands.current?.act({ do: 'move', monitor: state!.monitor, ...picture.current!.at(e) }) }}
          onMouseDown={e => button(e, true)} onMouseUp={e => button(e, false)} onAuxClick={e => e.preventDefault()} onContextMenu={e => e.preventDefault()}>
          {/* Has the keys, so that dead keys, AltGr and every other way to write work as anywhere else. */}
          <textarea ref={keys} aria-label={rt('keysGoThere', { name: tab.name })} tabIndex={control ? 0 : -1} autoComplete="off" autoCorrect="off" spellCheck={false} disabled={!control}
            className="absolute left-1/2 bottom-0 w-px h-px opacity-0 resize-none pointer-events-none"
            onFocus={() => setFocus(true)} onBlur={() => { setFocus(false); hands.current?.letGo() }}
            onKeyDown={e => {
              e.stopPropagation() // Esc belongs to the other side, and closes nothing here
              hands.current?.keyDown(e.nativeEvent)
            }}
            onKeyUp={e => hands.current?.keyUp(e.nativeEvent)} onPaste={e => e.preventDefault()}
            onInput={e => { if (!(e.nativeEvent as InputEvent).isComposing) type() }} onCompositionEnd={type} />
          {running && state && !open && <Still now={state.now} />}
          {hint && <div role="status" className="absolute top-14 left-1/2 -translate-x-1/2 w-max max-w-[calc(100%-2rem)] px-4 py-2 rounded-lg border border-border bg-card text-center text-sm text-foreground shadow-lg pointer-events-none">
            <p className="font-semibold">{rt('leadsOut')}</p>{combos.go && <p className="mt-0.5 text-xs text-muted-foreground">{rt(isMac ? 'combosHereMac' : 'combosHere', { name: tab.name })}</p>}</div>}
          {/* Above the picture: if it made room, everything would move away under the mouse. In the corner, because the prompt with its buttons stands in the middle. */}
          {(stands || control && state!.prompt) && <div className="absolute bottom-3 left-3 max-w-64 rounded-lg bg-card shadow-lg pointer-events-none"><Notice><p className="text-xs">{rt(stands ? 'stands' : 'promptDanger')}</p></Notice></div>}
          {over && <div className="absolute inset-0 ring-2 ring-inset ring-primary pointer-events-none"><p className="absolute top-3 left-1/2 -translate-x-1/2 px-3 py-1.5 rounded-full bg-primary text-primary-foreground text-xs font-medium shadow-lg">{rt('dropThere')}</p></div>}
          {!running && phase.at !== 'end' && (
            <div className="absolute inset-0 flex items-center justify-center p-6 bg-background">
              {phase.at === 'approve' ? <Approving approve={phase.approve} onCancel={() => void service.Close(session.current)} onAgain={() => void connect()} />
                : phase.at === 'login' ? <DesktopLogin name={tab.name} user={user.current} onDone={logIn} onCancel={() => void service.Close(session.current)} /> : (
                <div role="status" className="text-center">
                  <p className="flex items-center justify-center gap-2 text-sm text-foreground"><Loader2 className="w-4 h-4 animate-spin text-muted-foreground" />{phase.at === 'asking' ? rt('waitsForPerson') : loggingIn ? rt(still ? 'stillOpens' : 'loggingIn') : rt('connecting', { name: tab.name })}</p>
                  {phase.at === 'asking' && <p className="mt-1.5 text-xs text-muted-foreground">{rt(tab.desktop ? 'warnedFirstText' : 'waitsForPersonText')}</p>}
                  {still && <>
                    <p className="mt-1.5 text-xs text-muted-foreground">{rt('stillOpensText')}</p>
                    <Button size="sm" variant="outline" className="mt-5" onClick={() => void service.Close(session.current)}>{t('common.cancel')}</Button>
                  </>}
                  {phase.at === 'asking' && tab.code && <div className="mt-6 max-w-md text-xs text-muted-foreground"><p>{rt('askForCode')}</p><Code code={tab.code} /></div>}
                </div>
              )}
            </div>
          )}
        </Picture>
        {showsCopies && !files && copies.length > 0 && phase.at !== 'approve' && (
          <section aria-label={rt('copies')} className="absolute bottom-3 right-3 z-10 w-80 max-w-[calc(100%-1.5rem)] max-h-[70%] flex flex-col rounded-lg border border-border bg-card shadow-xl">
            <div className="flex items-center h-8 pl-3 pr-1.5 border-b border-border text-xs font-semibold shrink-0">{rt('copies')}
              <button type="button" aria-label={rt('done')} title={rt('done')} onMouseDown={keepFocus} onClick={() => setShowsCopies(false)} className="ml-auto p-1.5 rounded text-muted-foreground hover:text-foreground hover:bg-secondary cursor-pointer"><X className="w-3 h-3" /></button></div>
            <div className="overflow-y-auto"><Copies runs={running} list={copies} /></div>
          </section>
        )}
      </div>
      {files !== null && looks && (running || copies.length > 0) && <FilesSide hidden={!files} running={open} session={session} may={may} copies={copies} active={active} start={lastFolder} windows />}
      </div>
      {running && size && !full && (
        <div className="flex items-center gap-3 h-6 px-4 border-t border-border text-[11px] text-muted-foreground tabular-nums shrink-0">
          <span>{size.width} × {size.height}</span><span>{Math.round(size.scale * 100)} %</span>
          {took > 0 && <span className="flex items-center gap-1.5" title={rt('tookHint')}><StatusDot status={took < 150 ? 'connected' : took < 500 ? 'connecting' : 'error'} className="w-1.5 h-1.5" />{Math.round(took)} ms{took >= 500 && ` · ${rt('slow')}`}</span>}
          {control && (!focus ? <span className="ml-auto text-warning">{rt('clickToType')}</span> : combos.go && !isMac && <span className="ml-auto">{rt('leadsOut')}</span>)}
        </div>
      )}
      {phase.at === 'end' && (
        <Ended {...phase} why={tab.desktop && phase.why === 'identity' ? 'desktop-identity' : phase.why} device={tab.name}>{phase.why === 'identity' && onLook ? <LookAgain onClick={onLook} /> : <Again other={phase.other} onClick={() => void connect()} />}</Ended>
      )}
    </div>
  )
}
