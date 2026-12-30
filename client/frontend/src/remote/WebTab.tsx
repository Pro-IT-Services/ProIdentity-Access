import { useCallback, useEffect, useRef, useState } from 'react'
import { AppWindow, CircleDot, Globe, Loader2, Monitor, Power } from 'lucide-react'
import { Button } from '../components/ui/Button'
import { StatusDot } from '../components/ui/StatusDot'
import { t } from '../i18n'
import { isMac } from '../lib/platform'
import { problemOf, service, type Approve, type Other } from './api'
import { Copies, useCopies } from './Copies'
import { Again, Approving, Ended, nobody, Tool, watchedNow, WatchedBefore, WatchedBy, wantsPhone, type Watch } from './parts'
import { LookAgain } from './Target'
import { rt } from './texts'

/** The web page of a device that somebody has asked for, or VNC. It stands in a window of its own; this tab says
 *  how it goes. */
export interface WebOf { device: string; name: string; through: string; vnc?: boolean; why?: string /* for others who have to agree */ }

type Phase = { at: 'connecting' | 'open' } | { at: 'approve'; approve: Approve } | { at: 'end'; why: string; code: number; detail: string; other?: Other }

/** What stands around the page and, for VNC, on it. {names}, {n} and {file} are filled in there. */
const words = ({ name, through, vnc }: WebOf) => ({
  through: rt('through', { name: through }), recorded: rt('recorded'), recordedHint: rt(vnc ? 'recordedHintScreen' : 'recordedHintWeb'), end: rt('endOne'), back: rt('back'), reload: rt('reload'), closeTab: rt('closeOne'), dismiss: rt('closeOne'),
  watched: rt('watchedBy'), watchedMany: rt('watchedByMany'), leads: rt('leadsAway', { name }), noAnswer: rt('noAnswerThere', { name }), saved: rt('savedFile'), notSaved: rt('notSavedFile'), savedClean: rt('savedClean'), savedNote: rt('savedNote'), fileChecks: rt('fileChecks'), fileRefused: rt('fileRefused'), badName: rt('badFileName'), crashed: rt('pageCrashed'), plain: rt(vnc ? 'vncPlain' : 'pagePlain'), old: rt('pageOld', { name }),
  logInTo: rt('desktopTitle', { name }), user: rt('vncUser'), password: rt('withPassword'), logIn: rt('logIn'),
  ...(vnc && { connecting: rt('connecting', { name }) }),
  ...(isMac && { // questions and menus that the window makes itself there
    cancel: t('common.cancel'), hide: rt('menuHide'), endAll: rt('menuEnd'), edit: rt('menuEdit'), undo: rt('menuUndo'), redo: rt('menuRedo'), cut: rt('menuCut'), copy: rt('copy'), paste: rt('paste'), selectAll: rt('menuAll'),
    page: rt('menuPage'), window: rt('menuWindow'), minimise: rt('menuMinimise'),
  }),
})

export function WebTab({ tab, visible, light, onLook, onChange }: {
  tab: WebOf; visible: boolean; light: boolean; onLook?: () => void; onChange: (now: { running: boolean; watched: boolean }) => void
}) {
  const [phase, setPhase] = useState<Phase>({ at: 'connecting' })
  const [watch, setWatch] = useState<Watch>(nobody)
  const session = useRef('')
  const { list: copies, begins } = useCopies() // files of the page that a scanner has looked at
  const run = useRef(0) // as in TerminalTab
  const colours = useRef(light)
  colours.current = light

  const connect = useCallback(async () => {
    const mine = ++run.current
    if (session.current) void service.Close(session.current) // it was waiting to be approved
    session.current = ''
    setPhase({ at: 'connecting' })
    setWatch(nobody)
    let id: string
    try {
      id = await (tab.vnc ? service.VNC(tab.device, colours.current, words(tab), wantsPhone(), tab.why ?? '') : service.Page(tab.device, colours.current, words(tab), wantsPhone(), tab.why ?? ''))
    } catch (e) {
      const p = problemOf(e)
      if (mine === run.current) setPhase({ at: 'end', why: p.code, code: 0, detail: p.detail })
      return
    }
    if (mine !== run.current) { void service.Close(id); return }
    session.current = id
    begins(id)
    for (;;) {
      const step = await service.Next(id), time = Date.now()
      if (mine !== run.current) return
      switch (step.do) {
        case 'approve': if (step.approve) setPhase({ at: 'approve', approve: step.approve }); break
        case 'approved': setPhase({ at: 'connecting' }); break
        case 'ready': setPhase({ at: 'open' }); break
        case 'watched': setWatch(w => watchedNow(w, step.watchers ?? [], time)); break
        case 'end':
          session.current = ''
          setWatch(w => watchedNow(w, [], time))
          setPhase({ at: 'end', why: step.why ?? 'error', code: step.code ?? 0, detail: step.detail ?? '', other: step.other })
          return
      }
    }
  }, [tab])
  useEffect(() => {
    void connect()
    return () => {
      run.current++
      if (session.current) void service.Close(session.current)
      session.current = ''
    }
  }, [connect])

  const open = phase.at === 'open', Icon = tab.vnc ? Monitor : Globe
  useEffect(() => { onChange({ running: open, watched: watch.now.length > 0 }) }, [open, watch.now.length > 0])
  const end = () => { if (session.current) void service.Close(session.current) }
  return (
    <div className={visible ? 'flex flex-1 min-h-0 flex-col' : 'hidden'}>
      <div className="flex items-center gap-2 h-9 px-4 border-b border-border text-xs text-muted-foreground shrink-0">
        <StatusDot status={open ? 'connected' : phase.at === 'end' ? 'disconnected' : 'connecting'} />
        <span className="font-medium text-foreground truncate">{tab.name}</span>
        <span className="truncate">{rt('through', { name: tab.through })}</span>
        {open && <span className="flex items-center gap-1 shrink-0" title={words(tab).recordedHint}><CircleDot className="w-3 h-3 text-destructive" />{rt('recorded')}</span>}
        {watch.now.length > 0 && <WatchedBy names={watch.now} />}
        {watch.before.length > 0 && <WatchedBefore list={watch.before} />}
        <div className="ml-auto shrink-0"><Tool icon={Power} label={rt('disconnect')} disabled={!open} onClick={end} /></div>
      </div>
      <div className="flex flex-1 min-h-0 items-center justify-center p-6">
        {phase.at === 'approve' ? <Approving approve={phase.approve} onCancel={end} onAgain={() => void connect()} /> : phase.at === 'connecting' ? (
          <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground"><Loader2 className="w-4 h-4 animate-spin" />{rt('connecting', { name: tab.name })}</p>
        ) : (
          <div className="w-full max-w-sm text-center animate-fade-in">
            <span className="inline-flex w-12 h-12 rounded-xl items-center justify-center bg-secondary/60 text-muted-foreground"><Icon className="w-6 h-6" /></span>
            {open && <>
              <p role="status" className="mt-4 text-sm font-medium">{rt(tab.vnc ? 'vncOpen' : 'pageOpen', { name: tab.name })}</p>
              <p className="mt-1.5 text-xs text-muted-foreground">{words(tab).recordedHint}</p>
              <div className="mt-5 flex justify-center gap-2">
                <Button size="sm" onClick={() => void service.Front(session.current).catch(() => {})}><AppWindow className="w-3.5 h-3.5" />{rt('showWindow')}</Button>
                <Button size="sm" variant="outline" onClick={end}>{rt('endOne')}</Button>
              </div>
            </>}
            {copies.length > 0 && <section aria-label={rt('copies')} className="mt-6 max-h-72 overflow-y-auto rounded-lg border border-border bg-card text-left"><Copies runs={open} list={copies} /></section>}
          </div>
        )}
      </div>
      {phase.at === 'end' && (
        <Ended {...phase} device={tab.name}>
          {phase.why === 'identity' && onLook ? <LookAgain onClick={onLook} /> : phase.why !== 'old-mac' && <Again other={phase.other} onClick={() => void connect()} />}
        </Ended>
      )}
    </div>
  )
}
