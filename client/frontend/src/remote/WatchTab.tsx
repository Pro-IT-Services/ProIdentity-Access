import { useEffect, useRef, useState } from 'react'
import { Eye, Loader2 } from 'lucide-react'
import { Button } from '../components/ui/Button'
import { fromBase64, problemOf, service, type Approve, type Other } from './api'
import { Again, Approving, Ended, ofScreen, wantsPhone } from './parts'
import { Picture, Still, ZoomButton, type PictureHandle, type Zoom } from './Picture'
import { Screen, type ScreenHandle } from './Screen'
import { rt } from './texts'

/** A running session of somebody else that this person watches. */
export interface WatchOf { session: string; kind: string; name: string; through?: string; user: string; computer: string; why?: string /* for others who have to agree */ }

/** told: the person who works has just heard it, and the picture comes a little later. */
type Phase = { at: 'connecting' | 'told' | 'live' } | { at: 'approve'; approve: Approve } | { at: 'end'; why: string; code: number; detail: string; other?: Other }

/** Live view. It only shows: there is no way from here to the keys on the other side, and the
 *  device ends it if anything comes. */
export function WatchTab({ tab, visible, light, onChange }: {
  tab: WatchOf; visible: boolean; light: boolean; onChange: (now: { running: boolean; watched: boolean }) => void
}) {
  const [phase, setPhase] = useState<Phase>({ at: 'connecting' })
  const [zoom, setZoom] = useState<Zoom>('fit')
  const [still, setStill] = useState('') // a screen that shows nothing now, and why
  const screen = useRef<ScreenHandle>(null)
  const picture = useRef<PictureHandle>(null)
  const session = useRef('')
  const pictures = ofScreen(tab.kind)
  const [tries, setTries] = useState(0)

  useEffect(() => {
    let gone = false
    setPhase({ at: 'connecting' })
    const run = async () => {
      let id: string
      try {
        id = await service.Watch(tab.session, wantsPhone(), tab.why ?? '')
      } catch (e) {
        const p = problemOf(e)
        if (!gone) setPhase({ at: 'end', why: p.code, code: 0, detail: p.detail })
        return
      }
      if (gone) { void service.Close(id); return }
      session.current = id
      for (;;) {
        const step = await service.Next(id)
        if (gone) return
        switch (step.do) {
          case 'approve': if (step.approve) setPhase({ at: 'approve', approve: step.approve }); break
          case 'approved': setPhase({ at: 'connecting' }); break
          case 'ready': setPhase({ at: 'told' }); break
          case 'output': setPhase({ at: 'live' }); await screen.current?.write(fromBase64(step.output ?? '')); break
          case 'size': setPhase({ at: 'live' }); screen.current?.size(step.cols ?? 80, step.rows ?? 24); break
          case 'state': setStill(step.state?.now === 'open' ? '' : step.state?.now ?? ''); break
          case 'pictures':
            for (const p of step.pictures ?? []) if (await picture.current!.take(p) && !gone) { setPhase({ at: 'live' }); void service.Seen(id, p.number).catch(() => {}) }
            break
          case 'end':
            session.current = ''
            setPhase({ at: 'end', why: step.why === 'closed' ? 'stopped' : step.why ?? 'error', code: step.code ?? 0, detail: step.detail ?? '', other: step.other })
            return
        }
      }
    }
    void run().catch(() => { // a picture that isn't one
      if (gone) return
      void service.Close(session.current)
      setPhase({ at: 'end', why: 'picture', code: 0, detail: '' })
    })
    return () => {
      gone = true
      if (session.current) void service.Close(session.current)
      session.current = ''
    }
  }, [tab, tries])
  const again = () => setTries(n => n + 1)
  const live = phase.at === 'live' || phase.at === 'told'
  useEffect(() => { onChange({ running: live, watched: false }) }, [live])

  return (
    <div className={visible ? 'flex flex-1 min-h-0 flex-col' : 'hidden'}>
      <div className="flex items-center gap-3 min-h-11 px-4 py-1.5 border-b border-primary/40 bg-primary/10 text-xs shrink-0">
        <span className="flex items-center gap-1.5 shrink-0 h-6 px-2 rounded-full bg-primary text-primary-foreground font-semibold"><Eye className="w-3.5 h-3.5" />{rt('live')}</span>
        <div className="min-w-0">
          <p className="truncate font-medium text-foreground" title={`${tab.user} · ${tab.computer}`}>{rt('liveOf', { user: tab.user, name: tab.name })}</p>
          <p className="truncate text-muted-foreground">{phase.at === 'end' ? rt('liveEnded') : rt('liveText', { user: tab.user })}</p>
        </div>
        {pictures && live && <div className="ml-auto"><ZoomButton zoom={zoom} onChange={setZoom} /></div>}
        {live && <Button variant="outline" size="sm" className={pictures ? '' : 'ml-auto'} onClick={() => { if (session.current) void service.Close(session.current) }}>{rt('stopWatching')}</Button>}
      </div>
      <div className="relative flex-1 min-h-0">
        {pictures ? <Picture ref={picture} zoom={zoom}>{phase.at === 'live' && still && <Still now={still} />}</Picture> : <Screen ref={screen} light={light} />}
        {phase.at === 'approve' && <div className="absolute inset-0 flex items-center justify-center p-6 bg-background"><Approving approve={phase.approve} onCancel={() => void service.Close(session.current)} onAgain={again} /></div>}
        {(phase.at === 'connecting' || phase.at === 'told') && (
          <div className="absolute inset-0 flex items-center justify-center bg-background">
            <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground"><Loader2 className="w-4 h-4 animate-spin" />{phase.at === 'told' ? rt('liveTold', { user: tab.user }) : rt('liveStarting', { name: tab.name })}</p>
          </div>
        )}
      </div>
      {phase.at === 'end' && <Ended {...phase}>{phase.other && <Again other={phase.other} onClick={again} />}</Ended>}
    </div>
  )
}
