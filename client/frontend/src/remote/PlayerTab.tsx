import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { AlertTriangle, CheckCircle2, CirclePlay, Loader2, Pause, Play, RotateCcw } from 'lucide-react'
import { Button } from '../components/ui/Button'
import { t } from '../i18n'
import { cn } from '../lib/cn'
import { formatBytes } from '../lib/format'
import { fromBase64, problemOf, service, type Fact, type Mark, type Opened, type Problem, type Shown } from './api'
import { last } from './Copies'
import { clock, dateTime, inApp, length, Notice, ofScreen, ProblemText } from './parts'
import { Picture, ZoomButton, type PictureHandle, type Zoom } from './Picture'
import { Screen, type ScreenHandle } from './Screen'
import { rt, scanWhy, threatName, why } from './texts'

export interface PlayerOf { opened: Opened; name: string }

const SPEEDS = [1, 2, 4, 8]
const GAP_SHOWN_MS = 4_000
const STEP_MS = 100 // of the slider
const KEY_MS = 5_000 // for the arrow keys
/** A pause of more than twice this is skipped. */
const PAUSE_MS = 1_000
/** So far ahead it runs through what lies between, and doesn't load anew. */
const NEAR_MS = 20_000
const BLOCK = 50 // rows of the list beside the picture
const ROW = 76 // pixels, about
const PLACES = 500 // below the slider, for marks

/** Plays a recording that the Go side has checked by its index. Only what is shown next is loaded, so it can
 *  have any length. The time is the real one; pauses are skipped. */
export function PlayerTab({ tab: { opened: o }, visible, light, onChange }: {
  tab: PlayerOf; visible: boolean; light: boolean; onChange: (now: { running: boolean; watched: boolean }) => void
}) {
  const screen = useRef<ScreenHandle>(null)
  const picture = useRef<PictureHandle>(null)
  const [zoom, setZoom] = useState<Zoom>('fit')
  const pictures = ofScreen(o.kind), total = Math.max(o.until - o.began, 1)
  const [at, setAt] = useState(0)
  const [wish, setWish] = useState<number | null>(null) // while the slider is held
  const held = useRef(false)
  const [playing, setPlaying] = useState(true)
  const [speed, setSpeed] = useState(1)
  const [loading, setLoading] = useState(false)
  const [problem, setProblem] = useState<Problem | null>(null)
  const [spoilt, setSpoilt] = useState(false) // a part isn't what the device has signed. That only shows when it is loaded
  const [marks, setMarks] = useState(() => settled(o.marks))
  const atFirst = useRef(marks.length)
  const [left, setLeft] = useState<'' | 'loads' | 'failed'>(o.more ? 'loads' : '') // those that had no place at the end of the recording
  const all = useRef(o.complete && !o.more) // nothing more comes while it plays
  // What the loop below reads. target: where to jump, null: nowhere. wake: ends its waiting.
  const now = useRef({ at: 0, playing: true, speed: 1, target: null as number | null, wake: () => {} })
  const change = (p: boolean) => { now.current.playing = p; setPlaying(p) }
  const jump = (to: number) => {
    // The slider's last step may lie a little before the end.
    now.current.target = to > total - STEP_MS ? total : Math.max(to, 0)
    setAt(now.current.target)
    now.current.wake()
  }

  useEffect(() => {
    let gone = false
    const run = async () => {
      let queue: Shown[] = [], next = 0, over = true, tick = performance.now(), shownAt = 0
      let asked: Promise<Shown[]> | null = null, came: Mark[] = []
      const from = async (time: number) => {
        asked = null
        queue = []; next = 0; over = false
        screen.current?.reset()
        picture.current?.clear()
        setProblem(problemNow.current = null)
        await service.Play(o.id, Math.floor(time))
      }
      /** The next ones, unless somebody jumps meanwhile. */
      const more = async () => {
        const mine = asked ??= service.Shown(o.id)
        const slow = setTimeout(() => setLoading(true), 300)
        try {
          const got = await Promise.race([mine, new Promise<null>(r => { now.current.wake = () => r(null) })])
          if (!got || asked !== mine) return
          asked = null
          queue = got; next = 0; over = !got.length
        } finally {
          clearTimeout(slow)
          tick = performance.now() // the time doesn't run while nothing is there
        }
      }
      await from(0)
      while (!gone) {
        const n = now.current, before = tick, target = n.target
        tick = performance.now()
        try {
          if (target !== null) {
            if (target < n.at || target > Math.max(queue.at(-1)?.at ?? 0, n.at + NEAR_MS) || problemNow.current) await from(target)
            n.at = target
          } else if (n.playing) n.at = Math.min(total, n.at + (tick - before) * n.speed)
          // Everything until now, in order. After a jump first comes what was on the screen before.
          while (!gone && !over) {
            if (next === queue.length) {
              await more()
              if (n.target !== target) break
              continue
            }
            const x = queue[next]
            if (x.at > n.at || n.target !== target) break
            if (x.mark && !all.current) came.push(x.mark)
            if (pictures) {
              if (x.gap) picture.current?.clear()
              if (x.picture) await picture.current?.take(x.picture, target === null)
              next++
            } else {
              const parts: Uint8Array[] = []
              for (; next < queue.length && queue[next].at <= n.at && queue[next].output; next++) parts.push(fromBase64(queue[next].output!))
              if (parts.length) await screen.current?.write(joined(parts))
              else {
                if (x.cols && x.rows) screen.current?.size(x.cols, x.rows)
                next++
              }
            }
            shownAt = queue[next - 1].at
          }
        } catch (e) { // at another place it can go on
          if (gone) return
          const p = problemOf(e)
          problemNow.current = p
          setProblem(p)
          if (p.code === 'part-changed') setSpoilt(true)
          change(false)
          asked = null; queue = []; next = 0; over = true
        }
        if (gone) return
        if (came.length) { const news = came; came = []; setMarks(before => settled([...before, ...news])) }
        if (target !== null && n.target === target) n.target = null
        if (n.target === null) {
          setLoading(false)
          const coming = over ? total : queue[next]?.at ?? n.at
          if (n.playing && n.at - shownAt >= PAUSE_MS && coming - n.at > PAUSE_MS) n.at = coming - PAUSE_MS
          setAt(n.at)
          if (n.playing && n.at >= total) change(false)
          await new Promise(r => setTimeout(r, 40))
        }
      }
    }
    void run().catch(e => { if (!gone) setProblem(problemOf(e)) })
    return () => { gone = true; now.current.wake(); void service.ClosePlayer(o.id) }
  }, [o])
  const problemNow = useRef<Problem | null>(null)
  const loadMore = useCallback(async () => {
    setLeft('loads')
    try {
      for (let next = 0; ;) {
        const got = await service.MoreMarks(o.id, next)
        setMarks(before => settled([...before, ...got.marks]))
        if (!(next = got.next)) break
      }
      all.current = true
      setLeft('')
    } catch (e) {
      if (problemOf(e).code === 'part-changed') setSpoilt(true)
      setLeft('failed')
    }
  }, [o])
  useEffect(() => { if (o.more) void loadMore() }, [loadMore])
  useEffect(() => { onChange({ running: playing, watched: false }) }, [playing])

  const atEnd = at >= total, shown = wish ?? at
  const gaps = useMemo(() => marks.filter(m => m.gap > 0), [marks]), gap = gaps.find(m => at >= m.at && at < m.at + GAP_SHOWN_MS * speed)
  // The time goes on many times a second, and there can be tens of thousands of these.
  const list = useMemo(() => Array.from({ length: Math.ceil(marks.length / BLOCK) }, (_, b) => (
    <Block key={b} rows={Math.min(BLOCK, marks.length - b * BLOCK)}>{() => marks.slice(b * BLOCK, (b + 1) * BLOCK).map((m, i) => (
      <button key={i} type="button" onClick={() => jump(m.at)} title={m.file && details(m.file)}
        className={cn('w-full flex gap-2 px-3 py-1.5 text-left text-xs cursor-pointer hover:bg-secondary', m.gap ? 'text-destructive' : 'text-foreground')}>
        <span className="shrink-0 tabular-nums text-muted-foreground">{clock(o.began + m.at)}</span>
        <span className="min-w-0 [overflow-wrap:anywhere]">{words(m, marks[b * BLOCK + i - 1])}
          {m.file?.sum && <span className="block font-mono text-[10px] text-muted-foreground">SHA-256 {m.file.sum.slice(0, 16)}…</span>}</span>
      </button>
    ))}</Block>
  )), [marks])
  const places = useMemo(() => {
    const at = new Map<number, Mark>() // of several at one place a gap is the one that counts
    for (const m of marks) {
      const x = Math.round(PLACES * m.at / total)
      if (!m.note.startsWith('end') && (m.gap || !at.has(x))) at.set(x, m)
    }
    return [...at].map(([x, m]) => <span key={x} title={words(m)} style={{ left: `${100 * x / PLACES}%` }} className={cn('absolute h-1.5 -translate-x-1/2 rounded-sm', m.gap ? 'w-2 bg-destructive' : 'w-0.5 bg-muted-foreground')} />)
  }, [marks])
  const missing = { n: Math.max(o.more - (marks.length - atFirst.current), 1) }
  const incomplete = rt('incompleteAt', { time: clock(o.until) })
  return (
    <div className={visible ? 'flex flex-1 min-h-0 flex-col' : 'hidden'}>
      <div className="flex items-center gap-3 min-h-11 px-4 py-1.5 border-b border-border text-xs text-muted-foreground shrink-0">
        <span className="flex items-center gap-1.5 shrink-0 h-6 px-2 rounded-full bg-secondary text-secondary-foreground font-semibold"><CirclePlay className="w-3.5 h-3.5" />{rt('recordingOf')}</span>
        <div className="min-w-0">
          <p className="truncate font-medium text-foreground">{o.device}{o.through && <span className="font-normal text-muted-foreground"> · {rt('through', { name: o.through })}</span>}</p>
          <p className="truncate">{[o.username, o.computer, dateTime(o.began / 1000), inApp(o) && rt('recordedInApp')].filter(Boolean).join(' · ')}</p>
          {o.why && <p className="truncate" title={o.why}>{rt('approveWhy')}: {o.why}</p>}
        </div>
        <div className="ml-auto">{pictures && <ZoomButton zoom={zoom} onChange={setZoom} />}</div>
        <span title={!o.complete ? rt('incompleteText') : spoilt ? why('part-changed') : ''}
          className={cn('flex items-center gap-1.5 shrink-0 h-6 px-2 rounded-full font-medium', o.complete && !spoilt ? 'bg-success/10 text-success' : 'bg-destructive/15 text-destructive')}>
          {o.complete && !spoilt ? <CheckCircle2 className="w-3.5 h-3.5" /> : <AlertTriangle className="w-3.5 h-3.5" />}{!o.complete ? incomplete : spoilt ? rt('partMissing') : rt('complete')}
        </span>
      </div>
      {problem && <div className="px-4 pt-3 shrink-0"><ProblemText problem={problem} /></div>}
      {o.differs && <div className="px-4 pt-3 shrink-0"><Notice><p>{rt('differs')}</p></Notice></div>}

      <div className="flex flex-1 min-h-0">
        <div className="relative flex-1 min-w-0">
          {pictures ? <Picture ref={picture} zoom={zoom} /> : <Screen ref={screen} light={light} />}
          {loading && <div className="absolute inset-0 flex items-center justify-center bg-background/80"><p role="status" className="flex items-center gap-2 text-sm text-muted-foreground"><Loader2 className="w-4 h-4 animate-spin" />{rt('loadingPart')}</p></div>}
        </div>
        {(marks.length > 0 || left) && (
          <div className="hidden min-[900px]:block w-56 shrink-0 border-l border-border overflow-y-auto py-2">
            <p className="px-3 pb-1 text-[11px] font-medium text-muted-foreground">{rt('marks')}</p>
            {left && <div role="status" className="px-3 pb-1.5 text-xs text-warning">{rt(left === 'loads' ? 'moreMarks' : 'moreMarksFailed', missing)}
              {left === 'failed' && <button type="button" className="block text-primary hover:underline cursor-pointer" onClick={() => void loadMore()}>{t('common.retry')}</button>}</div>}
            {list}
          </div>
        )}
      </div>

      {/* Beside the terminal and not above it, so it hides nothing. */}
      {atEnd && !o.complete && !loading ? (
        <Missing>
          <p className="font-medium">{incomplete}</p>
          <p className="mt-0.5">{rt('incompleteText')}</p>
          {o.problem && <p className="mt-1 font-mono text-[11px] opacity-80 selectable">{o.problem}</p>}
        </Missing>
      ) : gap && <Missing>{rt('gapHere', { size: formatBytes(gap.gap), from: clock(gap.from), to: clock(gap.to) })}</Missing>}
      <div className="flex items-center gap-3 px-4 py-2.5 border-t border-border bg-card shrink-0">
        <Button size="icon" aria-label={playing ? rt('pause') : rt('goOn')} title={playing ? rt('pause') : rt('goOn')}
          onClick={() => { if (!playing && atEnd) jump(0); change(!playing) }}>
          {playing ? <Pause className="w-4 h-4" /> : <Play className="w-4 h-4" />}
        </Button>
        <Button variant="ghost" size="icon" aria-label={rt('fromStart')} title={rt('fromStart')} onClick={() => jump(0)}><RotateCcw className="w-4 h-4" /></Button>
        <div className="relative flex-1 min-w-0 pt-1.5 pb-2.5">
          <input type="range" className="remote-position block w-full" aria-label={rt('position')} aria-valuetext={clock(o.began + shown)}
            min={0} max={total} step={STEP_MS} value={shown} onPointerDown={() => { held.current = true }}
            onChange={e => { const to = Number(e.target.value); if (held.current) setWish(to); else jump(to) }}
            onPointerUp={() => { held.current = false; if (wish !== null) { setWish(null); jump(wish) } }}
            onKeyDown={e => { const by = { ArrowLeft: -KEY_MS, ArrowRight: KEY_MS }[e.key]; if (by) { e.preventDefault(); jump((now.current.target ?? now.current.at) + by) } }} />
          <div aria-hidden="true" className="absolute inset-x-2 bottom-0 h-1.5">
            {places}
            {!o.complete && <span className="absolute right-0 h-1.5 w-2 rounded-sm bg-destructive" />}
          </div>
        </div>
        <span className="shrink-0 text-xs tabular-nums text-muted-foreground"><span className="text-foreground">{clock(o.began + shown)}</span> · {length(shown)} / {length(total)}</span>
        <div role="radiogroup" aria-label={rt('speed')} className="flex shrink-0 gap-0.5 p-0.5 rounded-md bg-secondary/60">
          {SPEEDS.map(x => (
            <button key={x} type="button" role="radio" aria-checked={speed === x} onClick={() => { now.current.speed = x; setSpeed(x) }}
              className={cn('h-7 px-2 rounded text-xs font-medium tabular-nums cursor-pointer', speed === x ? 'bg-card text-foreground shadow-sm' : 'text-muted-foreground hover:text-foreground')}>{x}×</button>
          ))}
        </div>
      </div>
    </div>
  )
}

/** Some rows of a long list. They are only drawn near what is in sight, so the list can have any length. */
function Block({ rows, children }: { rows: number; children: () => React.ReactNode }) {
  const box = useRef<HTMLDivElement>(null), height = useRef(0)
  const [near, setNear] = useState(false)
  useEffect(() => {
    const sight = new IntersectionObserver(all => setNear(all.at(-1)!.isIntersecting), { root: box.current!.parentElement, rootMargin: '600px' })
    sight.observe(box.current!)
    return () => sight.disconnect()
  }, [])
  useLayoutEffect(() => { if (near) height.current = box.current!.offsetHeight })
  return <div ref={box} style={near ? undefined : { height: height.current || rows * ROW }}>{near && children()}</div>
}

function Missing({ children }: { children: React.ReactNode }) {
  return (
    <div role="alert" className="flex items-start gap-2.5 px-4 py-2.5 border-t border-destructive/40 bg-destructive/10 text-xs text-foreground shrink-0">
      <AlertTriangle className="w-4 h-4 shrink-0 text-destructive" /><div className="min-w-0">{children}</div>
    </div>
  )
}

/** All marks in their order, each once. A file has one line: first that it begins, and then how it has ended. */
function settled(all: Mark[]): Mark[] {
  const name = (f: Fact) => `${f.do} ${f.path} ${f.name}`, seen = new Map<string, Mark>(), ended = new Map<string, number>()
  for (const m of all) if (m.file?.over) ended.set(name(m.file), Math.max(m.at, ended.get(name(m.file)) ?? 0))
  for (const m of all) {
    if (!m.file) seen.set(`${m.at} ${m.gap} ${m.note}`, m)
    else if (m.file.over || m.at > (ended.get(name(m.file)) ?? -1)) seen.set(`${m.at} ${m.file.over} ${name(m.file)}`, m)
  }
  return [...seen.values()].sort((a, b) => a.at - b.at)
}

const details = (f: Fact) => [f.path, f.sum && `SHA-256 ${f.sum}`, f.why && why(`file-${f.why}`)].filter(Boolean).join('\n')

function fileWords(f: Fact): string {
  const name = last(f.path), size = formatBytes(f.size)
  const what = f.do === 'to' ? rt('noteTo', { name, size }) : f.do === 'from' ? rt('noteFrom', { name, size }) : f.do === 'folder' ? rt('noteFolder', { name: f.name })
    : f.do === 'rename' ? rt('noteRename', { name, to: f.name }) : f.do === 'delete' ? rt('noteDelete', { name }) : f.do === 'bin' ? rt('noteBin', { name })
    : f.do === 'checked' ? f.result === 'clean' ? rt('noteClean', { name }) : f.result === 'threat' ? rt('noteThreat', { name, threat: threatName(f.word ?? '') }) : rt('noteUnchecked', { name, why: scanWhy(f.word ?? '') }) : f.do
  return !f.why ? what : f.came ? rt('noteBroken', { what, size: formatBytes(f.came) }) : rt('noteNot', { what })
}

/** before: the mark before it. After a break, "it goes on" says more than the monitor. */
function words(m: Mark, before?: Mark): string {
  if (m.file) return fileWords(m.file)
  if (m.gap) return rt('noteGap', { size: formatBytes(m.gap) })
  const [kind, ...rest] = m.note.split(' '), name = rest.join(' ')
  switch (kind) {
    case 'agreed': return rt('noteAgreed', { name })
    case 'alone': return rt('noteAlone')
    case 'login': return rt('noteLogin', { name })
    case 'watching': return rt('noteWatching', { name })
    case 'watched': return rt('noteWatched', { name })
    case 'end': return rt('noteEnd')
    case 'cut': return rt('noteCut')
    case 'allowed': return rt('noteAllowed')
    case 'direct': return rt('noteDirect')
    case 'warned': return rt('noteWarned')
    case 'local': return rt('noteLocal')
    case 'refused': return rt('noteRefused')
    case 'no-answer': return rt('noteNoAnswer')
    case 'nobody': return rt('noteNobody')
    case 'hung-up': return rt('noteHungUp')
    case 'opened': return rt('noteOpened', { address: name })
    case 'saving': case 'saved': case 'unsaved': // a file of a page: it begins, it is there, or it was broken off
      return rt(kind === 'saving' ? 'noteSaving' : kind === 'saved' ? 'noteFrom' : 'noteUnsaved', { name: rest.slice(1).join(' '), size: formatBytes(Number(rest[0]) || 0) })
    case 'pasted': case 'copied': {
      const n = parseInt(name) || 0, size = name.endsWith('characters') ? rt('characters', { n }) : formatBytes(n)
      return rt(kind === 'pasted' ? 'notePasted' : 'noteCopied', { size })
    }
  }
  const [, now, monitor] = /^(open|paused|locked), monitor (\d+)$/.exec(m.note) ?? []
  if (now === 'open' && before && /^(paused|locked),/.test(before.note)) return rt('noteGoesOn')
  if (now) return now === 'open' ? rt('noteMonitor', { n: monitor }) : now === 'paused' ? rt('notePaused') : rt('noteLocked')
  return m.note
}

function joined(parts: Uint8Array[]): Uint8Array {
  if (parts.length === 1) return parts[0]
  const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  parts.reduce((at, p) => { all.set(p, at); return at + p.length }, 0)
  return all
}
