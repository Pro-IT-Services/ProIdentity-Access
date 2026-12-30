import { useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import { AppWindow, CirclePlay, FileWarning, Globe, Loader2, Monitor, Play } from 'lucide-react'
import { DashboardDialog } from '../components/dashboard/DashboardDialog'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { t } from '../i18n'
import { cn } from '../lib/cn'
import { problemOf, service, type Problem, type Recording, type Recordings } from './api'
import { dateTime, inApp, kindName, length, Mine, Notice, ofScreen, OnlyKey, onlyPhone, ProblemText, SearchField, TouchNow, usePolling } from './parts'
import type { PlayerOf } from './PlayerTab'
import { rt } from './texts'

const LIST_EVERY_MS = 30_000

/** Only for people who see recordings. */
export function RecordingsPage({ active, onOpen }: { active: boolean; onOpen: (tab: PlayerOf) => void }) {
  const [got, setGot] = useState<Recordings | null>(null)
  const [problem, setProblem] = useState<Problem | null>(null)
  const [search, setSearch] = useState('')
  const [day, setDay] = useState('') // 2026-12-26
  const [asked, setAsked] = useState<Recording | null>(null)

  const load = useCallback(async () => {
    try {
      setGot(await service.Recordings())
      setProblem(null)
    } catch (e) {
      setProblem(problemOf(e))
    }
  }, [])
  usePolling(active, load, LIST_EVERY_MS)

  const found = useMemo(() => {
    const text = search.trim().toLowerCase()
    const from = day ? new Date(`${day}T00:00`).getTime() / 1000 : 0
    const next = day ? new Date(new Date(`${day}T00:00`).setDate(new Date(`${day}T00:00`).getDate() + 1)).getTime() / 1000 : Infinity
    return (got?.recordings ?? []).filter(r => r.began < next && Math.max(r.until, r.began) >= from && `${r.name}\n${r.through ?? ''}\n${r.username}\n${r.computer}`.toLowerCase().includes(text))
  }, [got, search, day])
  const missing = got?.recordings.filter(r => r.state === 'missing') ?? []
  const seen = found.filter(r => !r.nothing), attempts = found.filter(r => r.nothing)
  const noList = got?.lists.filter(l => !l.made) ?? [], lists = got?.lists.filter(l => l.made) ?? [], old = lists.filter(l => l.old)

  return (
    <div className="max-w-4xl mx-auto px-6 py-5">
      <div className="flex flex-wrap items-center gap-3 mb-4">
        <div className="w-72"><SearchField label={rt('searchRecordings')} value={search} onChange={setSearch} /></div>
        <div className="w-36"><Input type="date" aria-label={rt('day')} title={rt('day')} value={day} onChange={e => setDay(e.target.value)} /></div>
        {day && <Button variant="ghost" size="sm" onClick={() => setDay('')}>{rt('anyDay')}</Button>}
      </div>
      {problem && <div className="mb-4"><ProblemText problem={problem} />{got && <p className="mt-1.5 text-xs text-muted-foreground">{rt('refreshFailed')}</p>}</div>}
      {missing.length > 0 && <div className="mb-4"><Notice><p>{rt('missingSome', { list: missing.slice(0, 5).map(r => `${r.name}, ${dateTime(r.began)}`).join(' · ') + (missing.length > 5 ? ' …' : '') })}</p></Notice></div>}
      {!!got?.doubtful.length && <div className="mb-4"><Notice><p>{rt('doubtful', { names: got.doubtful.join(', ') })}</p></Notice></div>}
      {noList.length > 0 && <div className="mb-4"><Notice><p>{rt('noList', { names: noList.map(l => l.name).join(', ') })}</p></Notice></div>}
      {old.length > 0 && (
        <div className="mb-4"><Notice>
          <details>
            <summary className="cursor-pointer">{rt('oldLists', { n: old.length })}</summary>
            <ul className="mt-1.5">{old.map(l => <li key={l.name}>{l.name}: {dateTime(l.made)}</li>)}</ul>
          </details>
        </Notice></div>
      )}
      {!got ? !problem && <p role="status" className="py-12 text-center text-sm text-muted-foreground">{rt('loading')}</p>
        : !got.recordings.length ? <p className="py-12 text-center text-sm text-muted-foreground">{rt('noRecordings')}</p>
        : !found.length ? <p className="py-8 text-center text-sm text-muted-foreground">{rt('noMatchRecordings')}</p>
        : <>
            {seen.length > 0 && <Rows list={seen} dim={!!problem} onPlay={setAsked} />}
            {attempts.length > 0 && (
              <details className="mt-3 text-xs text-muted-foreground">
                <summary className="w-fit cursor-pointer hover:text-foreground">{rt('attempts', { n: attempts.length })}</summary>
                <p className="mt-1.5 mb-3">{rt('attemptsText')}</p>
                <Rows list={attempts} dim={!!problem} onPlay={setAsked} />
              </details>
            )}
          </>}
      {lists.length > 0 && (
        <div className="mt-4 text-xs text-muted-foreground">
          <p>{rt('lists')}</p>
          <ul className="mt-1.5 max-h-28 overflow-y-auto flex flex-wrap gap-x-4 gap-y-1">
            {lists.map(l => <li key={l.name}><span className="text-foreground">{l.name}</span>: {dateTime(l.made)}</li>)}
          </ul>
        </div>
      )}

      {asked && <OpenDialog r={asked} onClose={() => setAsked(null)} onOpen={tab => { setAsked(null); onOpen(tab) }} />}
    </div>
  )
}

function Rows({ list, dim, onPlay }: { list: Recording[]; dim: boolean; onPlay: (r: Recording) => void }) {
  return <ul className={cn('rounded-lg border border-border bg-card/60 divide-y divide-border', dim && 'opacity-50')}>{list.map(r => <Row key={r.id} r={r} onPlay={() => onPlay(r)} />)}</ul>
}

/** Why there was nothing to see, in a few words. The device has signed it, and with "app:" before it only that the app says so. */
const NOTHING: Record<string, 'nothingLogin' | 'nothingLate' | 'nothingNo' | 'nothingNobody'> = {
  login: 'nothingLogin', 'login-kind': 'nothingLogin', account: 'nothingLogin', password: 'nothingLogin', restricted: 'nothingLogin', 'no-right': 'nothingLogin',
  'not-opened': 'nothingLate', time: 'nothingLate', refused: 'nothingNo', 'no-answer': 'nothingNobody', nobody: 'nothingNobody',
}
function nothing(signed: string) {
  const code = signed.replace(/^app:/, ''), why = rt(NOTHING[code] ?? (['closed', 'ended', 'withdrawn', 'shut-down'].includes(code) ? 'nothingEnded' : 'nothingOther'))
  return code === signed ? why : rt('nothingSaid', { why })
}

function Row({ r, onPlay }: { r: Recording; onPlay: () => void }) {
  const missing = r.state === 'missing' || r.state === 'cleared', Icon = missing ? FileWarning : r.kind === 'web' ? Globe : r.kind === 'desktop' ? AppWindow : ofScreen(r.kind) ? Monitor : CirclePlay
  return (
    <li className="grid grid-cols-[auto_minmax(0,3fr)_minmax(0,2fr)_6rem] gap-4 items-center px-4 py-3">
      <span className={cn('w-8 h-8 rounded-lg flex items-center justify-center border', missing ? 'bg-destructive/10 border-destructive/30 text-destructive' : 'bg-secondary/40 border-border text-muted-foreground')} title={missing ? undefined : kindName(r.kind)}><Icon className="w-4 h-4" /></span>
      <div className="min-w-0">
        <p className="text-sm truncate" title={r.name}><span className="font-semibold">{r.name}</span>{r.through && <span className="text-xs text-muted-foreground"> · {rt('through', { name: r.through })}</span>}</p>
        <p className="mt-0.5 text-[11px] text-muted-foreground truncate">{missing ? rt(r.state === 'cleared' ? 'clearedText' : 'missingText') : `${r.username} · ${r.computer}`}</p>
        {inApp(r) && <p className="mt-0.5 text-[11px] text-muted-foreground truncate">{rt('recordedInApp')}</p>}
        {!r.ok && <p className="mt-0.5 text-[11px] text-destructive truncate">{rt('notConfirmed')}</p>}
      </div>
      <div className="min-w-0 text-xs">
        <p className="truncate tabular-nums">{dateTime(r.began)} <span className="text-muted-foreground">· {length((r.until - r.began) * 1000)}</span></p>
        {r.nothing && <p className="mt-0.5 text-[11px] text-muted-foreground">{nothing(r.nothing)}</p>}
        {r.state !== 'complete' && (
          <p className={cn('mt-0.5 text-[11px]', missing ? 'text-destructive font-medium' : r.state === 'runs' ? 'text-success' : 'text-warning')}>
            {missing ? rt(r.state === 'cleared' ? 'stateCleared' : 'stateMissing') : r.state === 'runs' ? rt('stateRuns') : rt('stateIncomplete')}
          </p>
        )}
      </div>
      {missing ? <span /> : (
        <Button variant="outline" size="sm" className="justify-self-end" disabled={!r.ok} onClick={onPlay} aria-label={`${rt('play')}: ${r.name}, ${dateTime(r.began)}`}><Play className="w-3.5 h-3.5" />{rt('play')}</Button>
      )}
    </li>
  )
}

/** Before a recording: why. The touch approves exactly this reason and opens the recording. */
function OpenDialog({ r, onClose, onOpen }: { r: Recording; onClose: () => void; onOpen: (tab: PlayerOf) => void }) {
  const [reason, setReason] = useState('')
  const [loading, setLoading] = useState(false)
  const [problem, setProblem] = useState<Problem | null>(null)
  const closed = useRef(false) // while it loads. What comes then is dropped
  useEffect(() => { closed.current = false; return () => { closed.current = true } }, [])

  const without = onlyPhone(useContext(Mine)), ready = reason.trim().length >= 3 && !loading && !without
  const open = async () => {
    if (!ready) return
    setLoading(true)
    setProblem(null)
    try {
      const opened = await service.Open(r.id, reason)
      if (closed.current) void service.ClosePlayer(opened.id)
      else onOpen({ opened, name: r.name })
    } catch (e) {
      setProblem(problemOf(e))
      setLoading(false)
    }
  }
  const cancel = () => { if (loading) void service.CancelKey(); onClose() }
  return (
    <DashboardDialog open title={rt('reasonTitle', { name: r.name })} onClose={cancel} footer={<>
      <Button variant="ghost" size="sm" onClick={cancel}>{t('common.cancel')}</Button>
      {!without && <Button size="sm" disabled={!ready} onClick={() => void open()}>{loading && <Loader2 className="w-3.5 h-3.5 animate-spin" />}{loading ? rt('opening') : rt('openIt')}</Button>}
    </>}>
      <form onSubmit={e => { e.preventDefault(); void open() }}>
        <p>{r.username} · {r.computer} · {dateTime(r.began)}</p>
        <label className="block mt-4 text-foreground">{rt('reasonText')}
          <Input autoFocus autoComplete="off" maxLength={200} aria-label={rt('reason')} className="mt-1.5" value={reason} disabled={loading} onChange={e => setReason(e.target.value)} />
        </label>
        {!loading && <OnlyKey why={rt('onlyKeyRecording')} />}
        {loading ? <div className="mt-4"><TouchNow /></div> : problem && <div className="mt-3"><ProblemText problem={problem} /></div>}
      </form>
    </DashboardDialog>
  )
}
