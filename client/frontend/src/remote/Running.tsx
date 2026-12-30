import { useCallback, useMemo, useState } from 'react'
import { AppWindow, Eye, Globe, Monitor, SquareTerminal } from 'lucide-react'
import { DashboardDialog } from '../components/dashboard/DashboardDialog'
import { Button } from '../components/ui/Button'
import { t } from '../i18n'
import { cn } from '../lib/cn'
import { formatSince } from '../lib/format'
import { problemOf, service, stops, type Problem, type Running } from './api'
import { dateTime, hour, kindName, ofScreen, ProblemText, SearchField, usePolling } from './parts'
import { rt } from './texts'
import { WhyDialog } from './Waiting'
import type { WatchOf } from './WatchTab'

/** All running connections of the server, of everybody. */
export function RunningPage({ active, mayEnd, askAgain, onWatch }: { active: boolean; mayEnd: boolean; askAgain: () => Promise<void>; onWatch: (tab: WatchOf) => void }) {
  const [list, setList] = useState<Running[] | null>(null)
  const [problem, setProblem] = useState<Problem | null>(null)
  const [failed, setFailed] = useState<Problem | null>(null) // of End
  const [search, setSearch] = useState('')
  const [asked, setAsked] = useState<Running | null>(null) // to end it
  const [needs, setNeeds] = useState<Running | null>(null) // somebody's yes before it is watched

  const load = useCallback(async () => {
    try {
      setList(await service.Running())
      setProblem(null)
    } catch (e) {
      const p = problemOf(e)
      if (stops.includes(p.code)) await askAgain()
      setProblem(p)
    }
  }, [askAgain])
  usePolling(active, load)

  const found = useMemo(() => {
    const text = search.trim().toLowerCase()
    return (list ?? []).filter(r => `${r.name}\n${r.through ?? ''}\n${r.username}\n${r.computer}`.toLowerCase().includes(text))
  }, [list, search])
  const close = () => setAsked(null)
  const watch = (r: Running, why?: string) => { setNeeds(null); onWatch({ session: r.id, kind: r.kind, name: r.name, through: r.through, user: r.username, computer: r.computer, why }) }
  const end = async (r: Running) => {
    close()
    setFailed(null)
    await service.End(r.id).catch(e => setFailed(problemOf(e)))
    void load()
  }

  return (
    <div className="max-w-4xl mx-auto px-6 py-5">
      {(failed ?? problem) && <div className="mb-4"><ProblemText problem={(failed ?? problem)!} />{problem && list && <p className="mt-1.5 text-xs text-muted-foreground">{rt('refreshFailed')}</p>}</div>}
      {!list ? !problem && <p role="status" className="py-12 text-center text-sm text-muted-foreground">{rt('loading')}</p>
        : !list.length ? <p className="py-12 text-center text-sm text-muted-foreground">{rt('noRunning')}</p>
        : <>
          <div className="mb-4"><SearchField label={rt('searchRunning')} value={search} onChange={setSearch} /></div>
          {found.length ? (
            <ul className={cn('rounded-lg border border-border bg-card/60 divide-y divide-border', problem && 'opacity-50')}>
              {found.map(r => <Row key={r.id} r={r} mayEnd={mayEnd} onWatch={() => r.asks ? setNeeds(r) : watch(r)} onEnd={() => setAsked(r)} />)}
            </ul>
          ) : <p className="py-8 text-center text-sm text-muted-foreground">{rt('noMatchRunning', { text: search.trim() })}</p>}
        </>}

      {needs && <WhyDialog title={rt('liveOf', { user: needs.username, name: needs.name })} needs={{ who: needs.asks }} onClose={() => setNeeds(null)} onGo={said => watch(needs, said.why)} />}
      {asked && (
        <DashboardDialog open title={rt('endOneTitle', { user: asked.username, name: asked.name })} onClose={close} footer={<>
          <Button variant="ghost" size="sm" onClick={close}>{t('common.cancel')}</Button>
          <Button variant="destructive" size="sm" onClick={() => void end(asked)}>{rt('end')}</Button>
        </>}>{rt(ofScreen(asked.kind) || asked.kind === 'watch' ? 'endOneScreenText' : 'endOneText', { user: asked.username })}</DashboardDialog>
      )}
    </div>
  )
}

function Row({ r, mayEnd, onWatch, onEnd }: { r: Running; mayEnd: boolean; onWatch: () => void; onEnd: () => void }) {
  const live = r.kind === 'watch', Icon = live ? Eye : r.kind === 'web' ? Globe : r.kind === 'desktop' ? AppWindow : ofScreen(r.kind) ? Monitor : SquareTerminal
  return (
    <li className="grid grid-cols-[auto_minmax(0,3fr)_minmax(0,3fr)_11rem] gap-4 items-center px-4 py-3">
      <span className={cn('w-8 h-8 rounded-lg flex items-center justify-center border', live ? 'bg-primary/10 border-primary/30 text-primary' : 'bg-success/10 border-success/30 text-success')}><Icon className="w-4 h-4" /></span>
      <div className="min-w-0">
        <p className="text-sm truncate" title={r.name}><span className="font-semibold">{r.name}</span>{r.through && <span className="text-xs text-muted-foreground"> · {rt('through', { name: r.through })}</span>}</p>
        <p className="mt-0.5 text-[11px] text-muted-foreground truncate" title={dateTime(r.since)}>
          {kindName(r.kind)} · {rt('since', { time: hour(r.since), long: formatSince(r.since) })}
        </p>
      </div>
      <div className="min-w-0 text-xs">
        <p className="truncate" title={`${r.username} · ${r.computer}`}><span className="font-medium">{r.username}</span> <span className="text-muted-foreground">· {r.computer}{r.mine && ` · ${rt('mine')}`}</span></p>
        {r.watchers.length > 0 && <p className="mt-0.5 flex items-center gap-1 text-[11px] text-primary min-w-0" title={r.watchers.join(', ')}><Eye className="w-3 h-3 shrink-0" /><span className="truncate">{rt('watchers', { names: r.watchers.join(', ') })}</span></p>}
        {r.gap && <p className="mt-0.5 text-[11px] text-warning">{rt('gapNow')}</p>}
      </div>
      <div className="flex items-center gap-2 justify-end">
        {r.watch && !r.mine && <Button variant="outline" size="sm" onClick={onWatch} aria-label={`${rt('watch')}: ${r.name}, ${r.username}`}><Eye className="w-3.5 h-3.5" />{rt('watch')}</Button>}
        {mayEnd && <Button variant="ghost" size="sm" onClick={onEnd} aria-label={`${rt('endOne')}: ${r.name}, ${r.username}`}>{rt('endOne')}</Button>}
      </div>
    </li>
  )
}
