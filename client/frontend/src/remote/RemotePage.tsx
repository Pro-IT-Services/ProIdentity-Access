import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Activity, AppWindow, Bell, CirclePlay, Eye, Globe, History, Hourglass, KeyRound, Lock, Monitor, Moon, Package, Pencil, Plus, Router, Server, ScanLine, ShieldAlert, ShieldCheck, SquareTerminal, Sun, Users, Waypoints, X } from 'lucide-react'
import { DashboardDialog } from '../components/dashboard/DashboardDialog'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { StatusDot } from '../components/ui/StatusDot'
import { t } from '../i18n'
import { cn } from '../lib/cn'
import { formatHandshake } from '../lib/format'
import { openWiki } from '../lib/wiki'
import { AcceptDevice, ChangeDevice, NewLine } from './AddDevice'
import { ArrivedList } from './Arrived'
import { lonely, needsOf, problemOf, service, stops, type Access, type Device, type Devices as List, type Problem, type Scanner, type State, type WaitingDevice } from './api'
import { Asked, type KeyAsks } from './CodeNow'
import { FileHere, FirstComputer, JoinComputer } from './Codes'
import { InstallPage } from './Install'
import { KeysPage } from './Keys'
import { OwnDialog } from './Own'
import { PermitDialog, PermitNotice } from './Permit'
import { AskPermit, clockDate, Code, dateTime, IconButton, keepFocus, KeyPrompt, Mine, Notice, ProblemText, SearchField, usePolling, useWay, wants, Way, where } from './parts'
import { PlayerTab, type PlayerOf } from './PlayerTab'
import { RecordingsPage } from './Recordings'
import { RightsPage } from './Rights'
import { RunningPage } from './Running'
import { ScreenTab, type ScreenOf } from './ScreenTab'
import { SetupPage } from './Setup'
import { LookDialog, TargetDialog } from './Target'
import { ClipboardGetText } from '../../wailsjs/runtime/runtime'
import { TerminalTab, type TerminalOf, usedUsers } from './TerminalTab'
import { rt, scanWhy } from './texts'
import { AskAccess, asksOthers, ForOthers, newsOf, saidIt, waitingFor, WaitingPage, WhyDialog, type Said } from './Waiting'
import { WatchTab, type WatchOf } from './WatchTab'
import { WebTab, type WebOf } from './WebTab'
import { WhoMay } from './Who'
import './remote.css'

const LIGHT_KEY = 'proidentity:remoteLight'

type Content = { terminal: TerminalOf } | { screen: ScreenOf } | { web: WebOf } | { watch: WatchOf } | { player: PlayerOf }
type Tab = { key: number; name: string } & Content
type Page = 'devices' | 'waiting' | 'running' | 'recordings' | 'keys' | 'rights' | 'install'
/** So often the app asks while nobody looks at this page: a colleague may wait for a yes. */
const HIDDEN_EVERY_MS = 60_000

/** busy: something is open in which somebody works, or it has ended and can still be read. registered: this person has something that counts. */
export interface Holds { busy: boolean; registered: boolean }

/** The whole of remote management in the app. release.ps1 looks for the mark in data-page. */
export function RemotePage({ state, askAgain, visible, onNews, onHolds, onClose }: {
  state: State; askAgain: () => Promise<void>; visible: boolean; onNews: (n: number) => void; onHolds: (holds: Holds) => void; onClose: () => void
}) {
  const [light, setLight] = useState(() => { try { return localStorage.getItem(LIGHT_KEY) === '1' } catch { return false } })
  const [tabs, setTabs] = useState<Tab[]>([])
  const [now, setNow] = useState<Record<number, { running: boolean; watched: boolean }>>({})
  const [shown, setShown] = useState<Page | number>('devices') // or the key of a tab
  const [closing, setClosing] = useState<Tab | null>(null)
  const [access, setAccess] = useState<Access | null>(null)
  const [problem, setProblem] = useState<Problem | null>(null)
  const first = useRef(true)
  const [permit, setPermit] = useState(false) // somebody asks for one
  const [permits, setPermits] = useState(0)
  const ask = useMemo(() => state.permit ? { ask: () => setPermit(true), got: permits } : null, [!state.permit, permits])
  const [look, setLook] = useState('') // the device that somebody wants to have looked at again
  const [login, setLogin] = useState<TerminalOf | null>(null) // one that was refused, and is tried again
  const [asks, setAsks] = useState<KeyAsks | null>(null)
  const [code, setCode] = useState(wants() === 'code') // of two ways, with the code from the phone
  const me = access?.people.find(p => p.me)?.username ?? ''
  const mine = useMemo(() => ({ key: !!access?.keys.length || !!access?.code, phone: !!access?.phone, code: !!access?.code && (!access.keys.length || code), name: me }), [!access?.keys.length, access?.phone, access?.code, code, me])
  useEffect(() => { void service.UseCode(wants() === 'code') }, [])
  useEffect(() => { setCode(wants() === 'code') }, [shown, access])

  const load = useCallback(async () => {
    try {
      const now = await service.Access()
      setAccess(now)
      setProblem(null)
      if (first.current && !now.registered) setShown('keys') // nothing else works before that
      else if (first.current && !now.manage && newsOf(now).connections.length) setShown('waiting') // perhaps all that this person has here, and it doesn't wait for long
      first.current = false
    } catch (e) {
      const p = problemOf(e)
      if (stops.includes(p.code)) await askAgain() // shows another page then, or none
      setProblem(p)
    }
  }, [askAgain])
  usePolling(state.show === 'ready', load, visible ? undefined : HIDDEN_EVERY_MS)
  useEffect(() => { if (access?.manage && !state.permit) void askAgain() }, [access?.manage]) // now this person may put a permit there
  const waits = waitingFor(access), news = newsOf(access)
  useEffect(() => { onNews(waits) }, [waits])
  const hasWaiting = !!access?.manage || !!access?.agrees || news.changes.length + news.connections.length + news.limited.length + news.alerts.length > 0
  useEffect(() => { // a right may go while its page is open
    if (access && (shown === 'recordings' && !access.recordings || (shown === 'rights' || shown === 'install') && !access.manage || shown === 'waiting' && !hasWaiting)) setShown('devices')
  }, [access, shown])

  // The last right has ended (state.none): only what is open stays, without any list, and with the last of it the page closes.
  const busy = tabs.some(works), registered = access?.registered ?? true
  useEffect(() => { onHolds({ busy, registered }); if (state.none && !busy) void askAgain() }, [busy, registered])
  useEffect(() => { if (state.none && busy && typeof shown !== 'number') setShown(tabs.filter(works).at(-1)!.key) }, [state.none, busy, shown])

  // A file or a link that somebody lets go beside a place for it: the browser would open it instead of the app.
  useEffect(() => {
    const nowhere = (e: DragEvent) => {
      if (!e.dataTransfer || !e.dataTransfer.types.includes('Files') && (e.target as Element).matches('input, textarea')) return // a text into a field
      e.preventDefault()
      e.dataTransfer.dropEffect = 'none'
    }
    addEventListener('dragover', nowhere)
    addEventListener('drop', nowhere)
    return () => { removeEventListener('dragover', nowhere); removeEventListener('drop', nowhere) }
  }, [])

  const switchLight = () => setLight(l => {
    try { localStorage.setItem(LIGHT_KEY, l ? '0' : '1') } catch { /* only for this time then */ }
    return !l
  })
  const open = (name: string, content: Content) => {
    const key = Date.now()
    setTabs(all => [...all, { name, ...content, key }])
    setShown(key)
  }
  const close = (tab: Tab) => {
    setClosing(null)
    setTabs(all => all.filter(x => x.key !== tab.key))
    if (shown === tab.key) setShown(works(tab) ? 'devices' : 'watch' in tab ? 'running' : 'recordings')
  }
  // A terminal takes something with it that runs, and for a screen somebody has to be asked again.
  const askToClose = (tab: Tab) => works(tab) && now[tab.key]?.running ? setClosing(tab) : close(tab)
  const pages: [Page, React.ElementType, string, number?][] = []
  if (state.show === 'ready' && !state.none) {
    pages.push(['devices', Server, rt('devices')])
    if (hasWaiting) pages.push(['waiting', Bell, rt('waitingPage'), waits])
    if (state.running) pages.push(['running', Activity, rt('runningPage')])
    if (access?.recordings) pages.push(['recordings', History, rt('recordings')])
    pages.push(['keys', KeyRound, rt('keysPage')])
    if (access?.manage) pages.push(['rights', Users, rt('rightsPage')])
    if (access?.manage && !lonely(access)) pages.push(['install', Package, rt('installPage')])
  }

  return (
    <Mine.Provider value={mine}><AskPermit.Provider value={ask}><Asked.Provider value={asks}><div data-page="proidentity-remote-pages" className={cn('relative flex-1 min-w-0 flex-col bg-background text-foreground', light && 'remote-light', visible ? 'flex' : 'hidden')}>
      <div className="flex items-center gap-2 px-4 h-12 border-b border-border shrink-0">
        <div role="tablist" aria-label={rt('title')} className="flex items-center gap-1 min-w-0">
          {pages.map(([page, Icon, label, news]) => (
            <TabButton key={page} active={shown === page} onClick={() => setShown(page)} title={label}>
              <Icon className={cn('w-3.5 h-3.5', !tabs.length && 'min-[900px]:max-[1040px]:hidden') /* seven names are wider than the window as it opens */} />{(!tabs.length || shown === page) && <span className={cn(shown !== page && 'max-[900px]:hidden')}>{label}</span> /* the open tabs need the room */}
              {!!news && <span className="min-w-4 h-4 px-1 rounded-full bg-primary text-primary-foreground text-[10px] leading-4 text-center">{news}</span>}
            </TabButton>
          ))}
          <div role="presentation" className="flex items-center gap-1 min-w-0 overflow-x-auto py-1">
            {tabs.map(tab => (
              <TabButton key={tab.key} active={shown === tab.key} onClick={() => setShown(tab.key)} onClose={() => askToClose(tab)} closeLabel={rt('closeTab', { name: tab.name })}>
                {works(tab) ? <StatusDot status={now[tab.key]?.running ? 'connected' : 'disconnected'} />
                  : 'watch' in tab ? <Eye className="w-3.5 h-3.5" /> : <CirclePlay className="w-3.5 h-3.5" />}
                <span className="max-w-[10rem] truncate">{tab.name}</span>
                {now[tab.key]?.watched && <Eye className="w-3.5 h-3.5 text-warning" />}
              </TabButton>
            ))}
          </div>
        </div>
        <div className="ml-auto flex items-center gap-1 shrink-0">
          <IconButton icon={light ? Moon : Sun} label={light ? rt('dark') : rt('light')} onClick={switchLight} />
          <IconButton icon={X} label={rt('close')} onClick={onClose} />
        </div>
      </div>

      <div className={cn('flex-1 min-h-0 overflow-y-auto', typeof shown === 'number' && 'hidden')}>
        {state.none ? null
          : state.show === 'compare' ? <CompareServer state={state} onCompared={() => void askAgain()} />
          : state.show === 'changed' ? <ServerChanged />
          : state.show === 'setup' || state.show === 'confirm' ? <SetupPage state={state} visible={visible} askAgain={askAgain} />
          : <>
            {problem && shown !== 'devices' && shown !== 'running' && shown !== 'recordings' && shown !== 'install' && <div className="max-w-3xl mx-auto px-6 pt-5"><ProblemText problem={problem} /></div>}
            <div className={cn(shown !== 'devices' && 'hidden')}>
              {state.file_here && access?.registered && <div className="max-w-4xl mx-auto px-6 pt-5 -mb-2"><FileHere onDone={() => void askAgain()} /></div>}
              {state.permit && state.permit.state !== 'good' && <div className="max-w-4xl mx-auto px-6 pt-5 -mb-4"><PermitNotice state={state} askAgain={askAgain} /></div>}
              <Devices active={visible && shown === 'devices'} access={access} own={!!state.own} askAgain={askAgain} onOpen={terminal => open(terminal.name, { terminal })}
                onScreen={screen => open(screen.name, { screen })} onWeb={web => open(web.name, { web })} look={look} onLooked={() => setLook('')} login={login} onLogin={() => setLogin(null)} onKeys={() => setShown('keys')} onRights={() => setShown('rights')} onAsked={load} />
              <p className="max-w-4xl mx-auto px-6 pb-6 text-xs text-muted-foreground">
                <span className="mr-2 rounded-full border border-warning/40 px-2 py-px text-[10px] font-medium text-warning">{rt('beta')}</span>
                {rt('betaText')} <button type="button" className="text-primary hover:underline cursor-pointer" onClick={openWiki}>{rt('guide')}</button>
              </p>
            </div>
            <div className={cn(shown !== 'running' && 'hidden')}>
              <RunningPage active={visible && shown === 'running'} mayEnd={!!state.end} askAgain={askAgain} onWatch={watch => open(watch.name, { watch })} />
            </div>
            <div className={cn(shown !== 'recordings' && 'hidden')}>
              {access?.recordings && <RecordingsPage active={visible && shown === 'recordings'} onOpen={player => open(player.name, { player })} />}
            </div>
            <div className={cn(shown !== 'keys' && 'hidden') /* a phone may just be asked */}>{access && <KeysPage access={access} load={load} state={state} askAgain={askAgain} />}</div>
            {shown === 'waiting' && access && hasWaiting && <WaitingPage access={access} load={load} />}
            {shown === 'rights' && access?.manage && <RightsPage access={access} load={load} />}
            {shown === 'install' && access?.manage && <InstallPage active={visible} access={access} />}
          </>}
      </div>
      {tabs.map(tab => {
        const common = { visible: shown === tab.key, light, onChange: (x: { running: boolean; watched: boolean }) => setNow(all => ({ ...all, [tab.key]: x })) }
        const again = (id: string) => access?.manage ? () => { close(tab); setLook(id); setShown('devices') } : undefined
        return 'terminal' in tab ? <TerminalTab key={tab.key} tab={tab.terminal} active={visible && shown === tab.key && !closing} onLook={again(tab.terminal.device)} onLogin={() => { close(tab); setLogin(tab.terminal); setShown('devices') }} {...common} />
          : 'web' in tab ? <WebTab key={tab.key} tab={tab.web} onLook={again(tab.web.device)} {...common} />
          : 'screen' in tab ? <ScreenTab key={tab.key} tab={tab.screen} onLook={again(tab.screen.device)} shown={visible && shown === tab.key} active={visible && shown === tab.key && !closing} visible={common.visible} onChange={common.onChange} />
          : 'watch' in tab ? <WatchTab key={tab.key} tab={tab.watch} {...common} />
          : <PlayerTab key={tab.key} tab={tab.player} {...common} />
      })}

      <DashboardDialog
        open={!!closing} title={rt(closing && !('terminal' in closing) ? 'endOneOwn' : 'endTitle', { name: closing?.name ?? '' })} onClose={() => setClosing(null)}
        footer={<>
          <Button variant="ghost" size="sm" onClick={() => setClosing(null)}>{t('common.cancel')}</Button>
          <Button variant="destructive" size="sm" onClick={() => closing && close(closing)}>{rt('end')}</Button>
        </>}
      >{closing && 'screen' in closing ? closing.screen.desktop ? rt('endDesktopText') : closing.screen.control && rt('endScreenText') : closing && 'web' in closing ? !closing.web.vnc && rt('endWebText') : rt('endText')}</DashboardDialog>
      <KeyPrompt asks={asks} setAsks={setAsks} />
      {permit && state.permit && <PermitDialog state={state} permit={state.permit} onClose={got => { setPermit(false); if (got) setPermits(n => n + 1); void askAgain() }} />}
    </div></Asked.Provider></AskPermit.Provider></Mine.Provider>
  )
}

/** A tab in which somebody works, and doesn't only look at something. */
const works = (tab: Tab) => 'terminal' in tab || 'screen' in tab || 'web' in tab

function TabButton({ active, title, onClick, onClose, closeLabel, children }: {
  active: boolean; title?: string; onClick: () => void; onClose?: () => void; closeLabel?: string; children: React.ReactNode
}) {
  const place = useRef<HTMLDivElement>(null) // with many tabs it may be out of sight
  useEffect(() => { if (active) place.current?.scrollIntoView({ block: 'nearest', inline: 'nearest' }) }, [active])
  return (
    <div ref={place} className={cn('flex items-center rounded-md shrink-0 transition-colors', active ? 'bg-primary/10 text-primary' : 'text-muted-foreground hover:text-foreground hover:bg-secondary')}>
      <button type="button" role="tab" aria-selected={active} title={title} aria-label={title} onClick={onClick} onMouseDown={keepFocus}
        className={cn('flex items-center gap-1.5 h-8 pl-3 text-[13px] font-medium whitespace-nowrap cursor-pointer', onClose ? 'pr-1' : 'pr-3')}>
        {children}
      </button>
      {onClose && (
        <button type="button" aria-label={closeLabel} title={closeLabel} onClick={onClose}
          className="p-1 mr-1 rounded hover:bg-foreground/10 cursor-pointer"><X className="w-3 h-3" /></button>
      )}
    </div>
  )
}

function CompareServer({ state, onCompared }: { state: State; onCompared: () => void }) {
  const [problem, setProblem] = useState<Problem | null>(null)
  const [mine, setMine] = useState(false)
  if (mine) return (
    <div className="max-w-lg mx-auto px-6 py-10 text-sm text-muted-foreground">
      <h1 className="mb-2 text-base font-semibold text-foreground">{rt('joinTitle')}</h1>
      <JoinComputer onDone={onCompared} onRecover={() => void service.ServerCompared(state.code).then(onCompared, e => setProblem(problemOf(e)))} />
      {problem && <div className="mt-4"><ProblemText problem={problem} /></div>}
      <button type="button" className="mt-5 text-xs text-primary hover:underline cursor-pointer" onClick={() => setMine(false)}>{rt('joinNot')}</button>
    </div>
  )
  return (
    <div className="max-w-lg mx-auto px-6 py-10">
      <h1 className="text-base font-semibold">{rt('serverTitle')}</h1>
      <div className="mt-2 text-sm text-muted-foreground">
        <p>{rt('serverText', { server: state.server })}</p>
        <Code code={state.code} />
        <p className="mt-3 text-xs">{rt('codeWarning')}</p>
      </div>
      {problem && <div className="mt-4"><ProblemText problem={problem} /></div>}
      <div className="mt-5 flex items-center justify-between gap-4">
        <button type="button" className="text-left text-xs text-primary hover:underline cursor-pointer" onClick={() => setMine(true)}>{rt('joinMine')}</button>
        <Button size="sm" onClick={() => service.ServerCompared(state.code).then(onCompared, e => setProblem(problemOf(e)))}>{rt('same')}</Button>
      </div>
    </div>
  )
}

/** No way leads on from here, on purpose. */
function ServerChanged() {
  return (
    <div className="max-w-lg mx-auto px-6 py-12 text-center">
      <ShieldAlert className="w-8 h-8 mx-auto text-destructive" />
      <h1 className="mt-4 text-base font-semibold">{rt('serverChangedTitle')}</h1>
      <p className="mt-2 text-sm text-muted-foreground">{rt('serverChangedText')}</p>
    </div>
  )
}

/** What somebody can open there. */
type Opens = 'terminal' | 'screen' | 'desktop' | 'web' | 'vnc'

function Devices({ active, access, own, askAgain, onOpen, onScreen, onWeb, onKeys, onRights, onAsked, look, onLooked, login, onLogin }: {
  active: boolean; access: Access | null; own: boolean; askAgain: () => Promise<void>; onOpen: (tab: TerminalOf) => void; onScreen: (tab: ScreenOf) => void; onWeb: (tab: WebOf) => void; onKeys: () => void; onRights: () => void; onAsked: () => Promise<void>; look: string; onLooked: () => void; login: TerminalOf | null; onLogin: () => void
}) {
  const [list, setList] = useState<List | null>(null)
  const [scanners, setScanners] = useState<Scanner[]>([]) // how they are, for whoever manages access
  const asksThem = useRef(false)
  asksThem.current = !!access?.manage
  const [problem, setProblem] = useState<Problem | null>(null)
  const [search, setSearch] = useState('')
  const [dialog, setDialog] = useState<{ open: Device; user?: string } | { why: Device; what: Opens } | { who: string } | { ask: Device; from: List } | { look: Device } | { change: Device; from: List } | { accept: WaitingDevice; from: List } | { through: Device; from: List } | { line: List } | 'own' | null>(null)

  const load = useCallback(async () => {
    try {
      const now = await service.Devices()
      setList(now)
      setProblem(null)
      if (asksThem.current && now.devices.some(d => d.scanner)) setScanners(await service.Scanners().catch(() => []))
    } catch (e) {
      const p = problemOf(e)
      if (stops.includes(p.code)) await askAgain()
      setProblem(p)
    }
  }, [askAgain])
  usePolling(active, load)
  const done = () => { setDialog(null); void load(); void onAsked() }

  const found = useMemo(() => {
    const text = search.trim().toLowerCase()
    return (list?.devices ?? []).filter(d => `${d.name}\n${d.group}\n${d.target ? `${d.target.address}\n${d.target.at}\n${d.target.through}` : `${d.computer}\n${d.system}`}`.toLowerCase().includes(text))
  }, [list, search])
  const manage = !!access?.manage, waiting = list?.waiting ?? [], alone = manage && (!access || lonely(access))
  const arrived = list?.arrived ?? []
  const asked = newsOf(access).limited.filter(w => w.mine)
  const come = newsOf(access).changes.flatMap(c => c.facts.filter(f => f.what === 'device' && f.more && !f.was)).map(f => f.name).join(', ')
  const go = (d: Device, what: Opens, said?: Said) => {
    const { why = '', files } = said ?? {}
    if (!said && asksOthers(needsThere(d, what))) setDialog({ why: d, what })
    else {
      setDialog(null)
      if (what === 'screen') onScreen({ device: d.id, name: d.name, control: d.screen && !d.code, code: d.code, why, files })
      else if (what === 'desktop') onScreen({ device: d.id, name: d.name, control: true, desktop: true, through: d.target?.through, why, files })
      else onWeb({ device: d.id, name: d.name, through: d.target?.through ?? '', vnc: what === 'vnc', why })
    }
  }
  const rows = (devices: Device[]) => (
    <ul className={cn('grid grid-cols-[auto_minmax(0,3fr)_minmax(0,2fr)_auto] gap-x-4 rounded-lg border border-border bg-card/60 divide-y divide-border', problem && 'opacity-50')}>
      {devices.map(d => <Row key={d.id} device={d} scanner={scanners.find(s => s.id === d.id)} manage={manage && !!list} people={access?.confirm ?? 0} asked={asked.some(w => w.device === d.id)} nobodyOutside={list?.nobody_outside} onGo={what => what === 'terminal' ? setDialog({ open: d }) : go(d, what)} alone={alone} onAsk={() => setDialog({ ask: d, from: list! })} onLook={() => setDialog({ look: d })}
        onReach={() => setDialog({ through: d, from: list! })} onChange={() => setDialog({ change: d, from: list! })} />)}
    </ul>
  )
  const whose = dialog && dialog !== 'own' && 'who' in dialog ? list?.devices.find(d => d.id === dialog.who) : undefined
  // Somebody runs the line while it is still shown: then the next question comes by itself.
  const before = useRef<string[]>([])
  const addNew = () => { before.current = waiting.map(w => w.code); if (list) setDialog({ line: list }) }
  useEffect(() => { // after a refusal, for whoever may confirm what is there now
    const d = look && list?.devices.find(d => d.id === look)
    if (d && list) { setDialog({ change: d, from: list }); onLooked() }
  }, [look, list])
  useEffect(() => {
    const d = login && list?.devices.find(d => d.id === login.device)
    if (d) { setDialog({ open: d, user: login.user }); onLogin() }
  }, [login, list])
  useEffect(() => {
    const now = dialog && dialog !== 'own' && 'line' in dialog && waiting.find(w => !before.current.includes(w.code))
    if (now && list) setDialog({ accept: now, from: list })
  }, [dialog, list])

  return (
    <div className="max-w-4xl mx-auto px-6 py-5">
      {problem && <div className="mb-4"><ProblemText problem={problem} /><p className="mt-1.5 text-xs text-muted-foreground">{[list && rt('refreshFailed'), ['server', 'relay', 'relay-blocked'].includes(problem.code) && rt('keepsTrying')].filter(Boolean).join(' ')}</p></div>}
      {!list ? (
        !problem && <p role="status" className="py-12 text-center text-sm text-muted-foreground">{rt('loading')}</p>
      ) : <>
        {(list.devices.length > 0 || waiting.length + arrived.length > 0) && (
          <div className="mb-4 flex items-center gap-3">
            {list.devices.length > 0 && <SearchField label={rt('search')} value={search} onChange={setSearch} />}
            {manage && !alone && <Button size="sm" variant={list.devices.length || waiting.length ? 'outline' : 'primary'} className="ml-auto" onClick={addNew}><Plus className="w-3.5 h-3.5" />{rt('addDevice')}</Button>}
          </div>
        )}
        {own && <div className="mb-4 flex items-center gap-4 rounded-lg border border-border bg-card/60 px-4 py-2.5 text-sm"><p className="min-w-0 flex-1 text-muted-foreground">{rt('ownHint')}</p><Button size="sm" variant="outline" onClick={() => setDialog('own')}>{rt('ownTitle')}</Button></div>}
        {manage && <OutsideNotice devices={list.devices} onDone={load} />}
        {arrived.map(a => <ArrivedList key={a.group_id} arrived={a} from={list} onDone={done} />)}
        {come && <p className="mb-4 text-xs text-muted-foreground">{rt('devicesWait', { names: come })}</p>}
        {waiting.length > 0 && (
          <section aria-label={rt('waitingDevices')} className="mb-5">
            <h2 className="mb-2 text-sm font-semibold">{rt(arrived.length ? 'oneByOne' : 'waitingDevices')}</h2>
            <ul className="rounded-lg border border-primary/40 bg-primary/10 divide-y divide-border">
              {waiting.map(w => (
                <li key={w.code} className="flex items-center gap-4 px-4 py-3">
                  <Server className="w-4 h-4 shrink-0 text-primary" />
                  <div className="min-w-0 flex-1"><p className="text-sm font-semibold truncate">{w.computer}</p><p className="mt-0.5 text-[11px] text-muted-foreground truncate">{[w.system, w.user, w.address].filter(Boolean).join(' · ')}</p>
                    {(w.scanner || !!w.apart && w.apart !== 'one') && <p className="mt-0.5 text-[11px] text-warning">{rt(w.scanner ? 'apart.scanner' : `apart.${w.apart as 'group'}`)}</p>}</div>
                  <Button size="sm" onClick={() => setDialog({ accept: w, from: list })}>{rt('compare')}</Button>
                </li>
              ))}
            </ul>
          </section>
        )}
        {!list.devices.length && manage && !alone && access?.registered && !waiting.length && !arrived.length && !come ? <FirstComputer access={access} onOther={addNew} />
        : !list.devices.length ? waiting.length + arrived.length > 0 ? null : (
          <div className="max-w-md mx-auto py-12 text-center text-sm text-muted-foreground">
            <p>{access && !access.registered ? rt('emptyNoKey') : alone ? rt('secondShort') : manage ? rt('emptyManage') : rt(access?.agrees ? 'emptyAgrees' : 'empty')}</p>
            {access && !access.registered ? <Button size="sm" className="mt-4" onClick={onKeys}>{rt('keysPage')}</Button> : alone && <Button size="sm" className="mt-4" onClick={onRights}>{rt('secondGo')}</Button>}
          </div>
        ) : found.length ? rows(found) : (
          <p className="py-8 text-center text-sm text-muted-foreground">{rt('noMatch', { text: search.trim() })}</p>
        )}
      </>}
      {dialog === 'own' ? <OwnDialog onClose={() => { setDialog(null); askAgain() }} />
        : dialog && 'line' in dialog ? <NewLine from={dialog.line} onClose={done} onDone={done} />
        : dialog && 'through' in dialog ? <TargetDialog from={dialog.from} through={dialog.through.id} onClose={done} onDone={done} />
        : dialog && 'change' in dialog && dialog.change.target ? <TargetDialog key={dialog.change.id} from={dialog.from} access={access} device={dialog.change} onWho={() => setDialog({ who: dialog.change.id })} onClose={done} onDone={done} />
        : dialog && 'who' in dialog ? whose && list && access && <WhoMay key={whose.id} device={whose} from={list} access={access} onClose={() => setDialog(null)} onDone={() => { void load(); void onAsked() }} />
        : dialog && 'look' in dialog ? <LookDialog device={dialog.look} onClose={done} />
        : dialog && 'ask' in dialog ? <AskAccess device={dialog.ask} give={manage ? { list: dialog.from.list, people: access?.people ?? [], one: !!access?.one_admin } : undefined} onClose={() => { setDialog(null); void onAsked() }} onDone={done} />
        : dialog && 'why' in dialog ? <WhyDialog title={rt('whyTitle', { name: dialog.why.name })} needs={needsThere(dialog.why, dialog.what)} onClose={() => setDialog(null)} onGo={said => go(dialog.why, dialog.what, said)} />
        : dialog && 'accept' in dialog ? <AcceptDevice device={dialog.accept} from={dialog.from} onClose={done} onDone={done} />
        : dialog && 'change' in dialog ? <ChangeDevice device={dialog.change} from={dialog.from} access={access} onWho={() => setDialog({ who: dialog.change.id })} onClose={done} onDone={done} />
        : dialog && <OpenDialog device={dialog.open} before={dialog.user} access={access} onClose={() => setDialog(null)} onOpen={tab => { setDialog(null); onOpen(tab) }} />}
    </div>
  )
}

/** Above the devices: one that reaches the server, but not the port inside the company's network. One click lets it come from outside. */
function OutsideNotice({ devices, onDone }: { devices: Device[]; onDone: () => Promise<void> }) {
  const [opened, setOpened] = useState<string[]>([]) // these try again within two minutes
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState<Problem | null>(null)
  const shut = devices.filter(d => d.shut), soon = devices.some(d => opened.includes(d.id) && !d.connected && !d.blocked)
  if (!shut.length) return soon ? <p role="status" className="mb-4 text-xs text-muted-foreground">{rt('outsideSoon')}</p> : null
  const go = async () => {
    setBusy(true)
    setProblem(null)
    try { await service.LetOutside(); setOpened(shut.map(d => d.id)); await onDone() } catch (e) { setProblem(problemOf(e)) } finally { setBusy(false) }
  }
  return (
    <div className="mb-4">
      <Notice>
        <div className="flex items-start gap-3">
          <p className="min-w-0 flex-1">{rt('shut', { name: shut.map(d => d.name).join(', '), port: shut[0].shut! })}</p>
          <Button size="sm" variant="outline" disabled={busy} onClick={() => void go()}>{rt('letOutside')}</Button>
        </div>
      </Notice>
      {problem && <div className="mt-2"><ProblemText problem={problem} /></div>}
    </div>
  )
}

/** How a scanner is, as it says itself. */
function ScannerLine({ of: s }: { of?: Scanner }) {
  if (!s) return <p className="mt-0.5 text-[11px] text-muted-foreground">{rt('scanner')}</p>
  const bad = s.why === 'silent' ? rt(s.signatures ? 'scannerSilent' : 'scannerNew') : s.why ? scanWhy(s.why) : ''
  return <>
    <p className={cn('mt-0.5 text-[11px]', bad ? 'text-warning' : 'text-muted-foreground')}>{rt('scanner')}: {bad || rt(s.eset ? 'scannerWorksBoth' : 'scannerWorks', { when: clockDate(s.signatures) })}</p>
    {s.why === 'eset' && <p className="mt-0.5 text-[11px] text-warning">{rt('scannerEsetGone')}</p>}
    {!!s.newer && <p className="mt-0.5 text-[11px] text-warning">{rt('scannerNewer', { engine: s.engine, newer: s.newer })}</p>}
  </>
}

function Row({ device: d, scanner, manage, alone, people, asked, nobodyOutside, onGo, onAsk, onLook, onReach, onChange }: { device: Device; scanner?: Scanner; manage: boolean; alone: boolean /* the second person isn't there yet, so nobody can give anything */; people: number /* who may confirm changes */; asked: boolean; nobodyOutside?: boolean; onGo: (what: Opens) => void; onAsk: () => void; onLook: () => void; onReach: () => void; onChange: () => void }) {
  const Icon = !d.ok ? ShieldAlert : d.scanner ? ScanLine : d.target && !d.target.rdp && !d.target.vnc ? Router : d.target || d.windows || d.mac ? Monitor : Server, look = d.screen && !d.code ? rt('screen') : rt('seeScreen')
  const more = d.target ? `${where(d.target.address, d.target.at)} · ${rt('through', { name: d.target.through })}` : `${d.computer} · ${d.system}`, unseen = d.target && !d.target.found
  // What this person can't open here, apart from only seeing what others control, and copying.
  const lacks = (d.ask ?? []).filter(k => !k.startsWith('copy-') && !(k === 'screen-view' && !d.ask!.includes('screen'))), nothing = !d.terminal && !d.see && !d.page && !d.desktop && !d.vnc
  const gives = manage && !alone && !!d.kinds?.length // to others, or for himself: one window for both
  return (
    <li className="col-span-full grid grid-cols-subgrid items-center px-4 py-3">
      <span className={cn('w-8 h-8 rounded-lg flex items-center justify-center border',
        !d.ok ? 'bg-destructive/10 border-destructive/30 text-destructive' : d.connected ? 'bg-success/10 border-success/30 text-success' : 'bg-secondary/40 border-border text-muted-foreground')}>
        <Icon className="w-4 h-4" />
      </span>
      <div className="min-w-0">
        <p className="text-sm truncate" title={d.name}><span className="font-semibold">{d.name}</span>{d.group && <span className="text-xs text-muted-foreground"> · {d.group}</span>}
          {!!d.critical && <span title={d.critical === 1 ? rt('criticalNow1') : rt('criticalNow', { n: d.critical })} className="ml-2 inline-flex items-center gap-1 h-5 px-1.5 rounded bg-warning/15 text-warning text-[11px] font-medium align-middle"><ShieldCheck className="w-3 h-3" />{rt('criticalShort')}</span>}</p>
        <p className="mt-0.5 text-[11px] text-muted-foreground truncate" title={more}>{more}</p>
      </div>
      <div className="min-w-0 text-xs">
        {!d.ok ? <p className="text-destructive">{rt('notConfirmed')}</p> : unseen ? <p className="text-warning">{rt('notSeenYet')}</p> : (
          <p className="flex items-center gap-1.5 min-w-0">
            <StatusDot status={d.connected ? 'connected' : 'disconnected'} className="shrink-0" />
            <span className={d.connected ? 'text-success font-medium' : 'text-muted-foreground truncate'}>
              {d.connected ? <>{rt('connected')}{(d.outside || d.way) && <span className="font-normal text-muted-foreground"> · {rt(d.outside ? 'deviceOutside' : d.way === 'local' ? 'deviceLocal' : 'deviceVPN')}</span>}</> : <>{rt('notConnected')}{d.last_seen > 0 && <> · {rt('lastSeen', { when: formatHandshake(d.last_seen) })}</>}</>}
            </span>
          </p>
        )}
        {!!d.until && <p className="mt-0.5 text-[11px] text-muted-foreground">{rt('accessUntil', { when: dateTime(d.until) })}</p>}
        {manage && !!d.critical && people <= d.critical && <p className="mt-0.5 text-[11px] text-warning">{rt('criticalTooFew', { n: d.critical + 1, k: people })}</p>}
        {d.gone && <p className="mt-0.5 text-[11px] text-warning">{rt('agentGone')}</p>}
        {d.rules_wait && <p className="mt-0.5 text-[11px] text-warning">{rt('rulesWait', { name: d.target?.through ?? d.name })}</p>}
        {d.blocked && !d.gone && <p className="mt-0.5 text-[11px] text-warning">{rt('blocked', { name: d.name })}{nobodyOutside && ` ${rt('blockedRouter')}`}</p>}
        {d.scanner && <ScannerLine of={scanner} />}
        {!!d.code && !d.gone && <p className="mt-0.5 text-[11px] text-warning">{rt('notCompared')}</p>}
        {asked && <p className="mt-0.5 text-[11px] text-primary">{rt('askedWaits')}</p>}
      </div>
      <div className="flex items-center gap-1 justify-end">
        {gives ? <IconButton icon={Hourglass} label={`${rt('giveAccess')}: ${d.name}`} onClick={onAsk} />
          : !asked && lacks.length > 0 && !nothing && <IconButton icon={Hourglass} label={`${rt('askAccess')}: ${d.name}`} onClick={onAsk} />}
        {manage && d.ok && !d.target && !d.scanner && d.connected && <IconButton icon={Waypoints} label={`${rt('reachOthers')}: ${d.name}`} onClick={onReach} />}
        {manage && d.ok && <IconButton icon={Pencil} label={`${rt('change')}: ${d.name}`} onClick={onChange} />}
        {unseen && (d.target?.mine ? <Button size="sm" disabled={!d.connected} onClick={onLook} aria-label={`${rt('lookThere')}: ${d.name}`}>{rt('lookThere')}</Button>
          : manage && <Button variant="outline" size="sm" disabled={!d.connected} onClick={onChange} aria-label={`${rt('lookAgain')}: ${d.name}`}>{rt('lookAgain')}</Button>)}
        {!gives && nothing && !asked && lacks.length > 0 && <Button variant="outline" size="sm" onClick={onAsk} aria-label={`${rt('askAccess')}: ${d.name}`}><Hourglass className="w-3.5 h-3.5" />{rt('askAccess')}</Button>}
        {d.page && <Button variant="outline" size="sm" disabled={!d.connected} onClick={() => onGo('web')} aria-label={`${rt('web')}: ${d.name}`}>
          <Globe className="w-3.5 h-3.5" />{rt('web')}
        </Button>}
        {d.terminal && <Button variant="outline" size="sm" disabled={!d.connected} onClick={() => onGo('terminal')} aria-label={`${rt('terminal')}: ${d.name}`}>
          <SquareTerminal className="w-3.5 h-3.5" />{rt('terminal')}
        </Button>}
        {d.see && <Button variant="outline" size="sm" disabled={!d.connected} onClick={() => onGo('screen')} aria-label={`${look}: ${d.name}`}>
          <Monitor className="w-3.5 h-3.5" />{look}
        </Button>}
        {d.desktop && <Button variant="outline" size="sm" disabled={!d.connected} onClick={() => onGo('desktop')} aria-label={`${rt('desktop')}: ${d.name}`}>
          <AppWindow className="w-3.5 h-3.5" />{rt('desktop')}
        </Button>}
        {d.vnc && <Button variant="outline" size="sm" disabled={!d.connected} onClick={() => onGo('vnc')} aria-label={`${rt('vnc')}: ${d.name}`}>
          <Monitor className="w-3.5 h-3.5" />{rt('vnc')}
        </Button>}
      </div>
    </li>
  )
}

/** What a critical device means for whoever connects now. */
const whyThen = (d: Device) => d.alone ? rt('whyAlone') : d.critical === 1 ? rt('whyThen1') : rt('whyThen', { n: d.critical ?? 0 })

/** Whom this connection needs beside the person who opens it. */
const needsThere = (d: Device, what: Opens) => ({ ...needsOf(d, what === 'screen' && (!d.screen || d.code) ? 'screen-view' : what), critical: d.critical ? whyThen(d) : undefined })

/** Before a terminal: who logs in and how. The security key or the phone is asked after it, for exactly this. */
function OpenDialog({ device, before = '', access, onClose, onOpen }: { device: Device; before?: string /* a user name that was refused */; access: Access | null; onClose: () => void; onOpen: (tab: TerminalOf) => void }) {
  const [problem, setProblem] = useState<Problem | null>(null)
  const { target } = device, way = useWay(access, !device.critical), needs = needsThere(device, 'terminal')
  const [said, setSaid] = useState<Said>({ why: '', files: false })
  const [user, setUser] = useState(before)
  const [asked, setAsked] = useState('') // whether this name isn't the password
  const [withKey, setWithKey] = useState(false)
  const [keyFile, setKeyFile] = useState('')
  const failed = (e: unknown) => setProblem(problemOf(e))

  const ready = user.trim() !== '' && (!withKey || keyFile !== '') && saidIt(needs, said)
  const connect = async () => {
    if (!ready) return
    const name = user.trim()
    if (asked !== name && !usedUsers.has(name) && (await ClipboardGetText().catch(() => '')).trim() === name) { setAsked(name); return }
    onOpen({ device: device.id, name: device.name, user: user.trim(), keyFile: withKey ? keyFile : '', through: target?.through, mac: device.mac, why: said.why.trim(), files: said.files })
  }
  const doubt = asked !== '' && asked === user.trim()
  return (
    <DashboardDialog open title={rt('loginTitle', { name: device.name })} onClose={onClose} footer={<>
      <Button variant="ghost" size="sm" onClick={onClose}>{t('common.cancel')}</Button>
      <Button size="sm" disabled={!ready} onClick={() => void connect()}>{doubt ? rt('isUserName') : t('common.connect')}</Button>
    </>}>
      <form className="pt-1.5" onSubmit={e => { e.preventDefault(); if (!doubt) void connect() }}>
        <label className="block text-xs font-medium text-foreground">
          {rt('user')}
          <Input autoFocus autoComplete="off" spellCheck={false} maxLength={255} className="mt-1.5 font-mono" value={user} onFocus={e => e.target.select()} onChange={e => setUser(e.target.value)} />
        </label>
        {doubt && <div className="mt-3"><Notice><p>{rt('userOrPassword')}</p></Notice></div>}
        {!target?.password && (
          <div role="radiogroup" className="mt-4 grid grid-cols-2 gap-1 p-1 rounded-md bg-secondary/60">
            <Way icon={Lock} label={rt('withPassword')} active={!withKey} onClick={() => setWithKey(false)} />
            <Way icon={KeyRound} label={rt('withKey')} active={withKey} onClick={() => setWithKey(true)} />
          </div>
        )}
        {withKey ? (
          <div className="mt-3 flex items-center gap-3 min-w-0">
            <Button type="button" variant="outline" size="sm" onClick={() => service.ChooseKeyFile().then(name => { if (name) setKeyFile(name) }, failed)}>{rt('choose')}</Button>
            <span className={cn('text-xs truncate', keyFile && 'font-mono text-foreground')} title={keyFile}>{keyFile || rt('noFile')}</span>
          </div>
        ) : <p className="mt-3 text-xs">{rt('passwordLater')}</p>}
        <p className="mt-3 text-xs">{!target ? rt('notStored') : !withKey && rt('seesPassword', { through: target.through })}</p>
        {way.choice}
        {asksOthers(needs) && <div className="mt-4 pt-1 border-t border-border"><ForOthers needs={needs} value={said} onChange={setSaid} /></div>}
        {problem && <div className="mt-3"><ProblemText problem={problem} /></div>}
        <button type="submit" className="hidden" />
      </form>
    </DashboardDialog>
  )
}
