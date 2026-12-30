import { useCallback, useEffect, useState } from 'react'
import { AppWindow, BellRing, Eye, Film, Globe, Monitor, MonitorCog, ScrollText, SquareTerminal } from 'lucide-react'
import { PageHeader } from '@/components/PageHeader'
import { Empty } from '@/components/Empty'
import { StatusPill } from '@/components/StatusPill'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { TableCell, TableRow } from '@/components/ui/table'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { remoteApi, type Alert, type LogEntry, type Recording, type Running } from './api'
import { ALERTS_SEEN, Frame, Problem, through, time, Two, useFresh } from './parts'

/** Who works on which device now, which recordings there are, and what has happened. */
export default function Connections() {
  const [tab, setTab] = useState('running')
  const [running, runningError, reload] = useFresh(remoteApi.running, true)
  return (
    <div className="p-6 max-w-7xl mx-auto" data-page="proidentity-remote-pages">
      <PageHeader title="Connections" description="Terminals, screens, remote desktops and web pages that people have open on devices through remote management. What they show is encrypted, and this server can't read it." />
      <Alerts />
      <Tabs value={tab} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="running">Running{running ? ` (${running.length})` : ''}</TabsTrigger>
          <TabsTrigger value="recordings">Recordings</TabsTrigger>
          <TabsTrigger value="log">Log</TabsTrigger>
        </TabsList>
        <TabsContent value="running"><Problem text={runningError} /><RunningList list={running} reload={reload} /></TabsContent>
        <TabsContent value="recordings"><Recordings /></TabsContent>
        <TabsContent value="log"><Log /></TabsContent>
      </Tabs>
    </div>
  )
}

/** What has happened since this admin was here the last time. Everybody has a list of their own. */
function Alerts() {
  const [list, error, reload] = useFresh<Alert[]>(remoteApi.alerts, true)
  const [problem, setProblem] = useState('')
  const [all, setAll] = useState(false)
  const seen = () => {
    if (list?.length) remoteApi.seen(list[0].id).then(() => { setProblem(''); setAll(false); reload(); window.dispatchEvent(new Event(ALERTS_SEEN)) }).catch(e => setProblem(e instanceof Error ? e.message : String(e)))
  }
  return (
    <>
      <Problem text={error || problem} />
      {!!list?.length && (
        <section aria-label="Alerts" className="mb-6 rounded-xl border border-warning/30 bg-warning/10 p-4 text-sm">
          <div className="flex items-start justify-between gap-4">
            <p className="flex items-center gap-2 font-medium"><BellRing className="w-4 h-4" />{list.length === 1 ? 'One alert' : `${list.length} alerts`}</p>
            <Button variant="outline" size="sm" onClick={seen}>Seen</Button>
          </div>
          <ul className="mt-3 space-y-2.5">
            {(all ? list : list.slice(0, 5)).map(a => (
              <li key={a.id}>
                <p className="font-medium">{KINDS[a.kind] ?? a.kind}</p>
                <p className="text-foreground/85 break-words">{a.detail}</p>
                <p className="text-xs text-muted-foreground">{[time(a.at), a.username, a.computer, a.device].filter(Boolean).join(', ')}</p>
              </li>
            ))}
          </ul>
          {!all && list.length > 5 && <Button variant="ghost" size="sm" className="mt-2" onClick={() => setAll(true)}>Show all</Button>}
        </section>
      )}
    </>
  )
}

const SESSIONS = {
  terminal: { icon: SquareTerminal, label: 'Terminal' },
  screen: { icon: Monitor, label: 'Screen' },
  'screen-view': { icon: Monitor, label: 'Screen, only sees' },
  web: { icon: Globe, label: 'Web page' },
  desktop: { icon: AppWindow, label: 'Remote desktop' },
  vnc: { icon: AppWindow, label: 'VNC' },
  watch: { icon: Eye, label: 'Watches' },
} as const

function RunningList({ list, reload }: { list: Running[] | null; reload: () => void }) {
  const [ending, setEnding] = useState<Running | null>(null)
  if (!list) return null
  if (list.length === 0) return <Empty icon={MonitorCog} title="Nobody is connected" hint="A connection appears here as soon as somebody opens one in the app." />
  return (
    <>
      <Frame heads={['Person', 'Device', 'Kind', 'Since', 'Watched by', '']}>
        {list.map(r => {
          const { icon: Icon, label } = SESSIONS[r.kind]
          return <TableRow key={r.session}>
            <TableCell><Two first={r.username} second={r.computer} /></TableCell>
            <TableCell className="whitespace-nowrap"><Two first={r.device} second={through(r)} /></TableCell>
            <TableCell>
              <span className="inline-flex items-center gap-1.5">
                <Icon className="w-4 h-4 text-muted-foreground" />
                {label}
              </span>
              {r.gap && <StatusPill kind="warn" label="Not recorded now" className="ml-2" />}
            </TableCell>
            <TableCell><Two first={time(r.since)} second={length(Date.now() / 1000 - r.since)} /></TableCell>
            <TableCell className={r.watchers.length ? '' : 'text-muted-foreground'}>{r.watchers.join(', ') || 'Nobody'}</TableCell>
            <TableCell className="text-right"><Button variant="outline" size="sm" onClick={() => setEnding(r)}>End</Button></TableCell>
          </TableRow>
        })}
      </Frame>
      <EndDialog running={ending} close={() => { setEnding(null); reload() }} />
    </>
  )
}

function EndDialog({ running, close }: { running: Running | null; close: () => void }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  useEffect(() => setError(''), [running?.session])
  if (!running) return null
  const end = async () => {
    setBusy(true)
    try {
      await remoteApi.end(running.session)
      close()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }
  return (
    <Dialog open onOpenChange={open => { if (!open && !busy) close() }}>
      <DialogContent aria-describedby={undefined}>
        <DialogHeader><DialogTitle>End this connection?</DialogTitle></DialogHeader>
        <p className="text-sm text-foreground/85">
          {running.kind === 'watch'
            ? <>{running.username} watches somebody on {running.device} and is disconnected at once. That connection goes on.</>
            : <>{running.username} works on {running.device} and is disconnected at once.{running.kind === 'terminal' && ' Programs in this terminal may be stopped.'}</>}
          {' '}{running.username} sees that you have ended it.
        </p>
        <Problem text={error} />
        <DialogFooter>
          <Button variant="ghost" onClick={close} disabled={busy}>Cancel</Button>
          <Button variant="destructive" onClick={end} disabled={busy}>End connection</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

const STATES = {
  runs: { kind: 'info', label: 'Running' },
  complete: { kind: 'ok', label: 'Complete' },
  incomplete: { kind: 'warn', label: 'Incomplete' },
} as const

function Recordings() {
  const [all, error] = useFresh<Recording[]>(remoteApi.recordings, false)
  const list = all?.filter(r => !r.nothing), attempts = all?.filter(r => r.nothing) ?? []
  return (
    <>
      <p className="mb-3 text-sm text-muted-foreground">
        Only people who may see recordings can play them, in the ProIdentity Access app. Recordings are deleted after 90 days, and the oldest ones earlier when less than 15 GB are free on this server.
      </p>
      <Problem text={error} />
      {list?.length === 0 && <Empty icon={Film} title="No recordings yet" hint="Every connection is recorded from its beginning." />}
      {!!list?.length && (
        <Frame heads={['Person', 'Device', 'Began', 'Length', 'Size', 'State']}>
          {list.map(r => (
            <TableRow key={r.session}>
              <TableCell><Two first={r.username} second={r.computer} /></TableCell>
              <TableCell className="whitespace-nowrap"><Two first={r.device} second={[through(r), r.through && ['web', 'desktop', 'vnc'].includes(r.kind) && "recorded in the admin's app"].filter(Boolean).join(', ')} /></TableCell>
              <TableCell>{time(r.seen || r.began)}</TableCell>
              <TableCell>{length(Math.max(r.until - (r.seen || r.began), 0))}</TableCell>
              <TableCell>{size(r.size)}</TableCell>
              <TableCell><StatusPill kind={STATES[r.state].kind} label={STATES[r.state].label} /></TableCell>
            </TableRow>
          ))}
        </Frame>
      )}
      {attempts.length > 0 && (
        <details className="mt-3 text-sm text-muted-foreground">
          <summary className="cursor-pointer">{attempts.length} {attempts.length === 1 ? 'attempt' : 'attempts'} without a picture</summary>
          <Frame heads={['Person', 'Device', 'Began', 'Why it ended']}>
            {attempts.map(r => (
              <TableRow key={r.session}>
                <TableCell><Two first={r.username} second={r.computer} /></TableCell>
                <TableCell className="whitespace-nowrap"><Two first={r.device} second={through(r)} /></TableCell>
                <TableCell>{time(r.began)}</TableCell>
                <TableCell>{r.nothing}</TableCell>
              </TableRow>
            ))}
          </Frame>
        </details>
      )}
    </>
  )
}

const KINDS: Record<string, string> = {
  'setup.done': 'Remote management set up',
  'access.changed': 'Rights, keys or devices changed',
  'access.waits': 'Change waits to be confirmed',
  'access.refused': 'Change refused, or not valid any more',
  'access.root': 'Code of a security key typed on the server',
  'access.older': 'Device knows newer rights than this server',
  'critical.asked': 'Asks others to agree to a connection',
  'critical.agreed': 'Agreed to a connection',
  'critical.refused': 'Refused a connection',
  'critical.alone': 'Critical device opened without others',
  'rule.nobody': 'Nobody is left who could agree to a connection',
  'limited.asked': 'Asks for access for a limited time',
  'limited.refused': 'Access for a limited time refused',
  'recording.failed': 'Something wasn\'t recorded',
  'key.waits': 'New security key waits',
  'phone.waits': 'New phone waits',
  'phone.pause': 'No more requests to a phone for a while',
  'phone.reset': 'New phone after a reset of the account',
  'phone.denied': 'Denied on the phone',
  'phone.no-answer': 'Not answered on the phone',
  'person.invited': 'Person invited',
  'session.approved': 'Connection approved',
  'session.begin': 'Connection opened',
  'session.end': 'Connection ended',
  'session.ended-by': 'Ended somebody\'s connection',
  'session.hidden': 'Relay doesn\'t name a connection that runs',
  'watch.begin': 'Began to watch',
  'watch.end': 'Stopped watching',
  'files.copied': 'Copies files',
  'recording.opened': 'Opened a recording',
  'recording.incomplete': 'Recording has no end',
  'recording.full': 'No space for recordings',
  'recording.cleared': 'Recordings deleted, because space was short',
  'recording.deleted': 'Recording deleted',
  'device.copied': 'Two devices refused: same SSH host key',
  'device.gone': 'Agent taken away at the computer',
  'scan.threat': 'Threat in a copied file, which was deleted',
  'scan.trouble': 'Scanner for copied files doesn\'t work as it should',
  'scanner.made': 'Scanner installed on this server',
  'installer.made': 'Installer made',
  'installer.stopped': 'Installer stopped',
  'update.now': 'New version of the agent to all',
  'update.back': 'New version of the agent didn\'t work',
  'update.stopped': 'New version of the agent held back',
  'update.agents': 'This server gives out no agent',
  switched: 'Remote management switched on',
  'switched.off': 'Remote management switched off',
  'outside.on': 'Port for computers outside opened',
  'outside.off': 'Port for computers outside closed',
  'permit.new': 'Permit of this server entered',
  'permit.ends': 'Permit of this server ends',
  'server.start': 'Server started',
}

function Log() {
  const [list, setList] = useState<LogEntry[] | null>(null)
  const [more, setMore] = useState(true)
  const [error, setError] = useState('')
  const load = useCallback((before: number) => {
    remoteApi.log(before)
      .then(l => { setList(old => (before ? [...(old ?? []), ...l] : l)); setMore(l.length === 100); setError('') })
      .catch(e => setError(e instanceof Error ? e.message : String(e)))
  }, [])
  useEffect(() => load(0), [load])
  return (
    <>
      <Problem text={error} />
      {list?.length === 0 && <Empty icon={ScrollText} title="Nothing yet" />}
      {!!list?.length && (
        <Frame heads={['Time', 'What', 'Person', 'Device', 'Details']}>
          {list.map(e => (
            <TableRow key={e.id}>
              <TableCell className="whitespace-nowrap">{time(e.at)}</TableCell>
              <TableCell className="font-medium">{KINDS[e.kind] ?? e.kind}</TableCell>
              <TableCell><Two first={e.username || 'Server'} second={e.computer} /></TableCell>
              <TableCell className="whitespace-nowrap">{e.through ? <Two first={e.device} second={through(e)} /> : e.device}</TableCell>
              <TableCell className="text-muted-foreground break-words">{e.detail}</TableCell>
            </TableRow>
          ))}
        </Frame>
      )}
      {!!list?.length && more && <Button variant="outline" size="sm" className="mt-4" onClick={() => load(list[list.length - 1].id)}>Older lines</Button>}
    </>
  )
}

function length(seconds: number): string {
  const s = Math.max(0, Math.round(seconds))
  if (s < 60) return `${s} s`
  if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60} s`
  return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`
}

function size(bytes: number): string {
  if (bytes < 1 << 20) return `${Math.max(1, Math.round(bytes / 1024))} KB`
  return `${(bytes / (1 << 20)).toFixed(1)} MB`
}
