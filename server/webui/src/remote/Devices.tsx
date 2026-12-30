import { useEffect, useState } from 'react'
import { Plus, Server } from 'lucide-react'
import { PageHeader } from '@/components/PageHeader'
import { Empty } from '@/components/Empty'
import { StatusPill } from '@/components/StatusPill'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { TableCell, TableRow } from '@/components/ui/table'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { remoteApi, type Join, type State } from './api'
import { CopyLine } from '@/components/CopyLine'
import { Frame, LocalOnly, Problem, through, time, Two, useFresh } from './parts'

const WAYS = { local: 'local', vpn: 'VPN', outside: 'outside' }

/** The devices of remote management, and the line that adds a new one. */
export default function Devices() {
  const [status] = useFresh(remoteApi.status, true)
  if (!status) return null
  return (
    <div className="p-6 max-w-7xl mx-auto" data-page="proidentity-remote-pages">
      {status.state === 'on' ? <List /> : <><PageHeader title="Remote devices" /><SetUp state={status.state} /></>}
    </div>
  )
}

function SetUp({ state }: { state: State }) {
  if (state === 'confirm') {
    return <Empty icon={Server} title="One step is left" hint="The Access app of the person who has set it up shows a line. Run it on this server." />
  }
  return <Empty icon={Server} title="Remote management isn't set up yet" hint="Open Remote management in the ProIdentity Access app, with your security key at hand." />
}

function List() {
  const [all, error] = useFresh(remoteApi.devices, true)
  const [adding, setAdding] = useState(false)
  return (
    <>
      <PageHeader title="Remote devices" description="Computers and other devices that people reach through remote management."
        actions={<Button onClick={() => setAdding(true)}><Plus className="w-4 h-4" />Add device</Button>} />
      <Problem text={error} />
      {!!all?.waiting.length && (
        <div className="mb-6 rounded-xl border border-warning/30 bg-warning/10 p-4 text-sm">
          <p className="font-medium">{all.waiting.length === 1 ? 'A device waits' : `${all.waiting.length} devices wait`}</p>
          <ul className="mt-1 text-foreground/85">
            {all.waiting.map(d => <li key={d.computer + d.asked}>{d.computer}, {d.system_version}, {d.address}, since {time(d.asked)}</li>)}
          </ul>
          <p className="mt-2 text-foreground/85">Whoever manages access lets them in, in the Access app.</p>
        </div>
      )}
      {all?.devices.length === 0 && all.waiting.length === 0 && <Empty icon={Server} title="No devices yet" hint="Add device gives you one line to run on the new computer." />}
      {!!all?.devices.length && (
        <Frame heads={['Name', 'Group', 'Computer', 'State']}>
          {all.devices.map(d => (
            <TableRow key={d.name}>
              <TableCell className="font-medium whitespace-nowrap">
                {d.name}
                {!!d.critical && <StatusPill kind="info" label={`Critical, ${d.critical} ${d.critical === 1 ? 'other has' : 'others have'} to agree`} className="ml-2" />}
              </TableCell>
              <TableCell>{d.group}</TableCell>
              <TableCell>{d.through ? <Two first={d.address} second={through(d)} /> : <Two first={d.computer} second={d.system_version} />}</TableCell>
              <TableCell>
                {d.trouble
                  ? <><StatusPill kind="warn" label="Trouble" /><p className="mt-1 text-xs text-muted-foreground">{d.trouble}</p></>
                  : d.through
                  ? <StatusPill kind={d.connected ? 'ok' : 'idle'} label={`${d.through} is ${d.connected ? '' : 'not '}connected`} />
                  : <StatusPill kind={d.connected ? 'ok' : 'idle'} label={d.connected ? `Connected${d.way ? `, ${WAYS[d.way]}` : ''}` : d.last_seen ? `Last seen ${time(d.last_seen)}` : 'Never connected'} />}
              </TableCell>
            </TableRow>
          ))}
        </Frame>
      )}
      {adding && <AddDevice close={() => setAdding(false)} />}
    </>
  )
}

function AddDevice({ close }: { close: () => void }) {
  const [join, setJoin] = useState<Join | null>(null)
  const [system, setSystem] = useState<'line' | 'windows'>('line')
  const [error, setError] = useState('')
  useEffect(() => { remoteApi.join().then(setJoin).catch(e => setError(e instanceof Error ? e.message : String(e))) }, [])
  return (
    <Dialog open onOpenChange={open => { if (!open) close() }}>
      <DialogContent aria-describedby={undefined} className="max-w-2xl">
        <DialogHeader><DialogTitle>Add a device</DialogTitle></DialogHeader>
        <Problem text={error} />
        {join && (
          <Tabs value={system} onValueChange={v => setSystem(v as typeof system)}>
            <TabsList>
              <TabsTrigger value="line">Linux or Mac</TabsTrigger>
              <TabsTrigger value="windows">Windows</TabsTrigger>
            </TabsList>
          </Tabs>
        )}
        {join && !join[system] && <p className="text-sm">{join.local_only ? 'Without a permit' : 'The panel is open under an IP address, so'} there is no line for Windows. Make an installer on the page Installers. It is fine for one PC, too.</p>}
        {join && join[system] && (
          <ol className="space-y-4 text-sm list-decimal pl-5">
            <li>
              {system === 'line' ? 'Run this line on the Linux server, or in Terminal on the Mac:' : 'On the Windows computer, right-click Start, choose the Terminal or PowerShell entry with (Admin), and run this line:'}
              <CopyLine text={join[system]} />
            </li>
            <li>It shows a short code. Compare it in the Access app, give the device a name and touch your security key.</li>
          </ol>
        )}
        {join && join[system] && <p className="text-xs text-muted-foreground">For one device, until {time(join.until)}.</p>}
        {join?.local_only && <LocalOnly />}
        <DialogFooter><Button variant="ghost" onClick={close}>Close</Button></DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
