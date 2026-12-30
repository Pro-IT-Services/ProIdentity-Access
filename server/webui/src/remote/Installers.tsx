import { useState } from 'react'
import { Download, Package, Plus } from 'lucide-react'
import { PageHeader } from '@/components/PageHeader'
import { Empty } from '@/components/Empty'
import { StatusPill } from '@/components/StatusPill'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { TableCell, TableRow } from '@/components/ui/table'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { remoteApi, type Installer } from './api'
import { CopyLine } from '@/components/CopyLine'
import { Frame, LocalOnly, Problem, time, Two, useFresh } from './parts'

/** One installer for the computers of a group. It lets nobody in: people do that in the app. */
export default function Installers() {
  const [list, error, reload] = useFresh(remoteApi.installers, true)
  const [making, setMaking] = useState(false)
  const [shown, setShown] = useState<Installer | null>(null)
  const [stopping, setStopping] = useState<Installer | null>(null)
  const now = Date.now() / 1000
  return (
    <div className="p-6 max-w-7xl mx-auto" data-page="proidentity-remote-pages">
      <PageHeader title="Installers" description="Put the agent on many computers at once. The new ones then wait in the Access app until they are let in there."
        actions={<Button onClick={() => setMaking(true)}><Plus className="w-4 h-4" />New installer</Button>} />
      <Problem text={error} />
      {list?.length === 0 && <Empty icon={Package} title="No installer yet" hint="Make one for a group of computers, and give it out with Group Policy, Intune or a script." />}
      {!!list?.length && (
        <Frame heads={['Group', 'Computers', 'Works until', 'Made by', 'State', '']}>
          {list.map(i => {
            const runs = !i.stopped && i.until > now && i.used < i.computers
            return (
              <TableRow key={i.id}>
                <TableCell><Two first={i.group_name || 'Group is gone'} second={i.outside ? 'For computers outside your network' : i.own ? 'People may add their own computer' : ''} /></TableCell>
                <TableCell>{i.used} of {i.computers}</TableCell>
                <TableCell className="whitespace-nowrap">{time(i.until)}</TableCell>
                <TableCell>{i.by}</TableCell>
                <TableCell><StatusPill kind={runs ? 'ok' : 'idle'} label={i.stopped ? 'Stopped' : i.until <= now ? 'Ended' : i.used >= i.computers ? 'All used' : 'Works'} /></TableCell>
                <TableCell className="text-right whitespace-nowrap">
                  {i.files && <Button variant="outline" size="sm" onClick={() => setShown(i)}>Show</Button>}
                  {!i.stopped && <Button variant="ghost" size="sm" className="ml-2" onClick={() => setStopping(i)}>Stop</Button>}
                </TableCell>
              </TableRow>
            )
          })}
        </Frame>
      )}
      {making && <Make close={i => { setMaking(false); reload(); if (i) setShown(i) }} />}
      {shown && <Files installer={shown} close={() => setShown(null)} />}
      {stopping && <Stop installer={stopping} close={() => { setStopping(null); reload() }} />}
    </div>
  )
}

const noPort = () => remoteApi.switch('')

/** The one thing that nobody but the admin can do: the router. */
function Forward() {
  const [x] = useFresh(noPort, false)
  if (!x) return null
  return x.outside.lacks
    ? <p className="rounded-md border border-warning/30 bg-warning/10 p-3 text-sm">{x.outside.lacks}.</p>
    : <p className="rounded-md border border-border bg-secondary/40 p-3 text-sm">{x.outside.to ? `In your router, forward UDP port ${x.outside.port} to ${x.outside.to}.` : `If this server or its provider has a firewall, open UDP port ${x.outside.port} there.`} Without that no computer outside gets through.</p>
}

function Make({ close }: { close: (made?: Installer) => void }) {
  const [updates, error] = useFresh(remoteApi.updates, false) // it names the groups
  const [group, setGroup] = useState('')
  const [computers, setComputers] = useState('30')
  const [days, setDays] = useState('7')
  const [own, setOwn] = useState(false)
  const [outside, setOutside] = useState(false)
  const [server] = useFresh(noPort, false)
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState('')
  const groups = updates?.groups ?? []
  const make = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true)
    try {
      close(await remoteApi.newInstaller({ group: group || groups[0].group, computers: Number(computers), days: Number(days), own: own && !outside, outside }))
    } catch (e) {
      setProblem(e instanceof Error ? e.message : String(e))
      setBusy(false)
    }
  }
  return (
    <Dialog open onOpenChange={open => { if (!open && !busy) close() }}>
      <DialogContent aria-describedby={undefined}>
        <DialogHeader><DialogTitle>New installer</DialogTitle></DialogHeader>
        <Problem text={error || problem || updates?.trouble || ''} />
        <form id="installer" onSubmit={make} className="space-y-4 text-sm">
          <label className="block">
            <span className="font-medium">Group of the computers</span>
            <select value={group} onChange={e => setGroup(e.target.value)} className="mt-1.5 h-9 w-full rounded-md border border-input bg-background px-3 text-sm">
              {groups.map(g => <option key={g.group} value={g.group}>{g.name}</option>)}
            </select>
            <span className="mt-1 block text-xs text-muted-foreground">The group decides who may use them. New groups are made in the Access app.</span>
          </label>
          <div className="grid grid-cols-2 gap-4">
            <label className="block">
              <span className="font-medium">For how many computers</span>
              <Input className="mt-1.5" type="number" required min={1} max={1000} value={computers} onChange={e => setComputers(e.target.value)} />
            </label>
            <label className="block">
              <span className="font-medium">For how many days</span>
              <Input className="mt-1.5" type="number" required min={1} max={90} value={days} onChange={e => setDays(e.target.value)} />
            </label>
          </div>
          {server?.outside.to && ( // if it has only a public IP address, all of them come over the internet
            <label className="flex items-start gap-2">
              <input type="checkbox" className="mt-1" checked={outside} onChange={e => setOutside(e.target.checked)} />
              For computers outside your network, such as home offices
            </label>
          )}
          {outside ? <Forward /> : (
            <label className="flex items-start gap-2">
              <input type="checkbox" className="mt-1" checked={own} onChange={e => setOwn(e.target.checked)} />
              People may add their own computer in the Access app
            </label>
          )}
        </form>
        <DialogFooter>
          <Button variant="ghost" disabled={busy} onClick={() => close()}>Cancel</Button>
          <Button type="submit" form="installer" disabled={busy || groups.length === 0 || !!updates?.trouble}>Make installer</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function Files({ installer: i, close }: { installer: Installer; close: () => void }) {
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState('')
  const f = i.files
  if (!f) return null
  const save = async () => {
    setBusy(true)
    setProblem('')
    try {
      await remoteApi.saveInstaller(i.id, f.name)
    } catch (e) {
      setProblem(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }
  return (
    <Dialog open onOpenChange={open => { if (!open) close() }}>
      <DialogContent aria-describedby={undefined} className="max-w-2xl">
        <DialogHeader><DialogTitle>Installer for {i.group_name}{i.outside && ', outside your network'}</DialogTitle></DialogHeader>
        <Problem text={problem} />
        {i.outside && <Forward />}
        <Tabs defaultValue="windows">
          <TabsList>
            <TabsTrigger value="windows">Windows</TabsTrigger>
            <TabsTrigger value="unix">Linux and Mac</TabsTrigger>
          </TabsList>
          <TabsContent value="windows" className="space-y-4 text-sm">
            <Button disabled={busy} onClick={save}><Download className="w-4 h-4" />{busy ? 'Loading…' : 'Save the installer'}</Button>
            <p>Its name tells the computers where to go, so don't rename it.</p>
            <dl className="space-y-3">
              <div><dt className="font-medium">Group Policy</dt><dd className="text-muted-foreground">Assign the file to the computers. It asks nothing.</dd></div>
              <div><dt className="font-medium">One computer</dt><dd className="text-muted-foreground">Double-click the file.</dd></div>
              <div><dt className="font-medium">A script, in the folder of the file</dt><dd><CopyLine text={f.line} /></dd></div>
              <div><dt className="font-medium">Intune, which gives it another name: the command-line arguments</dt><dd><CopyLine text={f.arguments} /></dd></div>
            </dl>
          </TabsContent>
          <TabsContent value="unix" className="space-y-2 text-sm">
            <p>Run this line on each Linux server, or in Terminal on each Mac:</p>
            <CopyLine text={f.unix} />
          </TabsContent>
        </Tabs>
        <p className="rounded-md border border-border bg-secondary/40 p-3 text-xs">
          Safer: save it in the Access app. There the app itself checks that the file is our program and leads to your server. Here you have to rely on this server.
        </p>
        {f.local_only && <LocalOnly />}
        <p className="text-xs text-muted-foreground">For {i.computers} {i.computers === 1 ? 'computer' : 'computers'}, until {time(i.until)}. Whoever copies it gets a computer onto the list of those that wait, and no further.</p>
        <DialogFooter><Button variant="ghost" onClick={close}>Close</Button></DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function Stop({ installer, close }: { installer: Installer; close: () => void }) {
  const [problem, setProblem] = useState('')
  return (
    <Dialog open onOpenChange={open => { if (!open) close() }}>
      <DialogContent aria-describedby={undefined}>
        <DialogHeader><DialogTitle>Stop this installer?</DialogTitle></DialogHeader>
        <p className="text-sm text-foreground/85">No further computer can come with it. Those that are here already stay.</p>
        <Problem text={problem} />
        <DialogFooter>
          <Button variant="ghost" onClick={close}>Cancel</Button>
          <Button variant="destructive" onClick={() => remoteApi.stopInstaller(installer.id).then(close).catch(e => setProblem(e instanceof Error ? e.message : String(e)))}>Stop installer</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
