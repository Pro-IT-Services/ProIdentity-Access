import { useState } from 'react'
import { PageHeader } from '@/components/PageHeader'
import { StatusPill } from '@/components/StatusPill'
import { Button } from '@/components/ui/button'
import { TableCell, TableRow } from '@/components/ui/table'
import { cn } from '@/lib/utils'
import { remoteApi, type UpdateGroup, type UpdateLine } from './api'
import { Frame, Problem, time, useFresh } from './parts'

const HOURS = Array.from({ length: 24 }, (_, h) => h)
const clock = (h: number) => `${String(h).padStart(2, '0')}:00`

/** The version of the agent on each computer, and when a group gets a new one. New versions come with an update of this server. */
export default function Updates() {
  const [all, error, reload] = useFresh(remoteApi.updates, true)
  const [problem, setProblem] = useState('')
  const set = (what: Parameters<typeof remoteApi.setUpdates>[0]) =>
    remoteApi.setUpdates(what).then(() => setProblem('')).catch(e => setProblem(e instanceof Error ? e.message : String(e))).finally(reload)
  if (!all) return <div className="p-6 max-w-7xl mx-auto" data-page="proidentity-remote-pages"><Problem text={error} /></div>
  const old = all.devices.filter(d => d.version !== all.version).length
  return (
    <div className="p-6 max-w-7xl mx-auto" data-page="proidentity-remote-pages">
      <PageHeader title="Updates" description="The computers update their agent by themselves. A new version comes with an update of this server, never interrupts a connection, and goes back by itself if it doesn't work." />
      <Problem text={error || problem} />
      {all.trouble && <Problem text={`This server gives out no agent: ${all.trouble}`} />}
      {all.version && (
        <section className={cn('mb-8 flex items-center justify-between gap-6 rounded-xl border p-5 text-sm', all.state === 'stopped' ? 'border-warning/30 bg-warning/10' : 'border-border bg-card')}>
          <div>
            <p className="font-medium">Version {all.version}</p>
            <p className="mt-1 text-foreground/85">
              {old === 0 ? 'All computers have it.'
                : all.state === 'stopped' ? `It didn't work on ${all.stopped}, so that computer went back to the version before. No other one gets it until you say so.`
                : all.state === 'testing' ? 'A few computers try it first. If all is well there for a day, the others get it, too.'
                : `All computers get it. ${old} ${old === 1 ? 'doesn\'t have it yet' : 'don\'t have it yet'}.`}
            </p>
          </div>
          {old > 0 && (
            <div className="flex shrink-0 gap-2">
              {all.state === 'stopped' && <Button variant="outline" onClick={() => set({ go_on: true })}>Go on</Button>}
              <Button onClick={() => set({ now: true })}>To all now</Button>
            </div>
          )}
        </section>
      )}
      <h2 className="mb-3 text-sm font-semibold">Groups</h2>
      <Frame heads={['Group', 'New versions first', 'Update between']}>
        {all.groups.map(g => <Group key={g.group} group={g} set={g => set({ groups: [g] })} />)}
      </Frame>
      <h2 className="mt-8 mb-3 text-sm font-semibold">Computers</h2>
      <Frame heads={['Name', 'Version', 'Since', 'State']}>
        {all.devices.map(d => (
          <TableRow key={d.device}>
            <TableCell className="font-medium">{d.name}</TableCell>
            <TableCell>{d.version || <span className="text-muted-foreground">Not known yet</span>}</TableCell>
            <TableCell className="whitespace-nowrap">{d.since ? time(d.since) : ''}</TableCell>
            <TableCell><DeviceState line={d} newest={all.version ?? ''} /></TableCell>
          </TableRow>
        ))}
      </Frame>
    </div>
  )
}

function DeviceState({ line: d, newest }: { line: UpdateLine; newest: string }) {
  if (d.back && d.version !== d.back.Version) return <StatusPill kind="warn" label={`Went back: ${d.back.Version} ${d.back.Why === 'crashed' ? 'ended again and again' : 'got no connection'}`} />
  if (d.trying) return <StatusPill kind="info" label="Tries the new version" />
  return <StatusPill kind={d.version === newest ? 'ok' : 'idle'} label={d.version === newest ? 'Up to date' : 'Waits for the new version'} />
}

function Group({ group: g, set }: { group: UpdateGroup; set: (g: UpdateGroup) => void }) {
  const any = g.from === g.to
  const hour = (label: string, value: number, change: (h: number) => void) => (
    <select aria-label={`${g.name}: ${label}`} value={value} onChange={e => change(Number(e.target.value))} className="h-8 rounded-md border border-input bg-background px-2 text-sm">
      {HOURS.map(h => <option key={h} value={h}>{clock(h)}</option>)}
    </select>
  )
  return (
    <TableRow>
      <TableCell className="font-medium">{g.name}</TableCell>
      <TableCell><input type="checkbox" aria-label={`${g.name}: new versions first`} checked={g.test} onChange={e => set({ ...g, test: e.target.checked })} /></TableCell>
      <TableCell>
        <div className="flex items-center gap-3 text-sm">
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={any} onChange={e => set({ ...g, from: e.target.checked ? 0 : 20, to: e.target.checked ? 0 : 6 })} />
            Any time
          </label>
          {!any && <>{hour('from', g.from, from => set({ ...g, from }))} and {hour('to', g.to, to => set({ ...g, to }))}</>}
        </div>
      </TableCell>
    </TableRow>
  )
}
