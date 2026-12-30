import { useEffect, useRef, useState } from 'react'
import { AppWindow, Globe, KeyRound, Loader2, Monitor, SquareTerminal } from 'lucide-react'
import { DashboardDialog } from '../components/dashboard/DashboardDialog'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { toast } from '../components/ui/Toast'
import { t } from '../i18n'
import { cn } from '../lib/cn'
import { problemOf, service, type Access, type Device, type Devices, type NewTarget, type Problem, type Seen } from './api'
import { Critical, CriticalLine, GroupField, NEW, RemoveDevice } from './AddDevice'
import { FormDialog, Review, useDraft } from './Changes'
import { ProblemText, where, Notice } from './parts'
import { rt } from './texts'
import { WhoLine } from './Who'

const WEB = [443, 80]
/** What a device can have beside a page, each on one port. */
const SERVICES = [
  { id: 'ssh', usual: 22, icon: SquareTerminal, label: () => `${rt('terminal')} (SSH)` },
  { id: 'rdp', usual: 3389, icon: AppWindow, label: () => `${rt('desktop')} (RDP)` },
  { id: 'vnc', usual: 5900, icon: Monitor, label: () => rt('vnc') },
] as const
type Has = Record<'web' | 'ssh' | 'rdp' | 'vnc', boolean>

/** What somebody pastes from a browser: the address and the port in it. */
function parts(text: string): { address: string; port?: number } {
  if (/^[0-9a-f]*:[0-9a-f:.]*:[0-9a-f:.]*$/i.test(text.trim())) return { address: text.trim().toLowerCase() } // IPv6
  const [, scheme, host, port] = /^(?:(https?):\/\/)?([^/?#]*?)(?::(\d+))?(?:[/?#].*)?$/i.exec(text.trim()) ?? []
  if (!host || !scheme && !port && !text.includes('/')) return { address: text.trim().toLowerCase() }
  return { address: host.replace(/^\[|\]$/g, '').toLowerCase(), port: port ? Number(port) : undefined }
}

/** A device without a program of ours, reached through one that has it: new, or changed, or looked at anew.
 *  It stands in the list once a second person has agreed. Only then the one in between looks there: LookDialog. */
export function TargetDialog({ from: first, through: chosen, device: d, access, kind, onWho, onClose, onDone }: {
  from: Devices; through?: string; device?: Device; access?: Access | null; kind?: React.ReactNode; onWho?: () => void; onClose: () => void; onDone: () => void
}) {
  const ways = first.devices.filter(x => x.ok && !x.target && !x.scanner), before = d?.target
  const draft = useDraft(onDone)
  const [through, setThrough] = useState(before?.through_id || chosen || ways.find(x => x.connected)?.id || '')
  const [name, setName] = useState(d?.name ?? '')
  const [address, setAddress] = useState(before?.address ?? '')
  const [has, setHas] = useState<Has>({ web: before ? before.web.length > 0 : true, ssh: !!before?.ssh, rdp: !!before?.rdp, vnc: !!before?.vnc })
  const other = (id: typeof SERVICES[number]['id'], usual: number) => before?.[id] && before[id] !== usual ? String(before[id]) : ''
  const [ports, setPorts] = useState({ web: before && String(before.web) !== String(WEB) ? before.web.join(', ') : '', ssh: other('ssh', 22), rdp: other('rdp', 3389), vnc: other('vnc', 5900) })
  const [others, setOthers] = useState(Object.values(ports).some(Boolean))
  const [group, setGroup] = useState({ id: d?.group_id ?? ways.find(x => x.id === through)?.group_id ?? first.groups[0]?.id ?? NEW, name: '' })
  const [at, setAt] = useState<'form' | 'remove' | 'critical'>('form')

  const way = first.devices.find(x => x.id === through), names = { name: name.trim(), through: way?.name ?? '' }
  const numbers = (text: string, usual: number[]) => text.trim() ? text.split(/[\s,;]+/).filter(Boolean).map(Number) : usual
  const ready = names.name !== '' && address.trim() !== '' && !!way?.connected && Object.values(has).some(Boolean) && (group.id !== NEW || group.name.trim() !== '')
  const tidy = () => {
    const p = parts(address)
    setAddress(p.address)
    const known = SERVICES.find(x => x.usual === p.port)
    if (known) setHas(x => ({ ...x, [known.id]: true }))
    else if (p.port && !WEB.includes(p.port)) { setPorts(x => ({ ...x, web: String(p.port) })); setOthers(true); setHas(x => ({ ...x, web: true })) }
    return p.address
  }

  const add = () => {
    if (!ready) return
    const typed = tidy()
    if (typed !== address) return // the person sees first what is meant, and presses once more
    const port = (id: typeof SERVICES[number]['id'], usual: number) => has[id] ? numbers(ports[id], [usual])[0] : 0
    const n: NewTarget = { id: d?.id ?? '', through, name: names.name, group: group.id === NEW ? '' : group.id, new_group: group.id === NEW ? group.name.trim() : '', address: typed, web: has.web ? numbers(ports.web, WEB) : [], ssh: port('ssh', 22), rdp: port('rdp', 3389), vnc: port('vnc', 5900) }
    void draft.go(() => service.SetTarget(first.list, n))
  }

  if (at === 'remove' && d) return <RemoveDevice device={d} from={first} onClose={() => setAt('form')} onDone={onDone} />
  if (at === 'critical' && d) return <Critical device={d} list={first.list} access={access ?? null} onClose={() => setAt('form')} onDone={onDone} />
  if (draft.draft) return <Review draft={draft.draft} onBack={draft.back} onDone={onDone} say={<><p>{rt('reviewThis')}</p><p className="mt-1 text-xs">{rt('targetWaits', names)}</p></>} />
  const box = (id: keyof Has, Icon: React.ElementType, label: string, usual: string) => { const on = has[id]; return <div key={id}>
    <label className={cn('flex items-center gap-2 h-9 px-3 leading-tight rounded-md border cursor-pointer transition-colors', on ? 'border-primary/50 bg-primary/10 text-foreground' : 'border-input text-muted-foreground hover:text-foreground')}>
      <input type="checkbox" checked={on} onChange={e => setHas(x => ({ ...x, [id]: e.target.checked }))} className="w-4 h-4 shrink-0 accent-[hsl(var(--primary))]" /><Icon className="w-3.5 h-3.5 shrink-0" /><span className="text-[13px]">{label}</span>
    </label>
    {others && on && <label className="mt-1.5 flex items-center gap-2 font-normal text-muted-foreground">{rt('port')}
      <Input inputMode="numeric" autoComplete="off" aria-label={`${label}: ${rt('port')}`} placeholder={usual} className="h-8 font-mono text-foreground" value={ports[id]} onChange={e => setPorts(x => ({ ...x, [id]: e.target.value }))} /></label>}
  </div> }
  const field = 'mt-1.5'
  return (
    <FormDialog title={d ? rt('changeDevice', { name: d.name }) : rt('addDevice')} ready={ready} draft={draft} params={names} onClose={onClose} onGo={add}
      left={d && <Button variant="ghost" size="sm" onClick={() => setAt('remove')}>{rt('remove')}</Button>}>
      {kind}
      <form className="text-xs font-medium text-foreground" onSubmit={e => { e.preventDefault(); add() }}>
        <p className="font-normal text-sm text-muted-foreground">{d ? rt('targetAgain', names) : rt('targetText')}</p>
        <div className="mt-3 grid grid-cols-2 gap-3">
          <label className="block">{rt('name')}<Input autoFocus autoComplete="off" spellCheck={false} maxLength={80} placeholder="SWITCH-3" className={field} value={name} onChange={e => setName(e.target.value)} /></label>
          <label className="block">{rt('address')}<Input autoComplete="off" spellCheck={false} maxLength={300} placeholder="192.168.1.2" className={cn(field, 'font-mono')} value={address} onChange={e => setAddress(e.target.value)} onBlur={tidy} /></label>
        </div>
        <fieldset className="mt-3">
          <legend>{rt('hasWhat')}</legend>
          <div className="mt-1.5 grid grid-cols-2 gap-x-3 gap-y-2">{box('web', Globe, rt('web'), WEB.join(', '))}{SERVICES.map(x => box(x.id, x.icon, x.label(), String(x.usual)))}</div>
          {!others && <button type="button" className="mt-2 font-normal text-primary hover:underline cursor-pointer" onClick={() => setOthers(true)}>{rt('otherPort')}</button>}
        </fieldset>
        <div className={cn('mt-3 grid gap-3', !d && 'grid-cols-2')}>
          {!d && (
            <label className="block">{rt('throughWhich')}
              <select className="mt-1.5 h-9 w-full rounded-md border border-input bg-background px-3 text-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring" value={through}
                onChange={e => { setThrough(e.target.value); setGroup({ id: ways.find(x => x.id === e.target.value)?.group_id ?? group.id, name: '' }) }}>
                {!through && <option value="" />}
                {ways.map(x => <option key={x.id} value={x.id} disabled={!x.connected}>{x.name}{!x.connected && ` (${rt('notConnected').toLowerCase()})`}</option>)}
              </select>
            </label>
          )}
          <GroupField groups={first.groups} value={group} onChange={setGroup} />
        </div>
        <button type="submit" className="hidden" />
      </form>
      {d && <CriticalLine device={d} oneAdmin={access?.one_admin} onClick={() => setAt('critical')} />}
      {d && onWho && <WhoLine device={d} onClick={onWho} />}
    </FormDialog>
  )
}

/** Once such a device stands in the list: the one in between looks there, and what it finds counts from then on. */
export function LookDialog({ device: d, onClose }: { device: Device; onClose: () => void }) {
  const [asks, setAsks] = useState<Seen | null>(null)
  const [problem, setProblem] = useState<Problem | null>(null)
  const gone = useRef(false) // closed while the other device still looks: then nothing is made fast
  const g = d.target!, names = { name: d.name, through: g.through }
  const keep = async (seen: Seen) => {
    const missing = [g.web.length > 0 && !seen.web && rt('web'), ...SERVICES.map(x => g[x.id] > 0 && !seen[x.id] && x.label())].filter(Boolean).join(', ')
    await service.KeepTarget(d.id, seen.old)
    toast([missing ? rt('addedNot', { ...names, what: missing }) : rt('addedIt', names), seen.at && where(g.address, seen.at)].filter(Boolean).join(' '), missing ? 'warning' : 'success')
    onClose()
  }
  const look = async () => {
    setProblem(null)
    try {
      const seen = await service.LookThere(d.id)
      if (gone.current) return
      // Somebody on that network can answer falsely for a name, so the person sees the address before it counts.
      if (seen.at || seen.plain || seen.old || seen.vnc || seen.same || seen.like || seen.hidden) setAsks(seen)
      else await keep(seen)
    } catch (e) { if (!gone.current) setProblem(problemOf(e)) }
  }
  useEffect(() => { gone.current = false; void look(); return () => { gone.current = true } }, [])
  const danger = asks && (asks.old ? 'old' : asks.plain ? 'plain' : asks.vnc ? 'vnc' : null)
  if (asks) return (
    <DashboardDialog open title={rt(danger ? `${danger}Title` : 'foundTitle', names)} onClose={onClose} footer={<>
      <Button variant="ghost" size="sm" onClick={onClose}>{rt('dontUse')}</Button>
      <Button size="sm" onClick={() => void keep(asks).catch(e => { setProblem(problemOf(e)); setAsks(null) })}>{rt(danger ? 'useIt' : 'useThis')}</Button>
    </>}>
      {asks.at && <>
        <p>{rt('foundText', names)}</p>
        <p className="mt-3 mb-3 px-3 py-2.5 rounded-md border border-border bg-background font-mono text-sm text-foreground break-words selectable">{where(g.address, asks.at)}</p>
      </>}
      {danger && <p>{rt(`${danger}Text`, names)}</p>}
      {asks.same && <div className="mt-3"><Notice><p>{rt('warn.same-address', { name: asks.same })}</p></Notice></div>}
      {asks.like && <div className="mt-3"><Notice><p>{rt('warn.same-certificate', { name: asks.like })}</p></Notice></div>}
      {asks.hidden > 0 && <div className="mt-3"><Notice><p>{rt('warn.hidden', { left: asks.hidden })}</p></Notice></div>}
    </DashboardDialog>
  )
  return (
    <DashboardDialog open title={d.name} onClose={onClose} footer={<>
      <Button variant="ghost" size="sm" onClick={onClose}>{t('common.cancel')}</Button>
      {problem && <Button size="sm" onClick={() => void look()}>{rt('lookAgain')}</Button>}
    </>}>
      {problem ? <><ProblemText problem={problem} params={{ ...names, same: problem.detail }} /><p className="mt-1.5 text-xs">{rt('triesAgain')}</p></>
        : <p role="status" className="flex items-center gap-2.5 px-4 py-3 rounded-lg border border-primary/40 bg-primary/10 text-sm text-foreground"><Loader2 className="w-4 h-4 shrink-0 animate-spin text-primary" />{rt('looking', names)}</p>}
    </DashboardDialog>
  )
}

/** Below a session that was refused because the device identifies itself differently than when it was added. */
export function LookAgain({ onClick }: { onClick: () => void }) {
  return <Button size="sm" variant="outline" onClick={onClick}><KeyRound className="w-3.5 h-3.5" />{rt('lookAgain')}</Button>
}
