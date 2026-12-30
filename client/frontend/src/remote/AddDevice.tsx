import { useContext, useEffect, useState } from 'react'
import { Monitor, Router, ScanLine, Server, ShieldCheck, ShieldPlus, ShieldQuestion } from 'lucide-react'
import { DashboardDialog } from '../components/dashboard/DashboardDialog'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { cn } from '../lib/cn'
import { problemOf, service, type Access, type Device, type Devices, type Draft, type Group, type Line, type Problem, type WaitingDevice } from './api'
import { AskChange, FormDialog, Review, useDraft } from './Changes'
import { AskPermit, Code, Command, dateTime, LocalOnly, Notice, ProblemText, Way } from './parts'
import { TargetDialog } from './Target'
import { rt } from './texts'
import { WhoLine } from './Who'

export const NEW = 'new'

/** The line for a new device, which then stands in the list of those that wait. Or one on which nothing can be
 *  installed: that is reached through another one. */
export function NewLine({ from, onClose, onDone }: { from: Devices; onClose: () => void; onDone: () => void }) {
  const [line, setLine] = useState<Line | null>(null)
  const [kind, setKind] = useState<'linux' | 'windows' | 'other' | 'scanner'>('linux')
  const [withEset, setWithEset] = useState(false)
  const windows = kind === 'windows', scanner = kind === 'scanner', eset = scanner && withEset && !!line?.eset
  const [problem, setProblem] = useState<Problem | null>(null)
  const got = useContext(AskPermit)?.got // with a new permit there is a better line
  useEffect(() => { service.NewLine().then(setLine, e => setProblem(problemOf(e))) }, [got])
  const none = !scanner && !!line?.needs_permit
  const kinds = (
    <div role="radiogroup" className="mt-3 mb-4 grid grid-cols-2 gap-1 p-1 rounded-md bg-secondary/60">
      <Way icon={Server} label={rt('linuxOrMac')} active={kind === 'linux'} onClick={() => setKind('linux')} />
      <Way icon={Monitor} label="Windows" active={windows} onClick={() => setKind('windows')} />
      <Way icon={Router} label={rt('others')} active={kind === 'other'} onClick={() => setKind('other')} />
      <Way icon={ScanLine} label={rt('scanner')} active={scanner} onClick={() => setKind('scanner')} />
    </div>
  )
  if (kind === 'other' && from.devices.some(d => d.ok && !d.target)) return <TargetDialog from={from} kind={kinds} onClose={onClose} onDone={onDone} />
  return (
    <DashboardDialog open wide={eset} title={rt(scanner ? 'scannerAdd' : 'addDevice')} onClose={onClose} footer={<Button size="sm" variant="ghost" onClick={onClose}>{rt('done')}</Button>}>
      {kinds}
      {kind === 'other' ? <p>{rt('othersFirst')}</p> : <>
      {scanner && line?.eset && <div role="radiogroup" className="mb-4 grid grid-cols-2 gap-1 p-1 rounded-md bg-secondary/60">
        <Way icon={ShieldCheck} label={rt('withClam')} active={!eset} onClick={() => setWithEset(false)} />
        <Way icon={ShieldPlus} label={rt('withEset')} active={eset} onClick={() => setWithEset(true)} />
      </div>}
      <div className={cn(eset && 'max-h-[calc(100vh-20rem)] overflow-y-auto pr-2')}>
      {none ? null : eset ? <Eset /> : !(windows && line && !line.windows) && <p>{rt(scanner ? 'scannerText' : windows ? 'lineTextWindows' : 'lineText')}</p>}
      {none ? <ProblemText problem={{ code: 'needs-permit', detail: '' }} /> : line && windows && !line.windows ? <p className="mt-3 text-foreground">{rt('lineWindowsIP')}</p> : line && <><Command key={eset ? 'eset' : kind} text={eset ? line.eset! : scanner ? line.scanner : windows ? line.windows : line.line} /><p className="mt-3 text-xs">{rt('lineUntil', { when: dateTime(line.until) })}</p></>}
      {!none && <p className="mt-3">{rt(scanner ? 'scannerThen' : 'lineThen')}</p>}
      {line?.local_only && !scanner && <LocalOnly />}
      {scanner && <p className="mt-3 text-xs">{rt(eset ? 'esetOwn' : 'scannerOwn')}</p>}</div></>}
      {problem && <div className="mt-3"><ProblemText problem={problem} /></div>}
    </DashboardDialog>
  )
}

/** What the owner of the licence does himself before the line. Nothing of ours loads ESET. */
function Eset() {
  return <>
    <p>{rt('esetText')}</p>
    <ol className="mt-3 list-decimal space-y-2 pl-5">{(['eset1', 'eset2', 'eset3', 'eset4', 'eset5'] as const).map(k => <li key={k}>{rt(k)}</li>)}</ol>
  </>
}

/** Same code, name, group, one touch. from: what the page has shown when the dialog opened. One that was here before takes the place of
 *  its old entry. */
export function AcceptDevice({ device: d, from: { list, groups, devices }, onClose, onDone }: { device: WaitingDevice; from: Devices; onClose: () => void; onDone: () => void }) {
  const [same, setSame] = useState(false)
  const name = d.computer.split('.')[0], mine = devices.filter(x => x.ok && !x.target)
  const twin = mine.find(x => [name, d.computer].some(n => n.toLowerCase() === x.name.toLowerCase()))
  const [is, setIs] = useState(twin?.id ?? '') // '': a new one
  const asks = !!twin || d.apart === 'lost'
  if (!same) return (
    <DashboardDialog open title={rt('sameCode')} onClose={onClose} footer={<>
      <Button variant="ghost" size="sm" onClick={onClose}>{rt('codeOther')}</Button>
      <Button size="sm" onClick={() => setSame(true)}>{rt('same')}</Button>
    </>}>
      <p>{rt('sameCodeText')}</p>
      <Code code={d.code} />
      <p className="mt-3 text-xs">{[d.computer, d.system, d.user, d.address].filter(Boolean).join(' · ')}</p>
      {!!d.apart && d.apart !== 'one' && <p className="mt-1 text-xs text-warning">{rt(`apart.${d.apart}`)}</p>}
      <p className="mt-1 text-xs">{rt('codeWarning')}</p>
    </DashboardDialog>
  )
  const which = asks && (
    <label className="mb-4 block text-xs font-medium text-foreground">{rt('whichOne')}
      <select className="mt-1.5 h-9 w-full rounded-md border border-input bg-background px-3 text-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring" value={is} onChange={e => setIs(e.target.value)}>
        {mine.map(x => <option key={x.id} value={x.id}>{x.name}: {rt('isOld')}</option>)}
        <option value="">{rt('isNew')}</option>
      </select>
    </label>
  )
  if (d.scanner && !is) return <NewScanner device={d} name={name} list={list} which={which} onClose={onClose} onDone={onDone} />
  if (is) return <Replace which={which} make={() => service.ReplaceDevice(list, d.code, is)} onClose={onClose} onDone={onDone} />
  return <Form title={rt('nameDevice')} name={name} group={groups.find(g => g.id === d.group_id)?.id ?? groups[0]?.id ?? NEW} groups={groups} onClose={onClose} onDone={onDone} above={which}
    save={(name, group, newGroup) => service.AddDevice(list, d.code, name, group, newGroup)} />
}

/** A scanner has no group: nobody has a session with it. */
function NewScanner({ device: d, name: first, list, which, onClose, onDone }: { device: WaitingDevice; name: string; list: number; which: React.ReactNode; onClose: () => void; onDone: () => void }) {
  const draft = useDraft(onDone)
  const [name, setName] = useState(first)
  const go = () => { if (name.trim()) void draft.go(() => service.AddDevice(list, d.code, name.trim(), '', '')) }
  if (draft.draft) return <Review draft={draft.draft} onBack={draft.back} onDone={onDone} />
  return (
    <FormDialog title={rt('scannerAdd')} ready={!!name.trim()} draft={draft} onClose={onClose} onGo={go}>
      {which}
      <form onSubmit={e => { e.preventDefault(); go() }}>
        <label className="block text-xs font-medium text-foreground">{rt('name')}<Input autoFocus autoComplete="off" spellCheck={false} maxLength={80} className="mt-1.5" value={name} onChange={e => setName(e.target.value)} /></label>
      </form>
    </FormDialog>
  )
}

function Replace({ which, make, onClose, onDone }: { which: React.ReactNode; make: () => Promise<Draft>; onClose: () => void; onDone: () => void }) {
  const draft = useDraft(onDone)
  if (draft.draft) return <Review draft={draft.draft} onBack={draft.back} onDone={onDone} />
  return <FormDialog title={rt('nameDevice')} draft={draft} onClose={onClose} onGo={() => void draft.go(make)}>{which}<p>{rt('replaceText')}</p></FormDialog>
}

/** The code of a device that was let in among many. */
function CompareNow({ device: d, list, onClose, onDone }: { device: Device; list: number; onClose: () => void; onDone: () => void }) {
  const draft = useDraft(onDone)
  if (draft.draft) return <Review draft={draft.draft} onBack={draft.back} onDone={onDone} />
  return (
    <FormDialog title={`${rt('compare')}: ${d.name}`} label={rt('same')} draft={draft} onClose={onClose} onGo={() => void draft.go(() => service.CompareDevice(list, d.id, d.code!))}>
      <p>{rt('compareNowText', { name: d.name })}</p>
      <Code code={d.code!} />
      <p className="mt-3 text-xs">{rt('codeWarning')}</p>
    </FormDialog>
  )
}

/** What is reached through a device goes with it, and stands in the question. */
export function RemoveDevice({ device: d, from, onClose, onDone }: { device: Device; from: Devices; onClose: () => void; onDone: () => void }) {
  const behind = from.devices.filter(x => x.target?.through_id === d.id), last = d.scanner && !from.devices.some(x => x.scanner && x.id !== d.id)
  return (
    <AskChange danger title={rt('removeDeviceTitle', { name: d.name })} label={rt('remove')} make={() => service.RemoveDevice(from.list, d.id)} onClose={onClose} onDone={onDone}
      say={<><p>{rt('removeDeviceText')}</p>{behind.length > 0 && <p className="mt-3 text-foreground">{rt('removeBehind', { names: behind.map(x => x.name).join(', ') })}</p>}{last && <p className="mt-3 text-foreground">{rt('scannerLast')}</p>}</>} />
  )
}

export function ChangeDevice({ device: d, from, access, onWho, onClose, onDone }: { device: Device; from: Devices; access: Access | null; onWho: () => void; onClose: () => void; onDone: () => void }) {
  const { list, groups } = from
  const [at, setAt] = useState<'form' | 'remove' | 'critical' | 'compare'>('form')
  if (at === 'compare') return <CompareNow device={d} list={list} onClose={() => setAt('form')} onDone={onDone} />
  if (at === 'remove') return <RemoveDevice device={d} from={from} onClose={() => setAt('form')} onDone={onDone} />
  if (at === 'critical') return <Critical device={d} list={list} access={access} onClose={() => setAt('form')} onDone={onDone} />
  return <Form title={rt('changeDevice', { name: d.name })} name={d.name} group={d.group_id} groups={groups} onClose={onClose} onDone={onDone} below={<>
    {d.code ? <NotCompared onClick={() => setAt('compare')} /> : !d.scanner && <CriticalLine device={d} oneAdmin={access?.one_admin} onClick={() => setAt('critical')} />}
    {!d.scanner && <WhoLine device={d} onClick={onWho} />}</>}
    save={(name, group, newGroup) => service.SetDevice(list, d.id, name, group, newGroup)} left={<Button variant="ghost" size="sm" onClick={() => setAt('remove')}>{rt('remove')}</Button>} />
}

const NotCompared = ({ onClick }: { onClick: () => void }) => (
  <div className="mt-4 pt-4 flex items-start gap-3 border-t border-border">
    <ShieldQuestion className="w-4 h-4 mt-0.5 shrink-0 text-warning" />
    <div className="min-w-0 flex-1"><p className="text-sm font-medium text-foreground">{rt('notCompared')}</p><p className="mt-0.5 text-xs">{rt('notComparedText')}</p></div>
    <Button type="button" variant="outline" size="sm" onClick={onClick}>{rt('compareNow')}</Button>
  </div>
)

/** In the dialog of a device: whether others have to agree to each connection. */
export function CriticalLine({ device: d, oneAdmin, onClick }: { device: Device; oneAdmin?: boolean; onClick: () => void }) {
  return (
    <div className="mt-4 pt-4 flex items-start gap-3 border-t border-border">
      <ShieldCheck className={cn('w-4 h-4 mt-0.5 shrink-0', d.critical ? 'text-warning' : 'text-muted-foreground')} />
      <div className="min-w-0 flex-1"><p className="text-sm font-medium text-foreground">{rt('critical')}</p>
        <p className="mt-0.5 text-xs">{oneAdmin ? rt('criticalTwo') : !d.critical ? rt('criticalNot') : d.critical === 1 ? rt('criticalNow1') : rt('criticalNow', { n: d.critical })}</p></div>
      {!oneAdmin && <Button type="button" variant="outline" size="sm" onClick={onClick}>{rt('change')}</Button>}
    </div>
  )
}

const MOST = 3
/** Marks a device, or takes the mark away. There has to be one person more than are asked. */
export function Critical({ device: d, list, access, onClose, onDone }: { device: Device; list: number; access: Access | null; onClose: () => void; onDone: () => void }) {
  const draft = useDraft(onDone), people = access?.confirm ?? 0, most = Math.min(MOST, people - 1)
  const [others, setOthers] = useState(d.critical || 1)
  if (draft.draft) return <Review draft={draft.draft} onBack={draft.back} onDone={onDone} />
  return (
    <FormDialog title={`${rt('critical')}: ${d.name}`} ready={others !== (d.critical ?? 0)} draft={draft} onClose={onClose} onGo={() => void draft.go((): Promise<Draft> => service.SetCritical(list, d.id, others))}>
      <p>{rt('criticalText')}</p>
      <p className="mt-4 text-xs font-medium text-foreground">{rt('criticalHow')}</p>
      <div role="radiogroup" aria-label={rt('criticalHow')} className="mt-1.5 grid grid-cols-4 gap-1 p-1 rounded-md bg-secondary/60">
        {[0, 1, 2, 3].map(n => (
          <button key={n} type="button" role="radio" aria-checked={others === n} disabled={n > most && n > (d.critical ?? 0)} onClick={() => setOthers(n)}
            className={cn('h-8 rounded text-[13px] font-medium transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed', others === n ? 'bg-card text-foreground shadow-sm' : 'hover:text-foreground')}>{n || rt('criticalNone')}</button>
        ))}
      </div>
      {most < MOST && <p className="mt-2 text-xs">{rt('criticalFew', { k: people, n: Math.max(most, 0) })}</p>}
      {d.target && others > 0 && <div className="mt-4"><Notice><p>{rt('criticalThrough', { through: d.target.through, name: d.name })}</p></Notice></div>}
    </FormDialog>
  )
}

function Form({ title, name: first, group: before, groups, save, left, above, below, onClose, onDone }: {
  title: string; name: string; group: string; groups: Group[]; save: (name: string, group: string, newGroup: string) => Promise<Draft>; left?: React.ReactNode; above?: React.ReactNode; below?: React.ReactNode; onClose: () => void; onDone: () => void
}) {
  const draft = useDraft(onDone)
  const [name, setName] = useState(first)
  const [{ id: group, name: newGroup }, setGroup] = useState({ id: before, name: '' })
  const ready = name.trim() !== '' && (group !== NEW || newGroup.trim() !== '')
  const go = () => { if (ready) void draft.go(() => save(name.trim(), group === NEW ? '' : group, group === NEW ? newGroup.trim() : '')) }
  if (draft.draft) return <Review draft={draft.draft} onBack={draft.back} onDone={onDone} />
  return (
    <FormDialog title={title} ready={ready} draft={draft} onClose={onClose} onGo={go} left={left}>
      {above}
      <form className="pt-1.5 text-xs font-medium text-foreground" onSubmit={e => { e.preventDefault(); go() }}>
        <label className="block">{rt('name')}<Input autoFocus autoComplete="off" spellCheck={false} maxLength={80} className="mt-1.5" value={name} onChange={e => setName(e.target.value)} /></label>
        <div className="mt-4 space-y-4"><GroupField groups={groups} value={{ id: group, name: newGroup }} onChange={setGroup} /></div>
        <p className="mt-3 font-normal text-muted-foreground">{group === NEW ? rt('groupNewText') : rt('groupText')}</p>
        <button type="submit" className="hidden" />
      </form>
      {below}
    </FormDialog>
  )
}

/** The group of a device: one that is there, or a new one with a name. */
export function GroupField({ groups, value: v, onChange }: { groups: Group[]; value: { id: string; name: string }; onChange: (v: { id: string; name: string }) => void }) {
  return <>
    <label className="block">{rt('group')}
      <select className="mt-1.5 h-9 w-full rounded-md border border-input bg-background px-3 text-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring" value={v.id} onChange={e => onChange({ ...v, id: e.target.value })}>
        {groups.map(g => <option key={g.id} value={g.id}>{g.name}</option>)}
        <option value={NEW}>{rt('groupNew')}…</option>
      </select>
    </label>
    {v.id === NEW && <label className="block col-span-full">{rt('groupName')}<Input autoComplete="off" maxLength={80} className="mt-1.5" value={v.name} onChange={e => onChange({ ...v, name: e.target.value })} /></label>}
  </>
}
