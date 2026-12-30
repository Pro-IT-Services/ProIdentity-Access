import { useEffect, useState } from 'react'
import { Eye, EyeOff, FolderPlus, Hourglass, KeyRound, Laptop, Loader2, Pencil, ShieldAlert, ShieldCheck, Smartphone, UserPlus, Users } from 'lucide-react'
import { DashboardDialog } from '../components/dashboard/DashboardDialog'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { cn } from '../lib/cn'
import { confirmLine, lonely, problemOf, service, signs, type Access, type Device, type Devices, type Draft, type Grant, type Group, type Key, type Known, type Limited, type NewKey, type Person, type Problem, type Rights, type Role, type Rule } from './api'
import { AskChange, FormDialog, kindsText, Review, ruleText, useDraft } from './Changes'
import { LessSecure } from './Codes'
import { Recover, RemoveKey, RemovePhone } from './Keys'
import { Code, Command, dateTime, inside, Notice, oneAdminThen, ProblemText, roleOr } from './parts'
import { t } from '../i18n'
import { rt } from './texts'
import { RemoveRule, RuleForm, RuleLine } from './Who'

type Dialog = { person: Person } | { role: Role; known: boolean } | { group: Group | null } | 'invite' | 'role' | 'quiet' | 'checked' | 'how-many' | 'codes' | 'recover' | { computer: Key; of: Person } | { remove: Key; of: Person } | { phone: Key; of: Person } | { compare: Key; of: Person } | { end: Limited; of: Person } | { rule: OnDevice; remove: boolean; list: number }
/** A rule with its device. */
interface OnDevice { rule: Rule; device: Device }

/** Who may what: only for people who may confirm it. Whatever gives something needs a second one of them, unless there is one admin. */
export function RightsPage({ access: a, load }: { access: Access; load: () => Promise<void> }) {
  // A dialog stays with the list that the person has seen when it opened, also if a newer one comes.
  const [shown, setShown] = useState<{ open: Dialog; access: Access } | null>(null)
  const open = shown?.open, before = shown?.access ?? a
  const setOpen = (open: Dialog) => setShown({ open, access: a })
  const goOn = (open: Dialog) => setShown({ open, access: before })
  const done = () => { void load(); setShown(null) }
  // The rules stand at their devices. They are asked for as often as the rights.
  const [there, setThere] = useState<Devices | null>(null)
  const [problem, setProblem] = useState<Problem | null>(null)
  useEffect(() => { service.Devices().then(x => { setThere(x); setProblem(null) }, e => setProblem(problemOf(e))) }, [a])
  const devices = there?.devices ?? []
  const rulesOf = (...who: string[]): OnDevice[] => devices.flatMap(device => (device.rules ?? []).filter(r => who.includes(r.who.id)).map(rule => ({ rule, device })))
  const rulesHere = (...who: string[]) => <RuleList list={rulesOf(...who)} onChange={rule => goOn({ rule, remove: false, list: there!.list })} onRemove={rule => goOn({ rule, remove: true, list: there!.list })} />
  const words = (who: string, r: Rights & { limited?: Limited[]; keys?: Key[]; computers?: Key[] }) => {
    const says = devices.filter(d => d.rules?.some(x => x.yes.some(y => y.id === who))).map(d => d.name)
    return [r.computers?.length && !r.keys?.length && rt('confirmsByCode'), r.manages && rt('mayConfirm'), r.recordings && rt('maySeeRecordings'), r.alone && inside(rt('aloneRight')), ...grants(r.groups, a.groups), ...rulesOf(who).map(x => `${x.device.name}: ${ruleText(x.rule.kinds, x.rule.ask, x.rule.yes)}`), ...(r.limited ?? []).map(limitedText), says.length > 0 && rt('agreesFor', { names: says.join(', ') })].filter(Boolean).join(' · ') || rt('mayNothing')
  }
  const alone = lonely(a) // and never was there a second one

  return (
    <div className="max-w-3xl mx-auto px-6 py-5 space-y-8">
      {problem && <ProblemText problem={problem} />}
      {alone ? (
        <section aria-label={rt('secondTitle')} className="flex items-start gap-3 px-4 py-4 rounded-lg border border-primary/40 bg-primary/10">
          <Users className="w-4 h-4 mt-0.5 shrink-0 text-primary" />
          <div><h2 className="text-sm font-semibold">{rt('secondTitle')}</h2><p className="mt-1 text-sm text-muted-foreground">{rt('secondText')}</p>
            <Button size="sm" className="mt-3" onClick={() => setOpen('invite')}><UserPlus className="w-3.5 h-3.5" />{rt('letSomebodyIn')}</Button></div>
        </section>
      ) : a.one_admin ? null : !a.colleague ? <Notice><p>{rt('oneLeft')}</p><Button size="sm" className="mt-2" onClick={() => setOpen('recover')}>{rt('recoverOpen')}</Button></Notice> : null}

      {!alone && <Section title={rt('howMany2')}>
        {[<Line key="how-many" icon={Users} name="" words={!a.one_admin ? `${rt('howManyTwo')}${a.confirm === 2 ? ` ${rt('twoPeople')}` : ''}` : rt(a.colleague ? 'howManyOne' : 'howManyAlone')} action={a.colleague && <Button size="sm" variant="ghost" onClick={() => setOpen('how-many')}>{rt(a.one_admin ? 'chooseTwo' : 'chooseOne')}</Button>} />]}
      </Section>}

      <Section title={rt('people')} action={!alone && <Button size="sm" variant="outline" onClick={() => setOpen('invite')}><UserPlus className="w-3.5 h-3.5" />{rt('letSomebodyIn')}</Button>}>
        {a.people.map(p => (
          <Line key={p.id} icon={Users} name={p.username} more={[p.name, p.me && rt('you')].filter(Boolean).join(' · ')} words={words(`person:${p.id}`, p)}
            action={<Button size="sm" variant="ghost" onClick={() => setOpen({ person: p })} aria-label={`${rt('change')}: ${p.username}`}>{rt('change')}</Button>} />
        ))}
      </Section>

      <Section title={rt('roles')} action={!alone && <Button size="sm" variant="outline" onClick={() => setOpen('role')}>{rt('roleAdd')}</Button>} empty={rt('noRoles')}>
        {a.roles.map(r => (
          <Line key={r.id} icon={Users} name={r.name} more={r.people.join(', ')} words={words(`role:${r.id}`, r)}
            action={<Button size="sm" variant="ghost" onClick={() => setOpen({ role: r, known: false })} aria-label={`${rt('change')}: ${r.name}`}>{rt('change')}</Button>} />
        ))}
      </Section>

      <Section title={rt('groups')} action={!alone && <Button size="sm" variant="outline" onClick={() => setOpen({ group: null })}><FolderPlus className="w-3.5 h-3.5" />{rt('groupNew')}</Button>}>
        {a.groups.map(g => (
          <Line key={g.id} name={g.name} words={g.unscanned ? rt(a.checked ? 'alsoUnchecked' : 'unscanned') : undefined} action={!alone && <Button size="sm" variant="ghost" onClick={() => setOpen({ group: g })} aria-label={`${rt('change')}: ${g.name}`}><Pencil className="w-3.5 h-3.5" />{rt('change')}</Button>} />
        ))}
      </Section>

      <Section title={rt('codesTitle')}>
        {[<Line key="codes" icon={Smartphone} name="" words={rt(a.codes ? 'codesOn' : 'codesOff')} action={!alone && <Button size="sm" variant="ghost" onClick={() => setOpen('codes')} aria-label={`${rt(a.codes ? 'switchOff' : 'allow')}: ${rt('codesTitle')}`}>{rt(a.codes ? 'switchOff' : 'allow')}</Button>} />]}
      </Section>

      <Section title={rt('checkFiles')}>
        {[<Line key="checked" icon={a.checked && a.scanners ? ShieldCheck : ShieldAlert} name="" words={rt(!a.checked ? a.scanners ? 'checkOff' : 'checkNone' : a.scanners ? 'checkOn' : 'checkNoScanner')} action={!alone && (a.checked || !!a.scanners) && <Button size="sm" variant="ghost" onClick={() => setOpen('checked')} aria-label={`${rt(a.checked ? 'switchOff' : 'switchOn')}: ${rt('checkFiles')}`}>{rt(a.checked ? 'switchOff' : 'switchOn')}</Button>} />]}
      </Section>

      <Section title={rt('liveNotice')}>
        {[<Line key="quiet" icon={a.quiet ? EyeOff : Eye} name="" words={rt(a.quiet ? 'noticeOff' : 'noticeOn')} action={!alone && <Button size="sm" variant="ghost" onClick={() => setOpen('quiet')} aria-label={`${rt(a.quiet ? 'switchOn' : 'switchOff')}: ${rt('liveNotice')}`}>{rt(a.quiet ? 'switchOn' : 'switchOff')}</Button>} />]}
      </Section>

      {open === 'invite' ? <Invite onClose={done} />
        : open === 'recover' ? <Recover access={before} load={load} onClose={done} />
        : open === 'how-many' ? <AskChange make={() => service.SetOneAdmin(before.list, !before.one_admin)} onClose={done} onDone={done}
          say={<p>{before.one_admin ? rt('reviewThis') : oneAdminThen(before.people)}</p>} />
        : open === 'codes' ? <AskChange make={() => service.SetCodes(before.list, !before.codes)} say={before.codes ? undefined : <LessSecure />} onClose={done} onDone={done} />
        : open && typeof open === 'object' && 'computer' in open ? <AskChange danger title={rt('removeComputerTitle', { name: open.computer.model })} label={rt('remove')} say={<p>{rt('removeComputerText')}</p>} make={() => service.RemoveComputer(before.list, open.of.id, open.computer.id)} onClose={done} onDone={done} />
        : open === 'checked' ? <AskChange danger={before.checked} make={() => service.SetChecked(before.list, !before.checked)} onClose={done} onDone={done} />
        : open === 'quiet' ? <AskChange make={() => service.SetQuiet(before.list, !before.quiet)} onClose={done} onDone={done} />
        : open === 'role' ? <ChooseRole access={before} onClose={done} onChosen={role => goOn({ role, known: true })} />
        : open && 'compare' in open ? <ComparePhone phone={open.compare} person={open.of} access={before} onClose={done} />
        : open && 'phone' in open ? <RemovePhone phone={open.phone} person={open.of} access={before} onClose={done} />
        : open && 'end' in open ? <AskChange danger label={rt('endLimited')} make={() => service.EndLimited(before.list, open.of.id, open.end.device)} onClose={done} onDone={done} />
        : open && 'rule' in open ? open.remove ? <RemoveRule rule={open.rule.rule} list={open.list} onClose={done} onDone={done} /> : <RuleForm device={open.rule.device} rule={open.rule.rule} list={open.list} access={before} onClose={done} onDone={done} />
        : open && 'person' in open ? <ChangePerson rules={rulesHere(`person:${open.person.id}`, ...rolesOf(before, open.person).map(r => `role:${r.id}`))} person={open.person} access={before} onClose={done} onDone={done} onRemoveKey={k => goOn({ remove: k, of: open.person })} onRemoveComputer={k => goOn({ computer: k, of: open.person })} onRemovePhone={k => goOn({ phone: k, of: open.person })} onComparePhone={k => goOn({ compare: k, of: open.person })} onEnd={end => goOn({ end, of: open.person })} />
        : open && 'role' in open ? <ChangeRole rules={rulesHere(`role:${open.role.id}`)} role={open.role} known={open.known} access={before} onClose={done} onDone={done} />
        : open && 'group' in open ? <ChangeGroup checked={before.checked} group={open.group} list={before.list} critical={!before.one_admin} onClose={done} onDone={done} />
        : open && <RemoveKey k={open.remove} person={open.of.id} list={before.list} onClose={done} />}
    </div>
  )
}

const limitedText = (l: Limited) => `${l.name} ${rt('accessUntil', { when: dateTime(l.until) })}: ${kindsText(l.kinds) ?? l.kinds.join(', ')}`

const rolesOf = (a: Access, p: Person) => a.roles.filter(r => r.people.includes(p.username))

/** What somebody may do on single devices, in the window of the person or of the role. */
function RuleList({ list, onChange, onRemove }: { list: OnDevice[]; onChange: (x: OnDevice) => void; onRemove: (x: OnDevice) => void }) {
  if (!list.length) return null
  return <section aria-label={rt('onlyDevices')} className="mt-3 pt-3 border-t border-border">
    <h3 className="text-xs font-medium text-foreground">{rt('onlyDevices')}</h3>
    <ul className="mt-1.5 max-h-40 overflow-y-auto rounded-md border border-border divide-y divide-border">{list.map(x => <RuleLine key={x.rule.id} rule={x.rule} on={x.device.name} onChange={() => onChange(x)} onRemove={() => onRemove(x)} />)}</ul>
  </section>
}

const grants = (list: Grant[], groups: Group[]) => list.map(g => {
  const kinds = [g.terminal && rt('kindTerminal'), (g.screen || g.see) && screenWords(g), g.web && rt('web'), g.desktop && rt('desktop'), (g.copy_to || g.copy_from) && `${rt('files')} (${inside(rt(FILES[whichFiles(g)]))})`, g.watch && rt('kindWatch')].filter(Boolean).join(', ')
  return `${groups.find(x => x.id === g.group)?.name ?? ''}: ${kinds}`
})

/** The right to a screen is one of these: whoever may control it also sees it. */
const SCREENS: [Pick<Grant, 'screen' | 'see' | 'direct'>, 'screenNo' | 'screenSee' | 'screenControl' | 'screenSeeDirect' | 'screenControlDirect'][] = [
  [{ screen: false, see: false, direct: false }, 'screenNo'],
  [{ screen: false, see: true, direct: false }, 'screenSee'],
  [{ screen: true, see: false, direct: false }, 'screenControl'],
  [{ screen: false, see: true, direct: true }, 'screenSeeDirect'],
  [{ screen: true, see: false, direct: true }, 'screenControlDirect'],
]
const which = (g?: Grant) => !g || !g.screen && !g.see ? 0 : (g.screen ? 2 : 1) + (g.direct ? 2 : 0)
const screenWords = (g: Grant) => `${rt('screen')} (${rt(SCREENS[which(g)][1])})`

/** The number has 1 for "to the device" and 2 for "from it". */
const FILES = ['filesNo', 'filesTo', 'filesFrom', 'filesBoth'] as const
const whichFiles = (g?: Grant) => g ? Number(g.copy_to) + 2 * Number(g.copy_from) : 0
/** Copying belongs to a terminal, to a screen that somebody controls or to a Remote Desktop. */
const copies = (g?: Grant) => !!g && (g.terminal || g.screen || g.desktop)

function Section({ title, action, empty, children }: { title: string; action?: React.ReactNode; empty?: string; children: React.ReactNode[] }) {
  return (
    <section aria-label={title}>
      <div className="flex items-center justify-between min-h-8 mb-2"><h2 className="text-sm font-semibold">{title}</h2>{action}</div>
      {children.length ? <ul className="rounded-lg border border-border bg-card/60 divide-y divide-border">{children}</ul> : <p className="text-xs text-muted-foreground">{empty}</p>}
    </section>
  )
}

function Line({ icon: Icon, strong, name, more, words, action }: { icon?: React.ElementType; strong?: boolean; name: string; more?: string; words?: string; action: React.ReactNode }) {
  return (
    <li className={cn('flex items-center gap-3 px-4 py-2.5', strong && 'bg-primary/10')}>
      {Icon && <Icon className={cn('w-4 h-4 shrink-0', strong ? 'text-primary' : 'text-muted-foreground')} />}
      <div className="min-w-0 flex-1">
        {name && <p className="text-sm truncate"><span className="font-semibold">{name}</span>{more && <span className="text-muted-foreground"> · {more}</span>}</p>}
        {words && <p className={cn('text-muted-foreground', name ? 'mt-0.5 text-xs' : 'text-sm')}>{words}</p>}
      </div>
      {action}
    </li>
  )
}

/** Rights on groups of devices, and for a person the three others. noKey: this person has only a phone. me: it is this person.
 *  second: the second one who may confirm changes, and nothing else goes before that. first: there is no second one yet, and
 *  this person could only become it with a new key, whose code somebody types on the server. */
function RightsForm({ value: v, onChange, access: a, person, noKey, me, second, first }: { value: Rights; onChange: (v: Rights) => void; access: Access; person?: boolean; noKey?: boolean; me?: boolean; second?: boolean; first?: boolean }) {
  const sees = a.recordings && !noKey
  const none = { terminal: false, watch: false, ...SCREENS[0][0], web: false, desktop: false, copy_to: false, copy_from: false }
  const set = (group: string, change: Partial<Grant>) => {
    const now = { ...(v.groups.find(g => g.group === group) ?? { group, ...none }), ...change }
    if (!copies(now)) now.copy_to = now.copy_from = false
    onChange({ ...v, groups: [...v.groups.filter(g => g.group !== group), now].filter(g => g.terminal || g.watch || g.screen || g.see || g.web || g.desktop) })
  }
  const head = 'pb-1.5 px-1 font-medium'
  return (
    <div className="mt-4 text-foreground">
      <table className="w-full text-sm">
        <thead><tr className="text-xs text-muted-foreground"><th className="pb-1.5 text-left font-medium">{rt('group')}</th><th className={head}>{rt('kindTerminal')}</th><th className={head}>{rt('screen')}</th><th className={head}>{rt('files')}</th><th className={head} title={rt('webRight')}>{rt('web')}</th><th className={head} title={rt('desktopRight')}>{rt('desktop')}</th><th className={head}>{rt('kindWatch')}</th></tr></thead>
        <tbody>
          {a.groups.map(g => {
            const now = v.groups.find(x => x.group === g.id)
            return (
              <tr key={g.id} className="border-t border-border">
                <td className="py-2 pr-2 break-words">{g.name}</td>
                <td className="text-center"><Check label={`${g.name}: ${rt('kindTerminal')}`} checked={!!now?.terminal} onChange={terminal => set(g.id, { terminal })} /></td>
                <td className="py-1.5 px-1"><Choice label={`${g.name}: ${rt('screen')}`} value={which(now)} onChange={n => set(g.id, SCREENS[n][0])} names={SCREENS.map(([, name]) => rt(name))} /></td>
                <td className="py-1.5 px-1"><Choice label={`${g.name}: ${rt('files')}`} disabled={!copies(now)} value={whichFiles(now)} onChange={n => set(g.id, { copy_to: (n & 1) > 0, copy_from: (n & 2) > 0 })} names={FILES.map(name => rt(name))} /></td>
                <td className="text-center"><Check label={`${g.name}: ${rt('web')}`} checked={!!now?.web} onChange={web => set(g.id, { web })} /></td>
                <td className="text-center"><Check label={`${g.name}: ${rt('desktop')}`} checked={!!now?.desktop} onChange={desktop => set(g.id, { desktop })} /></td>
                <td className="text-center"><Check label={`${g.name}: ${rt('kindWatch')}`} checked={!!now?.watch} onChange={watch => set(g.id, { watch })} /></td>
              </tr>
            )
          })}
        </tbody>
      </table>
      {v.groups.some(g => g.direct) && <p className="mt-2 text-xs text-muted-foreground">{rt('directText')}</p>}
      {person && (
        <div className="mt-3 pt-3 border-t border-border space-y-2.5">
          <label className={cn('flex items-start gap-2.5', !second && !first && 'cursor-pointer')}><Check checked={v.manages} disabled={second || first} onChange={manages => onChange({ ...v, manages })} />
            <span>{rt('confirmRight')}<span className="block text-xs text-muted-foreground">{rt(second ? 'secondMust' : first ? 'secondNew' : noKey ? 'confirmRightPhone' : a.one_admin ? 'confirmRightOne' : 'confirmRightText')}</span></span></label>
          <label className={cn('flex items-start gap-2.5', sees ? 'cursor-pointer' : 'opacity-60')}><Check checked={v.recordings} disabled={!sees} onChange={recordings => onChange({ ...v, recordings })} />
            <span>{rt('recordingsRight')}<span className="block text-xs text-muted-foreground">{rt(sees ? 'recordingsRightText' : noKey ? 'recordingsRightKey' : 'recordingsRightNot')}</span></span></label>
          {!noKey && !second && !a.one_admin && <label className={cn('flex items-start gap-2.5', me && !v.alone ? 'opacity-60' : 'cursor-pointer')}><Check checked={!!v.alone} disabled={me && !v.alone} onChange={alone => onChange({ ...v, alone })} />
            <span>{rt('aloneRight')}<span className="block text-xs text-muted-foreground">{rt(me && !v.alone ? 'aloneRightSelf' : 'aloneRightText')}</span></span></label>}
        </div>
      )}
    </div>
  )
}

function Choice({ label, value, names, disabled, onChange }: { label: string; value: number; names: string[]; disabled?: boolean; onChange: (n: number) => void }) {
  return (
    <select aria-label={label} value={value} disabled={disabled} onChange={e => onChange(Number(e.target.value))}
      className="h-8 min-w-full rounded-md border border-input bg-background px-1.5 text-xs focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50">
      {names.map((name, i) => <option key={i} value={i}>{name}</option>)}
    </select>
  )
}

function Check({ label, checked, disabled, onChange }: { label?: string; checked: boolean; disabled?: boolean; onChange: (on: boolean) => void }) {
  return <input type="checkbox" aria-label={label} checked={checked} disabled={disabled} onChange={e => onChange(e.target.checked)} className="mt-0.5 w-4 h-4 shrink-0 accent-[hsl(var(--primary))]" />
}

/** Rights for somebody whose key or phone is new. */
const nothing: Rights = { manages: false, recordings: false, groups: [] }

/** The code by phone or in person, then what the colleague may do, then one touch. now: what the server says meanwhile.
 *  As long as there was no second person, this one is it, and somebody types the code on the server, too. */
export function ConfirmKey({ asked: k, access: a, now, load, onClose, onDone }: { asked: NewKey; access: Access; now: Access; load: () => Promise<void>; onClose: () => void; onDone: () => void }) {
  const draft = useDraft(onDone), second = lonely(a), me = a.people.find(p => p.me)
  const [same, setSame] = useState(false)
  const before = a.people.find(p => p.id === k.person)
  const [give, setGive] = useState<Rights>(second ? { manages: true, recordings: a.recordings, groups: before?.groups.length ? before.groups : me?.groups ?? [] }
    : { manages: before?.manages ?? false, recordings: a.recordings && (before?.recordings ?? false), alone: before?.alone, groups: before?.groups ?? [] })
  useEffect(() => { if (draft.problem?.code === 'other-request') void load() }, [draft.problem])
  if (!same) return (
    <DashboardDialog open title={rt(k.by_code ? 'compareComputer' : 'compareTitle', { name: k.username })} onClose={onClose} footer={<>
      <Button variant="ghost" size="sm" onClick={onClose}>{rt('codeOther')}</Button>
      <Button size="sm" onClick={() => setSame(true)}>{rt('same')}</Button>
    </>}>
      <p>{rt('compareText', { name: k.username })}</p>
      <Code code={k.code} />
      <p className="mt-3 text-xs">{[...new Set([k.name, k.computer, k.model])].filter(Boolean).join(' · ')}</p>
      {k.by_code && <div className="mt-3"><Notice><p>{rt('byCodeNote', { name: k.username })}</p></Notice></div>}
      <p className="mt-1 text-xs">{rt('codeWarning')}</p>
      {k.several && <div className="mt-3"><Notice><p>{rt('severalKeys', { name: k.username })}</p></Notice></div>}
      {k.before && <div className="mt-3"><Notice><p>{rt('replaces', { name: k.username })}</p></Notice></div>}
    </DashboardDialog>
  )
  if (second && !now.waiting.find(w => w.code === k.code)?.root) return (
    <DashboardDialog open title={rt('confirmTitle')} onClose={onClose} footer={<Button variant="ghost" size="sm" onClick={onClose}>{rt('done')}</Button>}>
      <p>{rt('rootText')}</p>
      <Command text={confirmLine(k.code, now.docker)} />
      <p role="status" className="mt-3 flex items-center gap-2 text-xs"><Loader2 className="w-3.5 h-3.5 animate-spin" />{rt('confirmWaiting')}</p>
    </DashboardDialog>
  )
  if (draft.draft) return <Review draft={draft.draft} onBack={draft.back} onDone={onDone} />
  return (
    <FormDialog wide="table" title={rt('mayWhatTitle', { name: k.username })} draft={draft} onClose={onClose} onGo={() => void draft.go(() => service.ConfirmKey(a.list, k, give))}>
      <RightsForm person second={second} me={!!before?.me} value={give} onChange={setGive} access={a} />
    </FormDialog>
  )
}

/** The same for a phone, but the code needn't be compared, unless something speaks for a stranger's phone. Then it stands there with a mark. For
 *  somebody who is in the list there is nothing else to say. */
export function ConfirmPhone({ asked: k, access: a, load, onClose, onDone }: { asked: NewKey; access: Access; load: () => Promise<void>; onClose: () => void; onDone: () => void }) {
  const draft = useDraft(onDone), known = a.people.some(p => p.id === k.person)
  const [next, setNext] = useState(false)
  const [compared, setCompared] = useState(false), must = !!k.several || !!k.reset || !!a.people.find(p => p.id === k.person)?.me // one admin, the own phone: nobody else looks
  const [give, setGive] = useState<Rights>(nothing)
  useEffect(() => { if (draft.problem?.code === 'other-request') void load() }, [draft.problem])
  const go = () => void draft.go(() => service.ConfirmPhone(a.list, k, compared, give))
  if (draft.draft) return <Review draft={draft.draft} onBack={draft.back} onDone={onDone} />
  if (known || !next) return (
    <DashboardDialog open title={rt('comparePhoneTitle', { name: k.username })} onClose={onClose} footer={<>
      <Button variant="ghost" size="sm" onClick={onClose}>{t('common.cancel')}</Button>
      <Button size="sm" disabled={draft.busy || must && !compared} onClick={() => known ? go() : setNext(true)}>{rt('goOnStep')}</Button>
    </>}>
      <p>{rt('addPhoneText', { name: k.username })}</p>
      <p className="mt-1 text-xs">{[k.name, k.computer].filter(Boolean).join(' · ')}</p>
      <label className="mt-4 flex items-start gap-2.5 text-foreground cursor-pointer">
        <input type="checkbox" className="mt-0.5 w-4 h-4 shrink-0 accent-[hsl(var(--primary))]" checked={compared} onChange={e => setCompared(e.target.checked)} />{rt(must ? 'comparedIt' : 'comparedToo')}
      </label>
      <p className="mt-2 text-xs">{rt('comparePhoneText', { name: k.username })}</p>
      <Code code={k.code} />
      {k.several && <div className="mt-3"><Notice><p>{rt('severalPhones', { name: k.username })}</p></Notice></div>}
      {k.reset && <div className="mt-3"><Notice><p>{rt('resetPhone')}</p></Notice></div>}
      {draft.problem && <div className="mt-4"><ProblemText problem={draft.problem} /></div>}
    </DashboardDialog>
  )
  return (
    <FormDialog wide="table" title={rt('mayWhatTitle', { name: k.username })} draft={draft} onClose={onClose} onGo={go}>
      <RightsForm person noKey value={give} onChange={setGive} access={a} />
    </FormDialog>
  )
}

/** For a phone that counts already. */
function ComparePhone({ phone: k, person: p, access: a, onClose }: { phone: Key; person: Person; access: Access; onClose: () => void }) {
  return (
    <AskChange title={rt('comparePhoneTitle', { name: p.username })} label={rt('same')} make={() => service.ComparePhone(a.list, p.id, k.id, k.code)} onClose={onClose} onDone={onClose}
      say={<><p>{rt('comparePhoneText', { name: p.username })}</p><Code code={k.code} /><p className="mt-3 text-xs">{rt('phoneDiffers')}</p></>} />
  )
}

function ChangePerson({ rules, person: p, access: a, onClose, onDone, onRemoveKey, onRemoveComputer, onRemovePhone, onComparePhone, onEnd }: { rules: React.ReactNode; onRemoveComputer: (k: Key) => void; person: Person; access: Access; onClose: () => void; onDone: () => void; onRemoveKey: (k: Key) => void; onRemovePhone: (k: Key) => void; onComparePhone: (k: Key) => void; onEnd: (l: Limited) => void }) {
  const draft = useDraft(onDone)
  const [give, setGive] = useState<Rights>({ manages: p.manages, recordings: p.recordings, alone: p.alone, groups: p.groups })
  const [removing, setRemoving] = useState(false)
  if (removing) return <AskChange danger title={rt('removePersonTitle', { name: p.username })} label={rt('remove')} make={() => service.RemovePerson(a.list, p.id)} onClose={() => setRemoving(false)} onDone={onDone} />
  if (draft.draft) return <Review draft={draft.draft} onBack={draft.back} onDone={onDone} />
  return (
    <FormDialog wide="table" title={rt('mayWhatTitle', { name: p.username })} draft={draft} onClose={onClose} onGo={() => void draft.go(() => service.SetPerson(a.list, p.id, give))}
      left={!p.me && <Button variant="ghost" size="sm" onClick={() => setRemoving(true)}>{rt('remove')}</Button>}>
      <RightsForm person noKey={!signs(p)} me={p.me} first={lonely(a) && !p.manages} value={give} onChange={setGive} access={a} />
      {rolesOf(a, p).filter(r => r.groups.length).map(r => <p key={r.id} className="mt-3 text-xs">{roleOr({ name: r.name, role: true })}: {grants(r.groups, a.groups).join(' · ')}</p>)}
      {rules}
      {(!!p.limited?.length || !p.me && (p.keys.length > 1 || !!p.phones?.length || !!p.computers?.length)) && (
        <ul className="mt-3 pt-3 border-t border-border space-y-1 text-xs">
          {p.limited?.map(l => <li key={l.device} className="flex items-center gap-2"><Hourglass className="w-3.5 h-3.5 shrink-0" /><span className="min-w-0">{limitedText(l)}</span>
            <Button variant="ghost" size="sm" className="ml-auto" onClick={() => onEnd(l)} aria-label={`${rt('endLimited')}: ${l.name}`}>{rt('endLimited')}</Button></li>)}
          {!p.me && p.keys.length > 1 && p.keys.map(k => <li key={k.id} className="flex items-center gap-2"><KeyRound className="w-3.5 h-3.5 shrink-0" /><span className="min-w-0 truncate">{k.model} <span className="font-mono">{k.code}</span></span>
            <Button variant="ghost" size="sm" className="ml-auto" onClick={() => onRemoveKey(k)}>{rt('remove')}</Button></li>)}
          {!p.me && p.computers?.map(k => <li key={k.id} className="flex items-center gap-2"><Laptop className="w-3.5 h-3.5 shrink-0" /><span className="min-w-0 truncate">{k.model} · {rt('confirmsByCode')}</span>
            {p.keys.length + p.computers!.length > 1 && <Button variant="ghost" size="sm" className="ml-auto" onClick={() => onRemoveComputer(k)} aria-label={`${rt('remove')}: ${k.model}`}>{rt('remove')}</Button>}</li>)}
          {!p.me && p.phones?.map(k => <li key={k.id} className="flex items-center gap-2"><Smartphone className="w-3.5 h-3.5 shrink-0" /><span className="min-w-0 truncate">{rt('phone')} <span className="font-mono">{k.code}</span>{k.not_compared && ` · ${rt('notCompared')}`}</span>
            {k.not_compared && <Button variant="ghost" size="sm" className="ml-auto" onClick={() => onComparePhone(k)}>{rt('compareNow')}</Button>}
            <Button variant="ghost" size="sm" className={k.not_compared ? undefined : 'ml-auto'} onClick={() => onRemovePhone(k)} aria-label={`${rt('remove')}: ${k.code}`}>{rt('remove')}</Button></li>)}
        </ul>
      )}
    </FormDialog>
  )
}

function useKnown() {
  const [known, setKnown] = useState<Known | null>(null)
  const [problem, setProblem] = useState<Problem | null>(null)
  useEffect(() => { service.Known().then(setKnown, e => setProblem(problemOf(e))) }, [])
  return { known, problem }
}

function Invite({ onClose }: { onClose: () => void }) {
  const { known, problem } = useKnown()
  const [search, setSearch] = useState('')
  const [invited, setInvited] = useState<string[]>([])
  const [failed, setFailed] = useState<Problem | null>(null)
  const found = (known?.people ?? []).filter(p => `${p.username}\n${p.name}`.toLowerCase().includes(search.trim().toLowerCase()))
  return (
    <DashboardDialog open title={rt('letSomebodyIn')} onClose={onClose} footer={<Button size="sm" variant="ghost" onClick={onClose}>{rt('done')}</Button>}>
      <p>{rt('inviteText')}</p>
      {(problem ?? failed) && <div className="mt-3"><ProblemText problem={(problem ?? failed)!} /></div>}
      {known && (known.people.length ? <>
        <Input type="search" aria-label={rt('searchPeople')} placeholder={rt('searchPeople')} className="mt-3" value={search} onChange={e => setSearch(e.target.value)} />
        <ul className="mt-2 max-h-64 overflow-y-auto rounded-md border border-border divide-y divide-border">
          {found.map(p => (
            <li key={p.id} className="flex items-center gap-3 px-3 py-2">
              <p className="min-w-0 truncate"><span className="font-medium text-foreground">{p.username}</span>{p.name && ` · ${p.name}`}</p>
              <Button size="sm" variant="outline" className="ml-auto" disabled={invited.includes(p.id)}
                onClick={() => service.Invite(p.id).then(() => setInvited(all => [...all, p.id]), e => setFailed(problemOf(e)))}>{invited.includes(p.id) ? rt('invited') : rt('invite')}</Button>
            </li>
          ))}
        </ul>
      </> : <p className="mt-3">{rt('nobodyToInvite')}</p>)}
    </DashboardDialog>
  )
}

function ChooseRole({ access: a, onClose, onChosen }: { access: Access; onClose: () => void; onChosen: (role: Role) => void }) {
  const { known, problem } = useKnown()
  const free = known?.roles.filter(r => !a.roles.some(x => x.id === r.id)) ?? []
  return (
    <DashboardDialog open title={rt('roleAdd')} onClose={onClose} footer={<Button size="sm" variant="ghost" onClick={onClose}>{rt('done')}</Button>}>
      <p>{rt('roleText')}</p>
      {problem && <div className="mt-3"><ProblemText problem={problem} /></div>}
      {known && (free.length ? (
        <ul className="mt-3 max-h-64 overflow-y-auto rounded-md border border-border divide-y divide-border">
          {free.map(r => (
            <li key={r.id} className="flex items-center gap-3 px-3 py-2">
              <div className="min-w-0"><p className="truncate"><span className="font-medium text-foreground">{r.name}</span> · {r.people.join(', ') || rt('nobody')}</p><Without role={r} /></div>
              <Button size="sm" variant="outline" className="ml-auto" onClick={() => onChosen(r)}>{rt('choose1')}</Button>
            </li>
          ))}
        </ul>
      ) : <p className="mt-3">{rt('noFreeRoles')}</p>)}
    </DashboardDialog>
  )
}

const Without = ({ role: r }: { role: Role }) => r.without?.length ? <p className="mt-1 text-xs">{rt('noKeyYet', { names: r.without.join(', ') })}</p> : null

/** The members are part of what is confirmed: otherwise the server could put somebody into the role. */
function ChangeRole({ rules, role: r, known, access: a, onClose, onDone }: { rules: React.ReactNode; role: Role; known: boolean; access: Access; onClose: () => void; onDone: () => void }) {
  const draft = useDraft(onDone)
  const [now, setNow] = useState<Role | null>(known ? r : null)
  const [gone, setGone] = useState(false)
  const [give, setGive] = useState<Rights>({ ...nothing, groups: r.groups })
  const [problem, setProblem] = useState<Problem | null>(null)
  useEffect(() => {
    if (!known) service.Known().then(k => { const x = k.roles.find(x => x.id === r.id); setNow(x ?? r); setGone(!x); if (!x) setGive(g => ({ ...g, groups: [] })) }, e => setProblem(problemOf(e)))
  }, [])
  if (!now) return <DashboardDialog open title={rt('mayWhatTitle', { name: r.name })} onClose={onClose} footer={<Button size="sm" variant="ghost" onClick={onClose}>{rt('done')}</Button>}>{problem ? <ProblemText problem={problem} /> : rt('loading')}</DashboardDialog>
  const changed = !known && now.people.join() !== r.people.join()
  if (draft.draft) return <Review draft={draft.draft} onBack={draft.back} onDone={onDone} />
  return (
    <FormDialog wide="table" title={rt('mayWhatTitle', { name: now.name })} draft={draft} onClose={onClose} onGo={() => void draft.go(() => service.SetRole(a.list, now, give.groups))}>
      {gone ? <p>{rt('roleGone')}</p> : <>
        <p>{rt('members', { names: now.people.join(', ') || rt('nobody') })}</p>
        <Without role={now} />
        {changed && <div className="mt-3"><Notice><p>{rt('membersBefore', { names: r.people.join(', ') || rt('nobody') })}</p></Notice></div>}
        <RightsForm value={give} onChange={setGive} access={a} />
        {rules}
      </>}
    </FormDialog>
  )
}

function ChangeGroup({ group, list, checked, critical, onClose, onDone }: { group: Group | null; list: number; checked?: boolean /* a scanner looks at copied files */; critical: boolean /* there can be such devices */; onClose: () => void; onDone: () => void }) {
  const draft = useDraft(onDone)
  const [name, setName] = useState(group?.name ?? '')
  const [unscanned, setUnscanned] = useState(!!group?.unscanned)
  const ready = name.trim() !== '' && (name.trim() !== group?.name || unscanned !== !!group?.unscanned)
  const go = () => { if (ready) void draft.go((): Promise<Draft> => service.SetGroup(list, group?.id ?? '', name.trim(), unscanned)) }
  if (draft.draft) return <Review draft={draft.draft} onBack={draft.back} onDone={onDone} />
  return (
    <FormDialog title={group ? rt('changeDevice', { name: group.name }) : rt('groupNew')} ready={ready} draft={draft} onClose={onClose} onGo={go}>
      <form onSubmit={e => { e.preventDefault(); go() }}>
        {!group && <p>{rt('groupNewText')}</p>}
        <label className="block mt-3 text-xs font-medium text-foreground">{rt('name')}<Input autoFocus autoComplete="off" maxLength={80} className="mt-1.5" value={name} onChange={e => setName(e.target.value)} /></label>
        {group && checked && (
          <div role="radiogroup" aria-label={rt('whichFiles')} className="mt-4 text-foreground">
            <p className="mb-1.5 text-xs font-medium">{rt('whichFiles')}</p>
            {[false, true].map(also => (
              <label key={String(also)} className="flex items-center gap-2.5 py-1 cursor-pointer"><input type="radio" name="files" className="accent-[hsl(var(--primary))]" checked={unscanned === also} onChange={() => setUnscanned(also)} />{rt(also ? 'alsoUnchecked' : 'onlyChecked')}</label>
            ))}
            <p className="mt-1 text-xs text-muted-foreground">{rt('neverThreat')}</p>
          </div>
        )}
        {group && !checked && (critical || group.unscanned) && <label className="mt-4 flex items-start gap-2.5 text-foreground cursor-pointer"><Check checked={unscanned} onChange={setUnscanned} /><span>{rt('unscanned')}<span className="block text-xs text-muted-foreground">{rt('unscannedText')}</span></span></label>}
      </form>
    </FormDialog>
  )
}
