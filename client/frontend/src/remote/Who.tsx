import { useEffect, useMemo, useState } from 'react'
import { Pencil, Plus, Search, Trash2, Users } from 'lucide-react'
import { DashboardDialog } from '../components/dashboard/DashboardDialog'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { cn } from '../lib/cn'
import { service, signs, type Access, type Device, type Devices, type Grant, type Party, type Rule } from './api'
import { AskChange, effectText, FormDialog, kindsText, Review, ruleText, useDraft } from './Changes'
import { ct } from './choice'
import { dateTime, IconButton, inside, Notice, roleOr } from './parts'
import { rt, warningText } from './texts'
import { newsOf } from './Waiting'

/** One rule in a line, with what is wrong with it. on: the name of its machine, where it doesn't stand above already. */
export function RuleLine({ rule: r, on, onChange, onRemove }: { rule: Rule; on?: string; onChange: () => void; onRemove: () => void }) {
  const who = roleOr(r.who), name = [who, on].filter(Boolean).join(', ')
  return (
    <li className="flex items-center gap-1 pl-3 pr-1.5 py-2">
      <div className="min-w-0 flex-1">
        <p className="break-words"><span className="font-medium text-foreground">{on ?? who}</span>: {on && r.who.role && `${inside(who)}: `}{ruleText(r.kinds, r.ask, r.yes)}</p>
        {r.nobody && <p className="mt-0.5 text-xs text-warning">{rt('ruleNobody')}</p>}
        {r.already.map((a, i) => <p key={i} className="mt-0.5 text-xs">{warningText(a.group ? 'already' : 'already-rule', { ...a, kinds: kindsText(a.kinds) ?? '' })}</p>)}
      </div>
      <IconButton icon={Pencil} label={`${rt('ruleChange')}: ${name}`} onClick={onChange} />
      <IconButton icon={Trash2} label={`${rt('remove')}: ${name}`} onClick={onRemove} />
    </li>
  )
}

export const RemoveRule = ({ rule: r, list, onClose, onDone }: { rule: Rule; list: number; onClose: () => void; onDone: () => void }) =>
  <AskChange danger title={rt('ruleRemove')} label={rt('remove')} make={() => service.RemoveRule(list, r.id)} onClose={onClose} onDone={onDone} />

const KINDS: [keyof Grant, string][] = [['terminal', 'terminal'], ['screen', 'screen'], ['see', 'screen-view'], ['direct', 'screen-direct'], ['desktop', 'desktop'], ['web', 'web'], ['desktop', 'vnc'], ['copy_to', 'copy-to'], ['copy_from', 'copy-from'], ['watch', 'watch']]

/** Everything that somebody may do on one machine: by its group, only to read, and by rules. from is the newest list that the page has. */
export function WhoMay({ device: d, from, access: a, onClose, onDone }: { device: Device; from: Devices; access: Access; onClose: () => void; onDone: () => void }) {
  // A dialog stays with the list that the person has seen when it opened.
  const [open, setOpen] = useState<{ rule: Rule | null; remove?: boolean; list: number } | null>(null)
  const back = () => setOpen(null), done = () => { back(); onDone() }
  if (open?.rule && open.remove) return <RemoveRule rule={open.rule} list={open.list} onClose={back} onDone={done} />
  if (open) return <RuleForm device={d} rule={open.rule} list={open.list} access={a} onClose={back} onDone={done} />

  const rules = d.rules ?? [], there = [...(d.rule_kinds ?? []), ...(d.windows && !d.critical ? ['desktop'] : [])]
  const group = [...a.people.map(p => ({ id: p.id, name: p.username, groups: p.groups })), ...a.roles.map(r => ({ id: r.id, name: `${rt('theRole', { name: r.name })} (${r.people.join(', ')})`, groups: r.groups }))].flatMap(x => {
    const g = x.groups.find(g => g.group === d.group_id), kinds = KINDS.filter(([has, kind]) => g?.[has] && there.includes(kind) && !(kind === 'screen-view' && g.screen)).map(([, kind]) => kind)
    return kinds.length ? [{ ...x, kinds }] : []
  })
  const limited = a.people.flatMap(p => (p.limited ?? []).filter(l => l.device === d.id).map(l => ({ id: p.id, name: p.username, l })))
  const waits = newsOf(a).changes.flatMap(c => c.facts.filter(f => f.what === 'rule' && f.name === d.name))
  const box = 'mt-1.5 rounded-md border border-border divide-y divide-border'
  return (
    <DashboardDialog open wide title={rt('whoMayTitle', { name: d.name })} onClose={onClose} footer={<Button size="sm" variant="ghost" onClick={onClose}>{rt('done')}</Button>}>
      <div className="max-h-[calc(100vh-12rem)] overflow-y-auto pt-1.5 pr-1">
        {!!d.critical && <div className="mb-4"><Notice><p>{rt('critical')}: {d.critical === 1 ? rt('criticalNow1') : rt('criticalNow', { n: d.critical })}</p></Notice></div>}
        <section aria-label={rt('whoGroup', { group: d.group })}>
          <h3 className="font-medium text-foreground">{rt('whoGroup', { group: d.group })}</h3>
          {group.length + limited.length ? <ul className={cn(box, 'max-h-44 overflow-y-auto')}>
            {group.map(g => <li key={g.id} className="px-3 py-2 break-words"><span className="font-medium text-foreground">{g.name}</span>: {kindsText(g.kinds)}</li>)}
            {limited.map(x => <li key={`limited-${x.id}`} className="px-3 py-2 break-words"><span className="font-medium text-foreground">{x.name}</span>: {kindsText(x.l.kinds)} ({rt('accessUntil', { when: dateTime(x.l.until) })})</li>)}
          </ul> : <p className="mt-1.5 text-xs">{rt('whoGroupNone')}</p>}
          <p className="mt-1.5 text-xs">{rt('whoGroupText')}</p>
        </section>
        <section aria-label={rt('whoRules')} className="mt-5">
          <div className="flex items-center justify-between gap-3"><h3 className="font-medium text-foreground">{rt('whoRules')}</h3>
            <Button size="sm" onClick={() => setOpen({ rule: null, list: from.list })}><Plus className="w-3.5 h-3.5" />{rt('ruleNew')}</Button></div>
          {d.rules_wait && <p className="mt-1.5 text-xs text-warning">{rt('rulesWait', { name: d.target?.through ?? d.name })}</p>}
          {rules.length ? <ul className={box}>{rules.map(r => <RuleLine key={r.id} rule={r} onChange={() => setOpen({ rule: r, list: from.list })} onRemove={() => setOpen({ rule: r, remove: true, list: from.list })} />)}</ul>
            : <p className="mt-1.5 text-xs">{rt('whoRulesNone')}</p>}
          {waits.map((f, i) => <p key={i} className="mt-1.5 text-xs text-primary break-words">{rt('whoWaits', { what: effectText(f) ?? f.what })}</p>)}
        </section>
      </div>
    </DashboardDialog>
  )
}

/** In the dialog of a device: the way to all of that. */
export function WhoLine({ device: d, onClick }: { device: Device; onClick: () => void }) {
  const n = d.rules?.length ?? 0
  return (
    <div className="mt-4 pt-4 flex items-start gap-3 border-t border-border">
      <Users className="w-4 h-4 mt-0.5 shrink-0 text-muted-foreground" />
      <div className="min-w-0 flex-1"><p className="text-sm font-medium text-foreground">{rt('whoMay')}</p><p className="mt-0.5 text-xs">{n ? rt('whoMayNow', { n }) : rt('whoMayNot')}</p></div>
      <Button type="button" variant="outline" size="sm" onClick={onClick} aria-label={`${rt('change')}: ${rt('whoMay')}`}>{rt('change')}</Button>
    </div>
  )
}

/** Somebody who can be chosen. can: this one has something with which he can say yes. */
type Choice = Party & { full?: string; can: boolean }

/** A new rule, or another one in the place of one that is there. What fits most often is chosen already. */
export function RuleForm({ device: d, rule: r, list, access: a, onClose, onDone }: { device: Device; rule: Rule | null; list: number; access: Access; onClose: () => void; onDone: () => void }) {
  const draft = useDraft(onDone), all = d.rule_kinds ?? []
  const [who, setWho] = useState(r?.who.id ?? '')
  const [kinds, setKinds] = useState(r?.kinds ?? ['terminal', 'screen', 'desktop', 'web', 'vnc'].filter(k => all.includes(k)).slice(0, 1))
  const [ask, setAsk] = useState(r?.ask ?? false)
  const [yes, setYes] = useState(r?.yes.map(y => y.id) ?? [])
  const [free, setFree] = useState<Choice[]>([]) // roles of the server that have no right yet
  useEffect(() => { service.Known().then(k => setFree(k.roles.filter(x => !a.roles.some(o => o.id === x.id)).map(x => ({ id: `role:${x.id}`, name: x.name, role: true, by_code: false, full: x.people.join(', '), can: true }))), () => {}) }, [])
  const choices = useMemo<Choice[]>(() => [
    ...a.people.map(p => ({ id: `person:${p.id}`, name: p.username, full: p.name, role: false, by_code: !p.keys.length && !p.phones?.length && !!p.computers?.length, can: signs(p) || !!p.phones?.length })),
    ...a.roles.map(x => ({ id: `role:${x.id}`, name: x.name, full: x.people.join(', '), role: true, by_code: a.people.some(p => x.people.includes(p.username) && !p.keys.length && !!p.computers?.length), can: true })), ...free], [a, free])
  const chosen = yes.filter(y => y !== who), other = kinds.some(k => !all.includes(k)) // one that isn't offered there now stays, and stands in the list
  const byCode = ask && (a.codes || choices.some(c => c.by_code && chosen.includes(c.id))) // what a code is worth, whoever chooses it has to read
  const ready = who !== '' && kinds.length > 0 && (!ask || chosen.length > 0)
  const screen = kinds.some(k => k === 'screen' || k === 'screen-view') // "without asking" belongs to the screen of the same rule
  const put = (k: string, on: boolean) => setKinds(now => on ? [...now.filter(x => !(k === 'screen' && x === 'screen-view')), k] : now.filter(x => x !== k && !(x === 'screen-direct' && k.startsWith('screen'))))
  if (draft.draft) return <Review draft={draft.draft} onBack={draft.back} onDone={onDone} />
  const radio = 'flex items-center gap-2.5 text-sm text-foreground cursor-pointer', head = 'mb-1.5 text-xs font-medium text-foreground'
  return (
    <FormDialog wide title={`${rt(r ? 'ruleChange' : 'ruleNew')}: ${d.name}`} ready={ready} draft={draft} onClose={onClose}
      onGo={() => void draft.go(() => service.SetRule(list, d.id, r?.id ?? '', { who, kinds: [...all, ...(other ? kinds : [])].filter((k, i, l) => kinds.includes(k) && l.indexOf(k) === i), ask, yes: ask ? chosen : [] }))}>
      <div className={cn('overflow-y-auto pt-1.5 pr-1 space-y-4', byCode ? 'max-h-[calc(100vh-18rem)]' : 'max-h-[calc(100vh-12rem)]')}>
        <fieldset><legend className={head}>{rt('ruleWho')}</legend>
          <Choose label={rt('ruleWho')} one choices={choices} value={who ? [who] : []} onPick={id => { setWho(id); if (id === who) setWho('') }} />
          <p className="mt-1.5 text-xs">{rt('ruleMissing')}</p>
        </fieldset>
        <fieldset><legend className={head}>{rt('ruleWhat')}</legend>
          <div className="grid grid-cols-2 gap-x-4 gap-y-1.5">
            {[...all, ...kinds.filter(k => !all.includes(k))].filter(k => !(k === 'screen-view' && kinds.includes('screen'))).map(k => <label key={k} className={cn(radio, k === 'screen-direct' && !screen && 'opacity-50 cursor-not-allowed')}>
              <input type="checkbox" className="w-4 h-4 shrink-0 accent-[hsl(var(--primary))]" disabled={k === 'screen-direct' && !screen} checked={kinds.includes(k)} onChange={e => put(k, e.target.checked)} />{kindsText([k]) ?? k}</label>)}
          </div>
          {kinds.includes('screen-direct') && <p className="mt-1.5 text-xs">{rt('directText')}</p>}
        </fieldset>
        <fieldset><legend className={head}>{rt('ruleApproval')}</legend>
          <div className="space-y-1.5">{[false, true].map(x => <label key={String(x)} className={radio}><input type="radio" name="rule-ask" className="w-4 h-4 shrink-0 accent-[hsl(var(--primary))]" checked={ask === x} onChange={() => setAsk(x)} />{rt(x ? 'ruleYes' : 'ruleNo')}</label>)}</div>
          <div className={cn('mt-1.5 ml-[1.625rem]', !ask && 'opacity-60')}>
            <Choose label={rt('ruleYes')} choices={choices.filter(c => c.id !== who)} value={ask ? chosen : []} needs onPick={id => { setAsk(true); setYes(ask && chosen.includes(id) ? chosen.filter(y => y !== id) : [...(ask ? chosen : []), id]) }} />
          </div>
        </fieldset>
      </div>
      {byCode && <div className="mt-3"><Notice><p className="font-medium">{ct('byCode')}: {inside(ct('less'))}</p><p className="mt-0.5">{ct('lessYes')}</p></Notice></div> /* always in sight, also in a small window */}
    </FormDialog>
  )
}

const MANY = 12
/** People and roles, one click for each. needs: only who has something to say yes with. */
function Choose({ label, one, choices, value, needs, onPick }: { label: string; one?: boolean; choices: Choice[]; value: string[]; needs?: boolean; onPick: (id: string) => void }) {
  const [search, setSearch] = useState(''), text = search.trim().toLowerCase()
  return <>
    {choices.length > MANY && <div className="relative mb-2"><Search className="absolute left-2.5 top-2.5 w-4 h-4 pointer-events-none" /><Input type="search" aria-label={`${rt('searchPeople')}: ${label}`} placeholder={rt('searchPeople')} className="pl-8" value={search} onChange={e => setSearch(e.target.value)} /></div>}
    <div role={one ? 'radiogroup' : 'group'} aria-label={label} className="flex flex-wrap gap-1.5 max-h-32 overflow-y-auto">
      {choices.filter(c => value.includes(c.id) || `${c.name}\n${c.full ?? ''}`.toLowerCase().includes(text)).map(c => {
        const on = value.includes(c.id), off = needs && !c.can
        return <button key={c.id} type="button" role={one ? 'radio' : 'checkbox'} aria-checked={on} disabled={off} title={off ? rt('ruleNoKey') : c.full || undefined} onClick={() => onPick(c.id)}
          className={cn('inline-flex items-center gap-1.5 h-8 px-3 rounded-md border text-[13px] transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed', on ? 'border-primary/60 bg-primary/10 text-foreground font-medium' : 'border-input text-muted-foreground hover:text-foreground')}>
          {c.role && <Users className="w-3.5 h-3.5 shrink-0" />}<span className="truncate max-w-[14rem]">{c.role ? inside(rt('theRole', { name: c.name })) : c.name}</span></button>
      })}
    </div>
  </>
}
