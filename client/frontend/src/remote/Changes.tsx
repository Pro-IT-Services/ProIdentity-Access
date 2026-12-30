import { useContext, useEffect, useState } from 'react'
import { CircleAlert, Minus, Plus, ShieldCheck, Users } from 'lucide-react'
import { DashboardDialog } from '../components/dashboard/DashboardDialog'
import { Button } from '../components/ui/Button'
import { toast } from '../components/ui/Toast'
import { t } from '../i18n'
import { cn } from '../lib/cn'
import { problemOf, service, type Draft, type Effect, type Problem, type Warning } from './api'
import { Code, dateTime, inside, kindName, Mine, Notice, oneOf, ProblemText, roleOr, TouchDialog, useTouch } from './parts'
import { rt, warningText } from './texts'

/** The rights in a list of kinds, in words. undefined: this app has none for one of them. */
export function kindsText(kinds: string[]): string | undefined {
  if (kinds.includes('copy-to') && kinds.includes('copy-from')) {
    const rest = kinds.filter(k => !k.startsWith('copy-')), words = kindsText(rest)
    return words === undefined ? undefined : [words, rt('approveBoth')].filter(Boolean).join(', ')
  }
  const all = kinds.map(k => k === 'copy-to' ? rt('approveTo') : k === 'copy-from' ? rt('approveBack') : k === 'screen-direct' ? rt('direct')
    : ['terminal', 'watch', 'screen', 'screen-view', 'web', 'desktop', 'vnc'].includes(k) ? kindName(k) : undefined)
  return all.every(Boolean) ? all.join(', ') : undefined
}

/** What a rule for one device says, without its person. */
export const ruleText = (kinds: string[], ask: boolean, yes: { name: string; role?: boolean }[]) =>
  rt(ask ? 'ruleAsk' : 'ruleFree', { kinds: kindsText(kinds) ?? kinds.join(', '), yes: yesOf(yes) })

/** One thing that a change does, as a sentence. undefined: this app has no words for it. */
export function effectText(f: Effect): string | undefined {
  const kinds = kindsText(f.kinds ?? []), others = f.others ?? 0
  const p = { who: f.role && (f.what === 'right' || f.what === 'rule') ? rt('theRole', { name: f.who ?? '' }) : [f.who, f.what === 'person' && f.more && f.name && `(${f.name})`].filter(Boolean).join(' '), name: f.name || f.code || '', was: f.was ?? '', group: f.group ?? '' }
  // name is the name of a new one, or of a renamed one.
  const named = (what: 'role' | 'group') => rt(!f.more ? `f.${what}-` : f.was ? `f.${what}=` : `f.${what}`, p)
  switch (f.what) {
    case 'person': case 'manages': case 'recordings': case 'alone': case 'key': case 'computer': case 'codes': case 'member': case 'unscanned': case 'phones': case 'quiet': case 'one-admin': case 'scanner': case 'checked':
      return rt(f.more ? `f.${f.what}` : `f.${f.what}-`, p)
    case 'phone': return rt(!f.more ? 'f.phone-' : f.not_compared ? 'f.phone?' : 'f.phone', p)
    case 'name': return rt('f.name', p) + (f.name ? ` (${f.name})` : '')
    case 'role': case 'group': return named(f.what)
    case 'right': return kinds && rt(f.more ? 'f.right' : 'f.right-', { ...p, name: f.group ?? '', kinds })
    case 'limited': return kinds && rt(f.more ? 'f.limited' : 'f.limited-', { ...p, kinds, until: dateTime(f.until ?? 0) })
    case 'rule': return kinds && rt(f.more ? 'f.rule' : 'f.rule-', { ...p, rule: ruleText(f.kinds ?? [], !!f.ask, (f.yes ?? []).map(y => ({ name: y.who, role: y.role }))) })
    case 'device': {
      const opens = f.opens?.map(x => { const [kind, port] = x.split(' '); return `${kindName(kind)} ${port}` }).join(', ') ?? ''
      return rt(!f.more ? 'f.device-' : f.was ? 'f.device=' : f.not_compared || f.proven ? 'f.device?' : 'f.device', p) + (f.more && f.address ? `. ${rt('f.address', { address: f.address, through: f.through ?? '', opens })}` : '')
    }
    case 'critical': return !others ? rt('f.critical-', p) : f.more ? rt(others === 1 ? 'f.critical1' : 'f.critical', { ...p, n: others }) : rt('f.critical=', { ...p, n: others, was: String(f.was_others ?? '') })
    case 'compared': return rt(f.who ? f.more ? 'f.comparedPhone' : 'f.comparedPhone-' : f.more ? 'f.compared' : 'f.compared-', p)
    case 'own-key': return rt('f.own-key', p)
    case 'address': return rt(f.name ? 'f.server-address' : 'f.server-address-', p)
    case 'recordings-key': case 'recovery-key': return rt(`f.${f.what}`)
  }
  return undefined
}

/** Many new computers of one group are one line, with all their names. */
export function effectTexts(list: Effect[]): { more: boolean; text?: string; what: string; note?: 'warn' | 'fine' }[] {
  const many = (f: Effect) => f.what === 'device' && f.more && (f.not_compared || f.proven) && !f.was ? f.group : undefined
  const came = list.filter(f => many(f) !== undefined)
  const out: ReturnType<typeof effectTexts> = []
  list.forEach((f, i) => {
    const group = many(f), same = group === undefined ? [] : list.filter(o => many(o) === group)
    if (same.length < 2) out.push({ more: f.more, text: effectText(f), what: `${f.what} ${f.who ?? ''} ${f.name ?? ''}` })
    else if (list.indexOf(same[0]) === i) out.push({ more: true, text: rt('f.devices', { n: same.length, group: group!, names: same.map(o => o.name || o.code || '').join(', ') }), what: '' })
  })
  const open = came.filter(f => f.not_compared), some = open.length < came.length
  if (open.length) out.push({ more: true, text: some ? rt('nobodyComparedOf', { names: open.map(f => f.name || f.code || '').join(', ') }) : rt('nobodyCompared'), what: '', note: 'warn' })
  if (some) out.push({ more: true, text: rt(open.length ? 'provenOthers' : 'provenNote'), what: '', note: 'fine' })
  return out
}

/** What a change does, line by line. */
export function Effects({ list, className }: { list: Effect[]; className?: string }) {
  return (
    <ul className={cn('space-y-1.5 text-sm text-foreground', className)}>
      {effectTexts(list).map((f, i) => {
        const note = f.note === 'warn', Icon = note ? CircleAlert : f.note ? ShieldCheck : f.more ? Plus : Minus
        return <li key={i} className="flex items-start gap-2"><Icon className={cn('w-3.5 h-3.5 mt-[3px] shrink-0', note ? 'text-warning' : f.more ? 'text-primary' : 'text-muted-foreground')} /><span className="min-w-0 break-words">{f.text ?? f.what}</span></li>
      })}
    </ul>
  )
}

const yesOf = (list: { name: string; role?: boolean }[]) => oneOf(list.map(y => y.role ? inside(roleOr(y)) : y.name))

const Warned = ({ list }: { list: Warning[] }) => <>
  {list.map((w, i) => <div key={i} className="mt-3"><Notice><p>{w.what === 'already' && `${w.name}: ` /* it can be a change of a role, and the rule stands on some device */}
    {warningText(w.what === 'already' && !w.group ? 'already-rule' : w.what, { name: w.name, others: w.others, left: w.left, who: w.who ?? '', group: w.group ?? '', kinds: kindsText(w.kinds ?? []) ?? '', yes: yesOf(w.yes ?? []), until: dateTime(w.until ?? 0) }) ?? rt('warn.unknown')}</p></Notice></div>)}
</>

/** Codes of what is new, for the second person: the first one could have looked away. */
const toCompare = (list: Effect[]) => list.filter(f => f.more && f.code && (f.what === 'key' || f.what === 'computer' || f.what === 'phone' && !f.not_compared || f.what === 'compared' || f.what === 'device' && !f.address && !f.was && !f.not_compared && !f.proven))

/** A change as the app has understood it, and one touch for exactly that. second: somebody else has proposed it, and this person
 *  agrees. look: the same person looks at it once more. no: this person refuses. say stands above the lines. */
export function Review({ draft: d, title, label, say, second, look, no, danger, phone, choice, left, wide, onBack, onDone }: {
  draft: Draft; title?: string; label?: string; say?: React.ReactNode; second?: boolean; look?: boolean; no?: boolean; danger?: boolean; phone?: boolean; choice?: React.ReactNode; left?: React.ReactNode; wide?: boolean; onBack: () => void; onDone: () => void
}) {
  const touch = useTouch(), codes = second ? toCompare(d.facts) : [], mine = useContext(Mine)
  const [same, setSame] = useState(false)
  const [again, setAgain] = useState(false)
  const known = d.warnings.every(w => warningText(w.what) !== undefined) // otherwise nobody confirms it here
  const sign = () => void touch.run(() => service.Sign(d.id, !!phone), () => {
    if (d.again) { setAgain(true); return }
    if (!no) toast(!d.others ? rt('nowCounts') : d.others === 1 ? rt('waitsNow', { who: oneOf(d.who) }) : rt('waitsNowMany', { n: d.others }), 'success')
    onDone()
  })
  if (again) return <LookAgain list={d.again!} number={d.again!} onClose={onDone} />
  return (
    <TouchDialog wide={wide} title={title ?? rt(second ? 'agreeChangeTitle' : 'reviewTitle')} label={label ?? rt('confirmIt')} danger={danger} phone={phone} either={!!choice} ready={known && (!codes.length || same)} touch={touch} onClose={onBack} onConfirm={sign} left={left}>
      {say ?? <p>{rt('reviewThis')}</p>}
      {d.facts.length > 1 && <p className="mt-3 text-xs">{rt('howMany', { n: d.facts.length })}</p>}
      <div className="mt-3 max-h-[40vh] overflow-y-auto"><Effects list={d.facts} /></div>
      {codes.map(f => (
        <div key={f.code} className="mt-4"><p>{!f.who ? rt(d.facts.some(s => s.what === 'scanner' && s.name === f.name) ? 'compareTooScanner' : 'compareTooDevice', { name: f.name ?? '' }) : rt('compareToo', { name: f.who ?? '' })}</p><Code code={f.code!} /></div>
      ))}
      {codes.length > 0 && <label className="mt-3 flex items-center gap-2.5 text-foreground cursor-pointer">
        <input type="checkbox" className="w-4 h-4 accent-[hsl(var(--primary))]" checked={same} onChange={e => setSame(e.target.checked)} />{rt('comparedIt')}
      </label>}
      {look && d.facts.filter(f => f.more && f.code && (f.what === 'key' || f.what === 'computer' && f.who !== mine.name || f.what === 'phone')).map(f => <div key={f.code} className="mt-4"><p>{rt(f.what === 'key' ? 'againCode' : f.what === 'computer' ? 'againComputer' : 'againPhone', { name: f.who ?? '' })}</p><Code code={f.code!} /></div>)}
      <Warned list={d.warnings} />
      {!no && (d.again ? <p className="mt-4 text-xs">{rt('againThen')}</p> : d.others > 0 ? (
        <div className="mt-4 flex items-start gap-2 text-xs"><Users className="w-3.5 h-3.5 mt-px shrink-0" /><p>
          {d.others === 1 ? rt('waitsThen', { who: oneOf(d.who) }) : rt('waitsThenMany', { n: d.others, who: d.who.join(', ') })}
          {!second && d.facts.some(f => !f.more && f.what !== 'critical') && ` ${rt('waitsBoth')}`}
        </p></div>
      ) : !look && <p className="mt-4 text-xs">{rt('countsAtOnce')}</p>)}
      {choice}
    </TouchDialog>
  )
}

/** With one admin a new key or phone, or somebody new who may confirm changes, counts only after this: a new window with what really stands in the
 *  signed list, and a second touch. Whoever gets one touch from somebody by a trick has nothing of it. */
export function LookAgain({ list, number, onClose }: { list: number; number: number; onClose: () => void }) {
  const [no, setNo] = useState(false)
  if (no) return <AskChange key="no" no danger title={rt('takeBackTitle')} label={rt('takeBack')} make={() => service.AnswerChange(list, number, false)} say={<p>{rt('takeBackText')}</p>} onClose={onClose} onDone={onClose} />
  return <AskChange key="again" look title={rt('againTitle')} make={() => service.AnswerChange(list, number, true)} say={<><p>{rt('againText')}</p><p className="mt-2">{rt('againNot')}</p></>} onClose={onClose} onDone={onClose}
    left={<Button variant="ghost" size="sm" onClick={() => setNo(true)}>{rt('takeBack')}</Button>} />
}

/** From a form to its draft: go asks what the form would change, and then the page shows Review instead of it. */
export function useDraft(onDone: () => void) {
  const [draft, setDraft] = useState<Draft | null>(null)
  const [problem, setProblem] = useState<Problem | null>(null)
  const [busy, setBusy] = useState(false)
  const go = async (make: () => Promise<Draft>) => {
    if (busy) return
    setBusy(true)
    setProblem(null)
    try {
      const d = await make()
      if (d.id) setDraft(d)
      else onDone() // it is so already
    } catch (e) {
      setProblem(problemOf(e))
    } finally {
      setBusy(false)
    }
  }
  return { draft, problem, busy, go, back: () => setDraft(null) }
}

/** A form before a change. Nothing is touched here yet. */
export function FormDialog({ title, wide, ready = true, label, draft: d, left, params, onClose, onGo, children }: {
  title: string; wide?: boolean | 'table'; ready?: boolean; label?: string; draft: ReturnType<typeof useDraft>; left?: React.ReactNode; params?: Record<string, string>; onClose: () => void; onGo: () => void; children: React.ReactNode
}) {
  return (
    <DashboardDialog open wide={wide} title={title} onClose={onClose} footer={<>
      {left && <div className="mr-auto">{left}</div>}
      <Button variant="ghost" size="sm" onClick={onClose}>{t('common.cancel')}</Button>
      <Button size="sm" disabled={!ready || d.busy} onClick={onGo}>{label ?? rt('goOnStep')}</Button>
    </>}>
      {wide === 'table' ? <div className="max-h-[calc(100vh-13rem)] overflow-y-auto -mr-2 pr-2">{children}</div> : children}
      {d.problem && <div className="mt-4"><ProblemText problem={d.problem} params={params} /></div>}
    </DashboardDialog>
  )
}

/** A question that needs no form, for example whether somebody shall go. */
export function AskChange({ make, onClose, onDone, ...review }: { make: () => Promise<Draft>; onClose: () => void; onDone: () => void } & Omit<React.ComponentProps<typeof Review>, 'draft' | 'onBack' | 'onDone'>) {
  const d = useDraft(onDone)
  useEffect(() => { void d.go(make) }, [])
  if (d.draft) return <Review {...review} draft={d.draft} onBack={onClose} onDone={onDone} />
  return (
    <DashboardDialog open title={review.title ?? rt('reviewTitle')} onClose={onClose} footer={<>
      {review.left && <div className="mr-auto">{review.left}</div>}
      <Button variant="ghost" size="sm" onClick={onClose}>{t('common.cancel')}</Button>
    </>}>
      {d.problem ? <ProblemText problem={d.problem} /> : rt('reviewThis')}
    </DashboardDialog>
  )
}
