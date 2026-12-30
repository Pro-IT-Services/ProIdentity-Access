import { useState } from 'react'
import { Bell, CircleAlert, FileClock, Hourglass, KeyRound, Laptop, ShieldCheck, Smartphone, Users } from 'lucide-react'
import { DashboardDialog } from '../components/dashboard/DashboardDialog'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { toast } from '../components/ui/Toast'
import { t } from '../i18n'
import { cn } from '../lib/cn'
import { problemOf, service, type Access, type Alert, type Connects, type Draft, type Effect, type Needs, type NewKey, type News, type Person, type Problem, type Waits, type Wants } from './api'
import { NewcomerTable } from './Arrived'
import { NewPhones } from './Codes'
import { AskChange, Effects, effectTexts, kindsText, LookAgain, Review, useDraft } from './Changes'
import { ApproveRows, dateTime, hour, Notice, oneAdminThen, oneOf, ProblemText, TouchDialog, useTouch, useWay } from './parts'
import { ConfirmKey, ConfirmPhone } from './Rights'
import { rt, scanWhy, threatName } from './texts'

const none: News = { changes: [], connections: [], limited: [], new_key: false, alerts: [], problem: '' }
export const newsOf = (a: Access | null) => a?.news ?? none

/** A server that keeps back an update does it for all computers, so those with the same old version are one alert. */
const together = (list: Alert[]) => list.flatMap(x => {
  const same = x.kind === 'device.late' ? list.filter(o => o.kind === x.kind && o.version === x.version) : [x]
  return same[0] !== x ? [] : [{ ...x, names: same.map(o => o.device ?? '') }]
})

/** So many things wait for this person, and so many alerts nobody has marked as seen. */
export function waitingFor(a: Access | null): number {
  const n = newsOf(a)
  return n.changes.filter(c => c.can).length + n.connections.length + n.limited.filter(l => !l.mine).length + Number(n.new_key) + Number(!!n.advice) + (a?.manage ? a.waiting.length + (a.new_phones?.filter(p => !p.me).length ?? 0) : 0) + together(n.alerts.filter(x => !x.seen)).length
}

type Dialog = { change: Waits; yes: boolean } | { connection: Connects } | { wants: Wants } | { key: NewKey } | 'new-key' | 'two-people'

/** What waits for a yes of this person, what this person waits for, and what everybody who may confirm changes has to know. */
export function WaitingPage({ access: a, load }: { access: Access; load: () => Promise<void> }) {
  // A dialog stays with the list that the person has seen when it opened, as on the page Who may what.
  const [shown, setShown] = useState<{ open: Dialog; access: Access } | null>(null)
  const [older, setOlder] = useState(false)
  const [problem, setProblem] = useState<Problem | null>(null)
  const open = (open: Dialog) => setShown({ open, access: a })
  const done = () => { void load(); setShown(null) }
  const news = newsOf(a), asked = news.changes.filter(c => c.can), own = news.changes.filter(c => !c.can), mine = news.limited.filter(l => l.mine), others = news.limited.filter(l => !l.mine)
  const keys = a.manage ? a.waiting : [], fresh = news.alerts.filter(x => !x.seen), seen = news.alerts.filter(x => x.seen)
  const nothing = !asked.length && !news.connections.length && !others.length && !news.new_key && !news.advice && !keys.length
  const now = shown?.open, before = shown?.access ?? a
  const act = (f: () => Promise<void>) => void f().then(() => setProblem(null), e => setProblem(problemOf(e))).then(load)

  return (
    <div className="max-w-3xl mx-auto px-6 py-5 space-y-8">
      {news.problem && <Notice><p>{rt('newsProblem')}</p></Notice>}
      {problem && <ProblemText problem={problem} />}
      {a.manage && <NewPhones access={{ ...a, new_phones: a.new_phones?.filter(p => !p.me) }} load={load} />}
      <section aria-label={rt('waitingPage')}>
        <h2 className="mb-2 text-sm font-semibold">{rt('waitingPage')}</h2>
        {nothing ? <p className="text-sm text-muted-foreground">{rt('nothingWaits')}</p> : (
          <ul className="rounded-lg border border-primary/40 bg-primary/10 divide-y divide-border">
            {news.connections.map(c => (
              <Line key={c.id} icon={ShieldCheck} title={rt('wantsToConnect', { user: c.username, name: c.device })} more={rt('answerUntil', { time: hour(c.late) })} action={<Button size="sm" onClick={() => open({ connection: c })}>{rt('lookAtIt')}</Button>}>
                <p className="break-words">{c.why}</p>
              </Line>
            ))}
            {news.advice && <Line icon={Users} title={rt('adviceTitle')} action={<div className="flex flex-col items-stretch gap-1.5"><Button size="sm" onClick={() => open('two-people')}>{rt('chooseTwo')}</Button><Button size="sm" variant="ghost" onClick={() => act(() => service.KeepOneAdmin())}>{rt('adviceNo')}</Button></div>}><p>{rt('adviceText')}</p></Line>}
            {asked.map(c => (
              <Line key={c.number} icon={c.mine ? ShieldCheck : Users} title={c.mine ? rt('againTitle') : rt('wantsChange', { user: c.by[0] })} more={dateTime(c.since)} action={<Button size="sm" onClick={() => open({ change: c, yes: true })}>{rt('lookAtIt')}</Button>}><Short list={c.facts} /></Line>
            ))}
            {others.map(w => (
              <Line key={w.id} icon={Hourglass} title={rt('asksForAccess', { user: w.username, name: w.on })} more={longText(w.hours)} action={<Button size="sm" onClick={() => open({ wants: w })}>{rt('lookAtIt')}</Button>}>
                <p className="break-words">{w.why}</p>
              </Line>
            ))}
            {keys.map(k => (
              <Line key={k.code} icon={k.phone ? Smartphone : k.by_code ? Laptop : KeyRound} title={rt(k.phone ? 'phoneOfTitle' : k.by_code ? 'computerOfTitle' : 'keyOfTitle', { name: k.username })} more={k.name} action={<Button size="sm" onClick={() => open({ key: k })}>{rt(k.phone ? 'lookAtIt' : 'compare')}</Button>}>
                <p>{[...new Set([k.computer, k.model])].filter(Boolean).join(' · ')}</p>
              </Line>
            ))}
            {news.new_key && <Line icon={KeyRound} title={rt('newKeyTitle')} action={<Button size="sm" onClick={() => open('new-key')}>{rt('newKeyMake')}</Button>}><p>{rt('newKeyText')}</p></Line>}
          </ul>
        )}
      </section>

      {own.length + mine.length > 0 && (
        <section aria-label={rt('waitsForOthers')}>
          <h2 className="mb-2 text-sm font-semibold">{rt('waitsForOthers')}</h2>
          <ul className="rounded-lg border border-border bg-card/60 divide-y divide-border">
            {own.map(c => (
              <Line key={c.number} icon={FileClock} title={c.others === 1 ? rt('waitsForWhom', { who: oneOf(c.who) }) : rt('waitsForMany', { n: c.others, who: c.who.join(', ') })} more={dateTime(c.since)}
                action={(c.mine || a.manage) && <Button size="sm" variant="ghost" onClick={() => open({ change: c, yes: false })}>{rt(c.mine ? 'takeBack' : 'refuse')}</Button>}><Short list={c.facts} /></Line>
            ))}
            {mine.map(w => (
              <Line key={w.id} icon={Hourglass} title={rt('askTitle', { name: w.on })} more={longText(w.hours)} action={<Button size="sm" variant="ghost" onClick={() => act(() => service.RefuseAccess(w.id))}>{rt('takeBack')}</Button>}><p>{rt('askedWaits')}</p></Line>
            ))}
          </ul>
        </section>
      )}

      {(a.manage || news.alerts.length > 0) && (
        <section aria-label={rt('alerts')}>
          <div className="mb-2 flex items-center justify-between min-h-8"><h2 className="text-sm font-semibold">{rt('alerts')}</h2>
            {fresh.length > 0 && <Button size="sm" variant="outline" onClick={() => act(() => service.SeenAlerts(fresh.map(x => x.id)))}>{rt('allSeen')}</Button>}</div>
          {fresh.length > 0 && <AlertList list={fresh} fresh />}
          {!news.alerts.length && <p className="text-sm text-muted-foreground">{rt('noAlerts')}</p>}
          {seen.length > 0 && (older ? <div className="mt-3"><AlertList list={seen} /></div> : <Button size="sm" variant="ghost" className="mt-1 -ml-3" onClick={() => setOlder(true)}>{rt('olderAlerts')}</Button>)}
        </section>
      )}

      {now === 'two-people' ? <AskChange make={() => service.SetOneAdmin(before.list, false)} onClose={done} onDone={done} />
        : now === 'new-key' ? <AskChange make={() => service.NewRecordingsKey(before.list)} onClose={done} onDone={done} />
        : now && 'change' in now ? <Answer change={now.change} yes={now.yes} access={before} onClose={done} />
        : now && 'connection' in now ? <Agree connection={now.connection} access={a} onClose={done} />
        : now && 'wants' in now ? <Give wants={now.wants} list={before.list} onClose={done} />
        : now && (now.key.phone ? <ConfirmPhone asked={now.key} access={before} load={load} onClose={done} onDone={done} />
          : <ConfirmKey asked={now.key} access={before} now={a} load={load} onClose={done} onDone={done} />)}
    </div>
  )
}

function Line({ icon: Icon, title, more, action, children }: { icon: React.ElementType; title: string; more?: string; action: React.ReactNode; children?: React.ReactNode }) {
  return (
    <li className="flex items-start gap-3 px-4 py-3">
      <Icon className="w-4 h-4 mt-0.5 shrink-0 text-primary" />
      <div className="min-w-0 flex-1">
        <p className="text-sm font-semibold break-words">{title}{more && <span className="font-normal text-muted-foreground"> · {more}</span>}</p>
        <div className="mt-0.5 text-xs text-muted-foreground">{children}</div>
      </div>
      {action}
    </li>
  )
}

/** The first lines of a change. The rest stands in the dialog. */
const Short = ({ list }: { list: Effect[] }) => {
  const lines = effectTexts(list)
  return <>{lines.slice(0, 2).map((f, i) => <p key={i} className="break-words">{f.text ?? f.what}</p>)}{lines.length > 2 && <p>{rt('moreChanges', { n: lines.length - 2 })}</p>}</>
}

const LONG = { 1: 'hours1', 4: 'hours4', 8: 'hours8', 24: 'hours24', 72: 'hours72', 168: 'hours168' } as const
export const LONGS = Object.keys(LONG).map(Number)
export const longText = (hours: number) => hours in LONG ? rt(LONG[hours as keyof typeof LONG]) : rt('hoursN', { n: hours })

/** The yes or no to a change that waits. Somebody who has a look may still refuse. */
function Answer({ change: c, yes: first, access: { list, people }, onClose }: { change: Waits; yes: boolean; access: Access; onClose: () => void }) {
  const [yes, setYes] = useState(first && !c.part)
  const user = c.by[0]
  if (!yes) return <AskChange key="no" no danger title={rt(c.mine ? 'takeBackTitle' : 'refuseTitle')} label={rt(c.mine ? 'takeBack' : 'refuse')} make={() => service.AnswerChange(list, c.number, false)} onClose={onClose} onDone={onClose}
    say={<>{c.part && <div className="mb-3"><Notice><p>{rt('partOnly')}</p></Notice></div>}<p>{c.mine ? rt('takeBackText') : rt('refuseText', { user })}</p></>} />
  if (c.mine) return <LookAgain list={list} number={c.number} onClose={onClose} />
  const many = c.newcomers ?? [], one = c.facts.some(f => f.what === 'one-admin' && f.more)
  return <AskChange key="yes" second wide={many.length > 0} make={(): Promise<Draft> => service.AnswerChange(list, c.number, true)} onClose={onClose} onDone={onClose}
    left={<Button variant="ghost" size="sm" onClick={() => setYes(false)}>{rt('refuse')}</Button>} say={<><p>{rt('proposed', { user, when: dateTime(c.since) })}</p>{one && <p className="mt-3">{oneAdminThen(people)}</p>}{many.length > 0 && <div className="mt-3 max-h-60 overflow-y-auto rounded-md border border-border"><NewcomerTable list={many} /></div>}</>} />
}

/** The yes to the connection of somebody else, with a critical device or by a rule: the same rows as that person has approved, and one touch, code or phone. */
function Agree({ connection: c, access, onClose }: { connection: Connects; access: Access; onClose: () => void }) {
  const touch = useTouch(), way = useWay(access, !c.critical), can = !way.none && c.by.length > 0, user = c.name ? `${c.username} (${c.name})` : c.username
  const [problem, setProblem] = useState<Problem | null>(null)
  const refuse = () => service.RefuseConnection(c.id).then(onClose, e => setProblem(problemOf(e)))
  return (
    <TouchDialog title={rt('agreeTitle', { user: c.username, name: c.device })} label={rt('agreeIt')} touch={touch} phone={way.phone} either={!c.critical} ready={can} onClose={onClose} onConfirm={() => void touch.run(() => way.phone ? service.AgreeOnPhone(c.id) : service.Agree(c.id), () => { toast(rt('agreed'), 'success'); onClose() })}
      left={<Button variant="ghost" size="sm" onClick={() => void refuse()}>{rt('refuse')}</Button>}>
      <p>{rt(c.critical ? 'agreeText' : 'agreeRule', { user })}</p>
      <p className="mt-3 px-3 py-2.5 rounded-md border border-border bg-background text-sm text-foreground break-words">{c.why}</p>
      <div className="mt-3"><ApproveRows approve={{ ...c, why: undefined }} /></div>
      {c.direct && <p className="mt-3 text-xs">{rt('agreeDirect')}</p>}
      {can ? way.choice : <p className="mt-3 text-xs text-warning">{rt('agreeNoWay')}</p>}
      {problem && !touch.problem && <div className="mt-4"><ProblemText problem={problem} /></div>}
    </TouchDialog>
  )
}

/** Access for a limited time. The draft says until when. */
function Give({ wants: w, list, onClose }: { wants: Wants; list: number; onClose: () => void }) {
  const refuse = () => service.RefuseAccess(w.id).then(onClose, e => { toast(rt('why.fallen'), 'warning'); console.warn(problemOf(e)); onClose() })
  return <AskChange title={rt('giveTitle', { user: w.username, name: w.on })} label={rt('giveIt')} make={() => service.GiveAccess(list, w.id)} onClose={onClose} onDone={onClose}
    left={<Button variant="ghost" size="sm" onClick={() => void refuse()}>{rt('refuse')}</Button>}
    say={<><p>{rt('giveAsks', { user: w.name ? `${w.username} (${w.name})` : w.username, long: longText(w.hours) })}</p>
      <p className="mt-3 px-3 py-2.5 rounded-md border border-border bg-background text-sm text-foreground break-words">{w.why}</p></>} />
}

function alertText(x: Alert & { names: string[] }): string {
  const who = x.who?.join(', ') ?? '', p = { who, name: x.device ?? '', version: x.version ?? '', of: x.of ?? '', when: dateTime(x.at) }
  switch (x.kind) {
    case 'access.changed': return who ? rt('alert.changed', p) : rt('alert.recovery')
    case 'access.refused': return rt(who === x.of ? 'alert.takenBack' : 'alert.refused', p)
    case 'access.fallen': return rt('alert.fallen', p)
    case 'critical.alone': return rt('alert.alone', p)
    case 'rule.nobody': return rt('alert.nobodyLeft', p)
    case 'recording.failed': return rt('alert.recording', p)
    case 'scan.threat': return rt(who ? 'alert.threat' : 'alert.threatOn', { ...p, of: threatName(p.of) })
    case 'scan.trouble': return x.of === 'newer' ? rt('alert.scannerNewer', p) : x.of === 'silent' ? rt('alert.scannerSilent', p) : rt('alert.scanner', { ...p, of: scanWhy(x.of ?? '') })
    case 'device.silent': return rt(x.id.endsWith('-0') ? 'alert.silentNever' : 'alert.silent', p)
    case 'device.apart': return rt('alert.apart', p)
    case 'device.behind': return rt('alert.behind', p)
    case 'device.ahead': return rt('alert.ahead', p)
    case 'device.like': return rt('alert.like', p)
    case 'access.older': return who ? `${rt('alert.older')} ${rt('alert.olderBy', p)}` : rt('alert.older')
    case 'phone.pause': return rt('alert.phone', p)
    case 'phone.reset': return rt('alert.reset', p)
    case 'update.back': return rt('alert.back', p)
    case 'update.stopped': return rt('alert.stopped', p)
    case 'update.agents': return rt('alert.agents')
    case 'recording.cleared': return rt('alert.cleared')
    case 'recording.full': return rt('alert.full')
    case 'switched': return rt('alert.switched', p)
    case 'switched.off': return who ? rt('alert.off', p) : rt('alert.offRoot')
    case 'outside.on': return rt('alert.outside', p)
    case 'permit.ends': return rt('alert.permit')
    case 'codes.wrong': return rt('alert.codes', p)
    case 'codes.new': return rt('alert.newCodes', p)
    case 'device.late': return x.names.length > 1 ? rt('alert.lateMany', { ...p, n: x.names.length, names: x.names.join(', ') }) : rt('alert.late', p)
    case 'agent.old': return rt('alert.noNews', p)
  }
  return x.kind
}

function AlertList({ list, fresh }: { list: Alert[]; fresh?: boolean }) {
  return (
    <ul className={cn('rounded-lg border divide-y divide-border', fresh ? 'border-warning/40 bg-warning/10' : 'border-border bg-card/60')}>
      {together(list).map(x => {
        const Icon = x.kind.startsWith('access.') && x.kind !== 'access.older' ? Bell : CircleAlert
        return (
          <li key={x.id} className="flex items-start gap-3 px-4 py-3">
            <Icon className={cn('w-4 h-4 mt-0.5 shrink-0', fresh ? 'text-warning' : 'text-muted-foreground')} />
            <div className="min-w-0 flex-1">
              <p className="text-sm break-words">{alertText(x)}</p>
              {!!x.facts?.length && <Effects list={x.facts} className="mt-1.5 text-xs" />}
              {fresh && x.facts?.some(f => f.more && ['key', 'computer', 'person', 'manages'].includes(f.what)) && <p className="mt-1.5 text-xs">{rt('alert.stop')}</p>}
              {x.part && <p className="mt-1.5 text-xs text-warning">{rt('alert.part')}</p>}
            </div>
            <span className="text-[11px] text-muted-foreground whitespace-nowrap mt-0.5">{dateTime(x.at)}</span>
          </li>
        )
      })}
    </ul>
  )
}

/** Access to a device for a limited time. Whoever lacks a right asks those who may confirm changes. With give, whoever may confirm them gives it to
 *  somebody here without a question. For oneself it is a question, unless one admin confirms everything (one). */
export function AskAccess({ device: d, give, onClose, onDone }: { device: { id: string; name: string; ask?: string[]; kinds?: string[] }; give?: { list: number; people: Person[]; one: boolean }; onClose: () => void; onDone: () => void }) {
  const me = give?.people.find(p => p.me)?.id ?? '', draft = useDraft(onDone)
  const [who, setWho] = useState(d.ask?.length ? me : '')
  const gives = !!give && (who !== me || give.one)
  const ask = (gives && who !== me ? d.kinds : d.ask) ?? [], kinds = ask.filter(k => !k.startsWith('copy-') && !(k === 'screen-view' && ask.includes('screen'))), files = ask.filter(k => k.startsWith('copy-'))
  const [chosen, setWhat] = useState<string[]>(kinds.slice(0, 1))
  const what = chosen.filter(k => kinds.includes(k))
  const [copy, setCopy] = useState(false)
  const [hours, setHours] = useState(4)
  const [why, setWhy] = useState('')
  const [problem, setProblem] = useState<Problem | null>(null)
  const [busy, setBusy] = useState(false)
  const copies = files.length > 0 && what.some(k => k === 'terminal' || k === 'screen'), ready = what.length > 0 && (gives ? who !== '' : why.trim().length >= 3) && !busy
  const all = [...what, ...(copies && copy ? files : [])], user = give?.people.find(p => p.id === who)?.username ?? ''
  const send = async () => {
    if (!ready) return
    if (gives) return draft.go(() => service.GiveFor(give.list, who, d.id, all, hours))
    setBusy(true)
    try {
      await service.AskAccess(d.id, all, hours, why.trim())
      toast(rt('askedToast'), 'success')
      onClose()
    } catch (e) { setProblem(problemOf(e)); setBusy(false) }
  }
  const box = 'w-4 h-4 accent-[hsl(var(--primary))]', line = 'flex items-center gap-2.5 text-sm font-normal text-foreground cursor-pointer'
  const select = 'mt-1.5 h-9 w-full rounded-md border border-input bg-background px-3 text-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring'
  const failed = gives ? draft.problem : problem
  if (draft.draft) return <Review draft={draft.draft} title={rt('giveTitle', { user, name: d.name })} label={rt('giveIt')} onBack={draft.back} onDone={onDone} />
  return (
    <DashboardDialog open title={rt('askTitle', { name: d.name })} onClose={onClose} footer={<>
      <Button variant="ghost" size="sm" onClick={onClose}>{t('common.cancel')}</Button>
      <Button size="sm" disabled={!ready || draft.busy} onClick={() => void send()}>{rt(gives ? 'goOnStep' : 'ask')}</Button>
    </>}>
      <form className="text-xs font-medium text-foreground" onSubmit={e => { e.preventDefault(); void send() }}>
        <p className="font-normal text-sm text-muted-foreground">{rt(gives ? 'giveText' : 'askText')}</p>
        {give && <label className="block mt-4">{rt('giveWho')}
          <select value={who} onChange={e => setWho(e.target.value)} className={select}>
            <option value="" disabled />
            {give.people.filter(p => !p.me || d.ask?.length).map(p => <option key={p.id} value={p.id}>{p.me ? `${p.username} (${rt('you')})` : p.name ? `${p.username} (${p.name})` : p.username}</option>)}
          </select>
        </label>}
        <fieldset className="mt-4 space-y-1.5"><legend className="mb-1.5">{rt(gives ? 'giveWhat' : 'askWhat')}</legend>
          {kinds.map(k => <label key={k} className={line}><input type="checkbox" className={box} checked={what.includes(k)} onChange={e => setWhat(w => e.target.checked ? [...w, k] : w.filter(x => x !== k))} />{kindsText([k])}</label>)}
          {copies && <label className={line}><input type="checkbox" className={box} checked={copy} onChange={e => setCopy(e.target.checked)} />{kindsText(files)}</label>}
        </fieldset>
        <label className="block mt-4">{rt('askLong')}
          <select value={hours} onChange={e => setHours(Number(e.target.value))} className={select}>
            {LONGS.map(h => <option key={h} value={h}>{longText(h)}</option>)}
          </select>
        </label>
        {!gives && <WhyField value={why} onChange={setWhy} />}
        {failed && <div className="mt-4 font-normal"><ProblemText problem={failed} /></div>}
        <button type="submit" className="hidden" />
      </form>
    </DashboardDialog>
  )
}

/** One line that others read before they decide. Its length counts in bytes, so letters with marks count twice. */
const cut = (text: string, max: number) => { while (new TextEncoder().encode(text.trim()).length > max) text = text.slice(0, -1); return text }
function WhyField({ value, onChange, focus, max = 200 }: { value: string; onChange: (text: string) => void; focus?: boolean; max?: number }) {
  return <label className="block mt-4 text-xs font-medium text-foreground">{rt('whyLabel')}<Input autoFocus={focus} autoComplete="off" maxLength={200} placeholder={rt('whyExample')} className="mt-1.5" value={value} onChange={e => onChange(cut(e.target.value, max))} /></label>
}

/** What somebody says before a connection that needs others. files: also those for which somebody has to agree. */
export interface Said { why: string; files: boolean }
const asksWhy = (n: Needs, s: Said) => !!n.critical || !!n.who || !!n.files && s.files
export const saidIt = (n: Needs, s: Said) => !asksWhy(n, s) || s.why.trim().length >= 3
export const asksOthers = (n: Needs) => !!n.critical || !!n.who || !!n.files

/** Whom a connection needs, and the line for them. By a rule somebody may read it on the phone, so it is short. */
export function ForOthers({ needs: n, value: v, focus, onChange }: { needs: Needs; value: Said; focus?: boolean; onChange: (said: Said) => void }) {
  const rule = [n.who, v.files ? n.files : undefined].filter(w => w !== undefined), who = [...new Set(rule.flat())]
  return <>
    {n.files && <label className="mt-4 flex items-start gap-2.5 text-sm font-normal text-foreground cursor-pointer"><input type="checkbox" className="mt-0.5 w-4 h-4 shrink-0 accent-[hsl(var(--primary))]" checked={v.files} onChange={e => onChange({ ...v, files: e.target.checked })} />{n.files.length ? rt('filesToo', { who: oneOf(n.files) }) : rt('approveBoth')}</label>}
    {asksWhy(n, v) && <><WhyField focus={focus} max={n.critical ? 200 : 80} value={v.why} onChange={why => onChange({ ...v, why })} />
      <p className="mt-1.5 text-xs">{[n.critical, rule.length > 0 && (rule.every(w => w.length) ? rt('whyYes', { who: oneOf(who) }) : rt('whyNobody'))].filter(Boolean).join(' ')}</p></>}
  </>
}

/** The same in a window of its own, before anything else than a terminal is opened. */
export function WhyDialog({ title, needs, onClose, onGo }: { title: string; needs: Needs; onClose: () => void; onGo: (said: Said) => void }) {
  const [said, setSaid] = useState<Said>({ why: '', files: false }), ready = saidIt(needs, said)
  const go = () => { if (ready) onGo({ ...said, why: said.why.trim() }) }
  return (
    <DashboardDialog open title={title} onClose={onClose} footer={<>
      <Button variant="ghost" size="sm" onClick={onClose}>{t('common.cancel')}</Button>
      <Button size="sm" disabled={!ready} onClick={go}>{t('common.connect')}</Button>
    </>}>
      <form className="-mt-1.5" onSubmit={e => { e.preventDefault(); go() }}><ForOthers focus needs={needs} value={said} onChange={setSaid} /><button type="submit" className="hidden" /></form>
    </DashboardDialog>
  )
}
