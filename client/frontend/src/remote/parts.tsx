import { createContext, useContext, useEffect, useState } from 'react'
import { AlertCircle, Check, Copy, Eye, KeyRound, Laptop, Loader2, RotateCw, Search, Smartphone, Users } from 'lucide-react'
import { DashboardDialog } from '../components/dashboard/DashboardDialog'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { getLang, t } from '../i18n'
import { cn } from '../lib/cn'
import { isMac } from '../lib/platform'
import { ClipboardSetText, EventsOff, EventsOn, Quit, WindowHide } from '../../wailsjs/runtime/runtime'
import { problemOf, service, signs, type Access, type Approve, type OnPhone, type Other, type Person, type Problem } from './api'
import { Asked, CodeNow, type KeyAsks } from './CodeNow'
import { ct } from './choice'
import { WhichKeys } from './Codes'
import { reason as said, rt, why } from './texts'

/** For buttons around a terminal: after a click with the mouse the keys still go there. */
export const keepFocus = (e: React.MouseEvent) => e.preventDefault()

export function IconButton({ icon: Icon, label, onClick }: { icon: React.ElementType; label: string; onClick: () => void }) {
  return (
    <button type="button" onClick={onClick} onMouseDown={keepFocus} aria-label={label} title={label}
      className="inline-flex items-center justify-center w-8 h-8 rounded-md text-muted-foreground hover:text-foreground hover:bg-secondary transition-colors cursor-pointer">
      <Icon className="w-4 h-4" />
    </button>
  )
}

/** These say everything already, with the detail in it. */
const UNTIL = ['phone-busy', 'phone-pause', 'phone-limit', 'not-again', 'code-pause']
const SAID = ['key-firmware', 'ended', 'others-no', 'no-rules', 'roles-changed', 'nobody-left', 'same-computer', 'unmarked', 'shut-down', 'lost-server', 'lost-device', 'denied', 'no-answer', ...UNTIL]
/** For the sentences that name a time: when the phone may be asked again. */
const until = (detail: string): Record<string, string> => ({ until: Number(detail) ? new Date(Math.ceil(Number(detail) / 60) * 60_000).toLocaleTimeString(locale(), { hour: '2-digit', minute: '2-digit' }) : '…' })

/** For the refusal of a security key: which one it was, its firmware, and what it needs. */
const refused = (detail: string) => { const [model = '', firmware, needs = ''] = detail.split('|'); return ct('refused', { model, firmware: firmware || '?', needs }) }

/** The small line below: what the device or the server has said about it. */
function Reason({ detail }: { detail: string }) {
  const { text, known } = said(detail)
  return <p className={cn('mt-0.5 text-[11px] text-muted-foreground break-words line-clamp-2 selectable', !known && 'font-mono')} title={text}>{text}</p>
}

/** Why a session has ended, and what comes next. */
export function Ended({ why: reason, code, detail, device, user, children }: { why: string; code: number; detail: string; device?: string; user?: string; children?: React.ReactNode }) {
  return (
    <div role="status" className="flex items-center gap-4 px-4 py-3 border-t border-border bg-card shrink-0">
      <div className="min-w-0 flex-1">
        <p className="text-sm">{why(reason, { code, name: detail, device: device ?? '', user: user ?? '', ...until(detail) })}</p>
        {detail && !SAID.includes(reason) && <Reason detail={detail} />}
      </div>
      {children}
    </div>
  )
}

/** Who watches this session, and who did until when. */
export interface Watch { now: string[]; before: { name: string; until: number }[] }
export const nobody: Watch = { now: [], before: [] }

export function watchedNow(w: Watch, now: string[], time: number): Watch {
  const left = [...new Set(w.now)].filter(n => !now.includes(n)).map(name => ({ name, until: time }))
  return { now, before: [...left, ...w.before.filter(b => !now.includes(b.name) && !left.some(l => l.name === b.name))] } // the last one first
}

/** Stays until there is a new session, so a short look doesn't go unnoticed either. */
export function WatchedBefore({ list }: { list: Watch['before'] }) {
  const words = list.map(b => rt('watchedUntil', { name: b.name, time: clock(b.until) })).join(', ')
  return (
    <span role="status" title={words} className="flex items-center gap-1.5 min-w-0 h-6 px-2 rounded-full border border-warning/40 text-warning">
      <Eye className="w-3.5 h-3.5 shrink-0" /><span className="truncate">{words}</span>
    </span>
  )
}

/** Always there while somebody watches. The names come from the device. */
export function WatchedBy({ names }: { names: string[] }) {
  const all = names.join(', '), words = names.length === 1 ? rt('watchedBy', { names: all }) : rt('watchedByMany', { n: names.length, names: all })
  return (
    <span role="status" title={words} className="flex items-center gap-1.5 min-w-0 h-6 px-2 rounded-full bg-warning/15 text-warning font-medium">
      <Eye className="w-3.5 h-3.5 shrink-0" /><span className="truncate">{words}</span>
    </span>
  )
}

export function Tool({ icon: Icon, label, onClick, disabled }: { icon: React.ElementType; label: string; onClick: () => void; disabled?: boolean }) {
  return (
    <button
      type="button" onClick={onClick} onMouseDown={keepFocus} disabled={disabled} aria-label={label} title={label}
      className="inline-flex items-center justify-center w-7 h-7 rounded-md text-muted-foreground hover:text-foreground hover:bg-secondary transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
    >
      <Icon className="w-3.5 h-3.5" />
    </button>
  )
}

/** A code that people compare or write down, large. A long one has two lines. */
export function Code({ code }: { code: string }) {
  const long = code.length > 20, at = 20
  return (
    <p className="mt-3 py-4 rounded-md border border-border bg-background text-center font-mono text-xl leading-relaxed tracking-wide text-foreground selectable">
      {long ? <>{code.slice(0, at)}<br />{code.slice(at)}</> : code}
    </p>
  )
}

/** Something that is typed or pasted elsewhere. */
export function Command({ text }: { text: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <div className="mt-3 flex items-start gap-2 pl-3 pr-1.5 py-1.5 rounded-md bg-secondary/60">
      <p className="min-w-0 flex-1 py-2 font-mono text-xs text-foreground [overflow-wrap:anywhere] selectable">{text}</p>
      <Button type="button" variant="outline" size="sm" onClick={() => void ClipboardSetText(text).then(ok => setCopied(ok))}>
        {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}{copied ? rt('copied') : rt('copy')}
      </Button>
    </div>
  )
}

/** What it means to go back to one admin, for whoever proposes it and for the colleague who agrees. */
export const oneAdminThen = (people: Person[]) => rt('oneAdminThen', { who: people.filter(p => p.manages && signs(p)).map(p => p.username).join(', ') })

/** Under an installer or a line without the domain, with the way to the permit. */
export function LocalOnly() {
  const permit = useContext(AskPermit)
  return <p className="mt-4 text-xs">{rt('localOnly')}{permit && <> <button type="button" className="text-primary hover:underline cursor-pointer" onClick={permit.ask}>{rt('permitAsk')}</button></>}</p>
}

export function ProblemText({ problem, params }: { problem: Problem; params?: Record<string, string> }) {
  const permit = useContext(AskPermit), ask = permit?.ask
  const [before] = useState(permit?.got)
  if (problem.code === 'needs-permit' && permit && permit.got !== before) return null // it has come meanwhile
  return (
    <Notice>
      <p>{problem.code === 'key-firmware' ? refused(problem.detail) : why(problem.code, { ...until(problem.detail), ...params })}</p>
      {problem.detail && !SAID.includes(problem.code) && <Reason detail={problem.detail} />}
      {problem.code === 'needs-permit' && ask && <Button type="button" size="sm" variant="outline" className="mt-2.5" onClick={ask}>{rt('permitAsk')}</Button>}
      {['key-firmware', 'key-model', 'key-unfit', 'only-key'].includes(problem.code) && <WhichKeys className="mt-1.5 block" />}
    </Notice>
  )
}

export function Notice({ children }: { children: React.ReactNode }) {
  return (
    <div role="alert" className="flex items-start gap-2.5 px-4 py-3 rounded-lg border border-warning/40 bg-warning/10 text-sm text-foreground">
      <AlertCircle className="w-4 h-4 mt-0.5 shrink-0 text-warning" />
      <div className="min-w-0 flex-1">{children}</div>
    </div>
  )
}

export function SearchField({ label, value, onChange }: { label: string; value: string; onChange: (text: string) => void }) {
  return (
    <div className="relative w-full max-w-xs">
      <Search className="absolute left-2.5 top-2.5 w-4 h-4 text-muted-foreground pointer-events-none" />
      <Input type="search" aria-label={label} placeholder={label} className="pl-8" value={value} onChange={e => onChange(e.target.value)} />
    </div>
  )
}

/** One of two ways, in a radiogroup. */
export function Way({ icon: Icon, label, active, onClick }: { icon: React.ElementType; label: string; active: boolean; onClick: () => void }) {
  return (
    <button type="button" role="radio" aria-checked={active} onClick={onClick}
      className={cn('flex items-center justify-center gap-1.5 h-8 px-2 rounded text-[13px] font-medium transition-colors cursor-pointer',
        active ? 'bg-card text-foreground shadow-sm' : 'hover:text-foreground')}>
      <Icon className="w-3.5 h-3.5" />{label}
    </button>
  )
}

const PHONE_KEY = 'proidentity:remotePhone', WAYS = ['key', 'phone', 'code'] as const
/** Whoever has several of them chooses once, and the app remembers it on this computer. */
export const wants = (): Other => { try { return WAYS[Number(localStorage.getItem(PHONE_KEY))] ?? 'key' } catch { return 'key' } }
export const wantsPhone = () => wants() === 'phone'
const choose = (way: Other) => {
  try { localStorage.setItem(PHONE_KEY, String(WAYS.indexOf(way))) } catch { /* only for this time then */ }
  return service.UseCode(way === 'code')
}
const ICONS = { key: KeyRound, phone: Smartphone, code: Laptop }

/** With what this person approves something. choice: the question, if there is one. every: also a phone or a code will do. */
export function useWay(a: Access | null, every = true) {
  const [wanted, setWanted] = useState(wants)
  const ways: Other[] = [...(a?.keys.length ? ['key' as const] : []), ...(a?.phone && every ? ['phone' as const] : []), ...(a?.code && every ? ['code' as const] : [])]
  const way = ways.includes(wanted) ? wanted : ways[0]
  const set = (way: Other) => { setWanted(way); void choose(way) }
  return { none: !way, phone: way === 'phone', choice: ways.length > 1 && (
    <div className="mt-4">
      <p className="text-xs font-medium text-foreground">{rt('approveWith')}</p>
      <div role="radiogroup" aria-label={rt('approveWith')} className={cn('mt-1.5 grid gap-1 p-1 rounded-md bg-secondary/60', ways.length > 2 ? 'grid-cols-[auto_1fr_1fr]' : 'grid-cols-2')}>
        {ways.map(w => <Way key={w} icon={ICONS[w]} label={rt(w === 'key' ? 'securityKey' : w === 'phone' ? 'phone' : 'phoneCode')} active={w === way} onClick={() => set(w)} />)}
      </div>
    </div>
  ) }
}

/** The other one, from now on. */
function OtherWay({ other, onClick }: { other: Other; onClick: () => void }) {
  const Icon = ICONS[other]
  return <Button size="sm" variant="outline" onClick={() => { void choose(other).then(onClick) }}><Icon className="w-3.5 h-3.5" />{rt(other === 'phone' ? 'approveOnPhone' : other === 'code' ? 'approveWithCode' : 'approveWithKey')}</Button>
}

/** Below a connection that has ended: once more. */
export function Again({ other, onClick }: { other?: Other; onClick: () => void }) {
  return <>
    {other && <OtherWay other={other} onClick={onClick} />}
    <Button size="sm" autoFocus onClick={onClick}><RotateCw className="w-3.5 h-3.5" />{rt('again')}</Button>
  </>
}

/** One use of the security key or the phone: busy while it is asked. shows: what stands on the phone meanwhile. */
export function useTouch() {
  const [busy, setBusy] = useState(false)
  const [shows, setShows] = useState<OnPhone | null>(null)
  const [problem, setProblem] = useState<Problem | null>(null)
  const run = async (use: () => Promise<OnPhone | null | void>, done?: () => void) => {
    setBusy(true)
    setProblem(null)
    try {
      const phone = await use()
      if (phone) {
        setShows(phone)
        await service.PhoneAnswers()
      }
      done?.()
    } catch (e) {
      setProblem(problemOf(e))
    } finally {
      setBusy(false)
      setShows(null)
    }
  }
  return { busy, shows, problem, run }
}

/** Says that the key waits now, or has the field for the code from the phone. twice: a new key is asked two times. */
export function TouchNow({ twice }: { twice?: boolean }) {
  const asks = useContext(Asked), mine = useContext(Mine)
  if (asks?.do === 'code') return <CodeNow />
  if (mine.code && !twice) return <p role="status" className="flex items-center gap-2.5 px-4 py-3 text-sm"><Loader2 className="w-4 h-4 animate-spin text-primary" /></p>
  return (
    <p role="status" className="flex items-center gap-2.5 px-4 py-3 rounded-lg border border-primary/40 bg-primary/10 text-sm text-foreground">
      <KeyRound className="w-4 h-4 shrink-0 text-primary animate-pulse" />{twice ? rt('touchTwice') : rt('touch')}
    </p>
  )
}

/** What the phone is asked now, in its own words. The person compares the two. */
export function PhoneShows({ shows }: { shows: OnPhone }) {
  const code = shows.fields.find(f => f.label === 'Code')?.value
  return <>
    <p className="flex items-start gap-2 text-sm font-semibold leading-snug text-foreground"><Smartphone className="w-4 h-4 mt-0.5 shrink-0 text-primary animate-pulse" />{rt('approvePhone')}</p>
    {code && <><p className="mt-1.5 text-xs text-muted-foreground">{rt('approvePhoneText')}</p><Code code={code} /></>}
    <p className="mt-3 text-xs text-muted-foreground">{rt('phoneShows')}</p>
    <p className="mt-1.5 text-sm font-medium text-foreground" lang="en">{shows.title}</p>
    <Rows rows={shows.fields.filter(f => f.label !== 'Code').map(f => [f.label, f.value])} lang="en" />
  </>
}

/** While the phone is asked, beside the connections. */
export function PhoneNow({ shows }: { shows: OnPhone | null }) {
  return (
    <div role="status" className="px-4 py-3 rounded-lg border border-primary/40 bg-primary/10">
      {shows ? <PhoneShows shows={shows} /> : <p className="flex items-center gap-2.5 text-sm text-foreground"><Loader2 className="w-4 h-4 shrink-0 animate-spin text-primary" />{rt('phoneAsking')}</p>}
    </div>
  )
}

const Rows = ({ rows, lang }: { rows: string[][]; lang?: string }) => (
  <dl lang={lang} className="mt-1.5 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-sm">
    {rows.map(([label, value]) => <div key={label} className="contents"><dt className="text-muted-foreground">{label}</dt><dd className="font-medium text-foreground break-words">{value}</dd></div>)}
  </dl>
)

/** What this person can confirm with. RemotePage knows it. key: a security key, or this computer. code: the code from the phone comes next. */
export const Mine = createContext({ key: true, phone: false, code: false, name: '' })

/** Asks for a free permit. null: this person can't do that. */
export const AskPermit = createContext<{ ask: () => void; /** Counts the permits that were opened here. */ got: number } | null>(null)
export const onlyPhone = (m: { key: boolean; phone: boolean }) => m.phone && !m.key

/** Somebody with a phone reads before the click that only the security key does this. */
export function OnlyKey({ why }: { why: string }) {
  const mine = useContext(Mine)
  return mine.phone && <p className="mt-4 flex items-start gap-2 text-xs"><KeyRound className="w-3.5 h-3.5 mt-px shrink-0" /><span>{why}{!mine.key && ` ${rt('onlyKeyNone')}`}</span></p>
}

/** A question that somebody answers with the security key or on the phone. Closing it meanwhile cancels that, too. */
export function TouchDialog({ title, label, phone, either, danger, ready = true, wide, touch, onClose, onConfirm, left, children }: {
  title: string; label: string; phone?: boolean; either?: boolean /* the person chooses */; danger?: boolean; ready?: boolean; wide?: boolean; touch: ReturnType<typeof useTouch>; onClose: () => void; onConfirm: () => void; left?: React.ReactNode; children: React.ReactNode
}) {
  const cancel = () => { if (touch.busy) void service.CancelKey(); else onClose() }
  const mine = useContext(Mine), Icon = phone ? Smartphone : mine.code ? Check : KeyRound, hint = !phone && !either, without = onlyPhone(mine) && hint
  return (
    <DashboardDialog open wide={wide} title={title} onClose={cancel} footer={<>
      {left && !touch.busy && <div className="mr-auto">{left}</div>}
      <Button variant="ghost" size="sm" onClick={cancel}>{t('common.cancel')}</Button>
      {!without && <Button size="sm" variant={danger ? 'destructive' : 'primary'} disabled={!ready || touch.busy} onClick={onConfirm}><Icon className="w-3.5 h-3.5" />{label}</Button>}
    </>}>
      {!touch.shows && children}
      {hint && !touch.busy && !mine.code && <OnlyKey why={rt('onlyKeyChange')} />}
      {touch.busy ? <div className={touch.shows ? 'mt-3' : 'mt-4'}>{phone ? <PhoneNow shows={touch.shows} /> : <TouchNow />}</div> : touch.problem && <div className="mt-4"><ProblemText problem={touch.problem} /></div>}
    </DashboardDialog>
  )
}

export const kindName = (kind: string) => kind === 'watch' ? rt('kindWatch') : kind === 'screen' ? rt('kindScreen') : kind === 'screen-view' ? rt('kindSee') : kind === 'web' ? rt('web') : kind === 'desktop' ? rt('desktop') : kind === 'vnc' ? rt('vnc') : rt('kindTerminal')
/** An address as somebody has typed it, and what the device in between has found behind a name. */
export const where = (address: string, at: string) => at ? `${address} (${at})` : address

/** A session with pictures and not with letters. */
export const ofScreen = (kind: string) => kind.startsWith('screen') || kind === 'web' || kind === 'desktop' || kind === 'vnc'

/** The app has made this recording, because the device in between can't look into it: papers.InApp. */
export const inApp = (r: { kind: string; through?: string }) => !!r.through && r.kind !== 'terminal' && ofScreen(r.kind)

/** One admin or two people: how many confirm changes. */
export function HowMany({ title, one, onChange, disabled }: { title: string; one: boolean; onChange: (one: boolean) => void; disabled?: boolean }) {
  return (
    <fieldset disabled={disabled} className="pt-1 space-y-2">
      <legend className="mb-2 text-sm font-medium text-foreground">{title}</legend>
      {[true, false].map(x => (
        <label key={String(x)} className={cn('flex items-start gap-3 px-3 py-2.5 rounded-lg border cursor-pointer transition-colors', one === x ? 'border-primary/60 bg-primary/10' : 'border-border hover:bg-accent/40')}>
          <input type="radio" name="how-many" className="mt-0.5 w-4 h-4 shrink-0 accent-[hsl(var(--primary))]" checked={one === x} onChange={() => onChange(x)} />
          <span className="text-sm text-foreground">{rt(x ? 'oneAdmin' : 'twoAdmins')}<span className="block text-xs text-muted-foreground">{rt(x ? 'oneAdminText' : 'twoAdminsText')}</span></span>
        </label>
      ))}
    </fieldset>
  )
}

/** Inside a sentence. Only the first letter: German nouns keep theirs. */
export const inside = (text: string) => text[0].toLowerCase() + text.slice(1)
/** Somebody whom a rule names: a person, or a role. */
export const roleOr = (x: { name: string; role?: boolean }) => x.role ? rt('theRole', { name: x.name }) : x.name

/** "anna or jana" */
export const oneOf = (names: string[]) => names.length < 2 ? names.join('') : `${names.slice(0, -1).join(', ')} ${rt('or')} ${names.at(-1)}`

/** What somebody approves. others: and what comes after it. */
function rowsOf(a: Approve, others: boolean): string[][] {
  const files = a.copy_to && a.copy_from ? 'approveBoth' : a.copy_to ? 'approveTo' : a.copy_from ? 'approveBack' : null
  return [[rt('approveDevice'), a.device], ...(a.through ? [[rt('throughWhich'), a.through]] : []), [rt('approveWhat'), kindName(a.kind)], ...(files ? [[rt('files'), rt(files)]] : []),
    [rt('approveFrom'), rt('approveFromText', { computer: a.computer, user: a.username })], [rt('approveUntil'), dateTime(a.until)],
    ...(a.why ? [[rt('approveWhy'), a.why], ...(others ? [[rt('approveThen'), !a.others ? rt('approveAlone') : a.others === 1 ? rt('approveOne') : rt('approveMany', { n: a.others })]] : [])] : [])]
}

/** The same rows for whoever connects and for the others who agree to it. */
export function ApproveRows({ approve }: { approve: Approve }) { return <Rows rows={rowsOf(approve, false)} /> }

/** Before a connection: what the person approves, then the touch or the phone. For the key Windows shows its own
 *  window above it. With a critical device others are asked then. */
export function Approving({ approve: a, onCancel, onAgain }: { approve: Approve; onCancel: () => void; onAgain: () => void }) {
  const card = 'w-full max-w-sm rounded-lg border border-border bg-card p-5 animate-fade-in'
  if (a.waits) {
    const missing = Math.max(1, (a.others ?? 1) - a.waits.agreed.length)
    return (
      <div role="status" className={card}>
        <p className="flex items-start gap-2 text-sm font-semibold leading-snug"><Users className="w-4 h-4 mt-0.5 shrink-0 text-primary animate-pulse" />{missing === 1 ? rt('othersTitle1') : rt('othersTitle', { n: missing })}</p>
        <p className="mt-3 text-sm text-muted-foreground">{rt(missing === 1 ? 'othersText' : 'othersTextMany', { who: missing === 1 ? oneOf(a.waits.who) : a.waits.who.join(', '), until: hour(a.waits.until) })}</p>
        {a.waits.agreed.length > 0 && <p className="mt-3 flex items-center gap-1.5 text-sm"><Check className="w-3.5 h-3.5 text-success" />{rt('othersYes', { names: a.waits.agreed.join(', ') })}</p>}
        <p className="mt-3 text-xs text-muted-foreground">{rt('approveWhy')}: {a.why}</p>
        <div className="mt-4 flex justify-end"><Button size="sm" variant="ghost" onClick={onCancel}>{t('common.cancel')}</Button></div>
      </div>
    )
  }
  return (
    <div role="status" className={card}>
      {a.phone ? <PhoneShows shows={a.phone} /> : <>
        {!a.code && <p className="flex items-start gap-2 text-sm font-semibold leading-snug"><KeyRound className="w-4 h-4 mt-0.5 shrink-0 text-primary animate-pulse" />{rt('touch')}</p>}
        <p className={cn('text-xs text-muted-foreground', !a.code && 'mt-3')}>{rt(a.code ? 'codeThis' : 'approveThis')}</p>
        <Rows rows={rowsOf(a, true)} />
        {a.code && <div className="mt-4"><CodeNow /></div>}
      </>}
      {(a.phone || a.other || a.code) && <div className="mt-4 flex flex-wrap justify-end gap-2">
        {(a.phone || a.code) && <Button size="sm" variant="ghost" onClick={onCancel}>{t('common.cancel')}</Button>}
        {a.other && <OtherWay other={a.other} onClick={onAgain} />}
      </div>}
    </div>
  )
}

/** Only where the app talks to the key itself (Mac): asks for the PIN, and says when to touch. The PIN
 *  goes to the key and nowhere else. */
export function KeyPrompt({ asks, setAsks }: { asks: KeyAsks | null; setAsks: (x: KeyAsks | null) => void }) {
  const [pin, setPin] = useState('')
  useEffect(() => {
    EventsOn('remote.key', (x: KeyAsks) => { setPin(''); setAsks(x.do ? x : null) })
    return () => EventsOff('remote.key')
  }, [])
  if (!asks || asks.do === 'code') return null // that field stands below what it is for: CodeNow
  const cancel = () => { setPin(''); void service.CancelKey() }
  const send = () => { if (pin.length < 4) return; void service.PIN(pin); setPin(''); setAsks({ do: 'touch' }) }
  return (
    <DashboardDialog open title={asks.do === 'pin' ? rt('pinTitle') : asks.do === 'finger' ? rt('finger') : asks.do === 'which' ? rt('whichKey') : rt('touch')} onClose={cancel} footer={<>
      <Button variant="ghost" size="sm" onClick={cancel}>{t('common.cancel')}</Button>
      {asks.do === 'pin' && <Button size="sm" disabled={pin.length < 4} onClick={send}>{rt('pinGoOn')}</Button>}
    </>}>
      {asks.do === 'pin' ? (
        <form onSubmit={e => { e.preventDefault(); send() }}>
          <p>{rt('pinText', { n: asks.tries ?? 0 })}</p>
          <Input type="password" autoFocus autoComplete="off" aria-label={rt('pinTitle')} maxLength={63} className="mt-3" value={pin} onChange={e => setPin(e.target.value)} />
        </form>
      ) : <p>{rt(asks.do === 'which' ? 'allBlink' : 'blinks')}</p>}
    </DashboardDialog>
  )
}

/** Somebody clicks the X of the window, or on a Mac quits the app, while a connection runs. Without an answer
 *  nothing happens. There the X only hides the window, so nobody is asked. */
export function LeavePrompt() {
  const [open, setOpen] = useState(0) // so many connections
  useEffect(() => {
    EventsOn('remote.leaving', (n: number) => setOpen(n))
    return () => EventsOff('remote.leaving')
  }, [])
  const leave = async (end: boolean) => {
    setOpen(0)
    if (end) await service.CloseAll()
    if (isMac) Quit()
    else WindowHide()
  }
  if (isMac) return (
    <DashboardDialog open={open > 0} title={open > 1 ? rt('quitManyTitle', { n: open }) : rt('quitTitle')} onClose={() => setOpen(0)} footer={<>
      <Button variant="ghost" size="sm" onClick={() => setOpen(0)}>{t('common.cancel')}</Button>
      <Button variant="destructive" size="sm" onClick={() => void leave(true)}>{rt('quitIt')}</Button>
    </>}>{rt('quitText')}</DashboardDialog>
  )
  return (
    <DashboardDialog open={open > 0} title={open > 1 ? rt('leaveManyTitle', { n: open }) : rt('leaveTitle')} onClose={() => setOpen(0)} footer={<>
      <Button variant="ghost" size="sm" onClick={() => setOpen(0)}>{t('common.cancel')}</Button>
      <Button variant="outline" size="sm" onClick={() => void leave(false)}>{rt('leaveGoesOn')}</Button>
      <Button variant="destructive" size="sm" onClick={() => void leave(true)}>{rt('end')}</Button>
    </>}>{rt('leaveText')}</DashboardDialog>
  )
}

/** Calls load at once and then again and again, always some time after the last answer. */
export function usePolling(active: boolean, load: () => Promise<void>, every = 5_000) {
  useEffect(() => {
    if (!active) return
    let timer = 0, over = false
    const again = async () => {
      await load()
      if (!over) timer = window.setTimeout(again, every)
    }
    void again()
    return () => { over = true; clearTimeout(timer) }
  }, [active, load, every])
}

const locale = () => getLang() === 'en' ? 'en-GB' : getLang()

export const clock = (ms: number) => new Date(ms).toLocaleTimeString(locale(), { hour: '2-digit', minute: '2-digit', second: '2-digit' })
export const hour = (sec: number) => new Date(sec * 1000).toLocaleTimeString(locale(), { hour: '2-digit', minute: '2-digit' })
/** The day, without a time. */
export const day = (sec: number) => new Date(sec * 1000).toLocaleDateString(locale(), { weekday: 'long', day: 'numeric', month: 'long' })
/** With the year. */
export const date = (sec: number) => new Date(sec * 1000).toLocaleDateString(locale(), { dateStyle: 'medium' })
export const dateTime = (sec: number) => new Date(sec * 1000).toLocaleString(locale(), { dateStyle: 'medium', timeStyle: 'short' })

/** Short, for a column. */
export const clockDate = (sec: number) => new Date(sec * 1000).toLocaleString(locale(), { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' })

/** "3:05" or "1:02:09". Never less than nothing: the clocks of server and device can differ. */
export function length(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000)), two = (n: number) => String(n).padStart(2, '0')
  return s < 3600 ? `${Math.floor(s / 60)}:${two(s % 60)}` : `${Math.floor(s / 3600)}:${two(Math.floor(s % 3600 / 60))}:${two(s % 60)}`
}
