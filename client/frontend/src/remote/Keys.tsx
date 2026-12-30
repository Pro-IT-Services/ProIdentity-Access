import { useEffect, useRef, useState } from 'react'
import { KeyRound, Laptop, Loader2, Smartphone } from 'lucide-react'
import { DashboardDialog } from '../components/dashboard/DashboardDialog'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { t } from '../i18n'
import { toast } from '../components/ui/Toast'
import { lonely, service, signs, type Access, type Key, type Person, type State } from './api'
import { AskChange, Review, useDraft } from './Changes'
import { AddComputer, CodeOff, HowConfirm, JoinComputer, LessSecure, NewPhones, WhichKeys } from './Codes'
import { PermitLine } from './Permit'
import { Code, Notice, PhoneNow, ProblemText, TouchNow, useTouch, useWay } from './parts'
import { rt } from './texts'

/** This person's own security keys and phones. What there is, or is just being done, stands first. */
export function KeysPage({ access: a, load, state, askAgain }: { access: Access; load: () => Promise<void>; state: State; askAgain: () => Promise<void> }) {
  const phoneFirst = !!a.own_phone || !a.keys.length && !a.code && !a.own && !a.next && !!a.phones?.length
  // A phone that waits moves to the top, away from where the person has just clicked.
  const phones = useRef<HTMLDivElement>(null)
  const [wanted, setWanted] = useState(0) // grows with each click on "Add phone", which stands beside the one for keys
  useEffect(() => { if (a.own_phone) phones.current?.scrollIntoView({ block: 'nearest' }) }, [a.own_phone?.code])
  return (
    <div className="flex flex-col gap-10 max-w-lg mx-auto px-6 py-10">
      <Keys access={a} load={load} phoneFirst={phoneFirst} onPhone={() => setWanted(n => n + 1)} />
      <div ref={phones} className={phoneFirst ? '-order-1' : undefined}><Phones access={a} load={load} wanted={wanted} /></div>
      <Server access={a} load={load} state={state} askAgain={askAgain} />
    </div>
  )
}

function Keys({ access: a, load, phoneFirst, onPhone }: { access: Access; load: () => Promise<void>; phoneFirst: boolean; onPhone: () => void }) {
  const touch = useTouch(), confirms = useDraft(() => { confirms.back(); void load() })
  const [removing, setRemoving] = useState<{ key: Key; list: number } | null>(null)
  const [recovering, setRecovering] = useState(false)
  const [adding, setAdding] = useState(false) // a further computer
  const [out, setOut] = useState<{ computer: Key; list: number } | null>(null)
  const [byCode, setByCode] = useState(false) // for the first time here
  const has = a.keys.length > 0, computers = a.computers ?? [], elsewhere = computers.length > 0 && !a.code, me = a.people.find(p => p.me)?.id ?? ''
  const register = () => void touch.run(() => service.RegisterKey(), () => void load())
  const waits = !a.next && a.own !== '' // for a colleague: the first key, or one in the place of a lost one

  return (
    <section aria-label={rt('keysTitle')}>
      <h1 className="text-base font-semibold">{waits ? rt('ownWaitsTitle') : has ? rt('keysTitle') : a.code ? rt('codeTitle') : elsewhere ? rt('joinTitle') : rt('registerTitle')}</h1>
      <div className="mt-2 text-sm text-muted-foreground space-y-3">
        <NewPhones access={{ ...a, new_phones: a.new_phones?.filter(p => p.me) }} load={load} onRecover={() => setRecovering(true)} />
        <CodeOff access={a} load={load} />
        {a.foreign && <Notice><p>{rt('foreignKey')}{!waits && ` ${rt('foreignNoCode')}`}</p></Notice>}
        {waits ? <>
          <p>{rt(lonely(a) ? 'ownWaitsSecond' : 'ownWaitsText')}</p>
          <Code code={a.own} />
          <p role="status" className="flex items-center justify-center gap-2 text-xs"><Loader2 className="w-3.5 h-3.5 animate-spin" />{rt('ownWaiting')}</p>
        </> : has ? <>
          <p>{rt('keysText')}</p>
          <ul className="rounded-lg border border-border bg-card/60 divide-y divide-border">
            {a.keys.map(k => (
              <li key={k.id} className="flex items-center gap-3 px-4 py-3">
                <span className="w-8 h-8 rounded-lg flex items-center justify-center border bg-success/10 border-success/30 text-success"><KeyRound className="w-4 h-4" /></span>
                <div className="min-w-0"><p className="text-sm font-semibold text-foreground truncate">{k.model}</p><p className="mt-0.5 text-[11px] font-mono truncate">{k.code}</p></div>
                {a.keys.length > 1 && <Button size="sm" variant="ghost" className="ml-auto" onClick={() => setRemoving({ key: k, list: a.list })}>{rt('remove')}</Button>}
              </li>
            ))}
          </ul>
          {a.keys.length < 2 && !a.next && !a.further && (a.manage || !a.phone) && <Notice><p>{rt('secondKey')}</p></Notice>}
        </> : a.code ? <><p>{rt('codeText')}</p><LessSecure /></> : elsewhere ? <JoinComputer waits={a.joining} onDone={load} onRecover={() => setRecovering(true)} /> : <>
          <p>{rt(a.phone ? 'keyToo' : 'registerText')}</p>
          {a.codes ? <HowConfirm code={byCode} onChange={setByCode} disabled={touch.busy} /> : <WhichKeys />}
          {!byCode && <p>{rt('keyNeeded')}</p>}
        </>}
        {computers.length > 0 && <>
          <p className="pt-2 font-medium text-foreground">{rt('computersTitle')}</p>
          <ul className="rounded-lg border border-border bg-card/60 divide-y divide-border">
            {computers.map(k => (
              <li key={k.id} className="flex items-center gap-3 px-4 py-3">
                <span className="w-8 h-8 rounded-lg flex items-center justify-center border bg-secondary/40 border-border"><Laptop className="w-4 h-4" /></span>
                <div className="min-w-0"><p className="text-sm font-semibold text-foreground truncate">{k.model}</p>{k.here && <p className="mt-0.5 text-[11px]">{rt('thisComputer')}</p>}</div>
                {!k.here && (has || a.code) && <Button size="sm" variant="ghost" className="ml-auto" onClick={() => setOut({ computer: k, list: a.list })} aria-label={`${rt('remove')}: ${k.model}`}>{rt('remove')}</Button>}
              </li>
            ))}
          </ul>
        </>}
        {a.older && <Notice><p>{rt('olderState')}{!!a.older_on && !!a.older_by?.length && ` ${rt('alert.olderBy', { name: a.older_on, who: a.older_by.join(', ') })}`}</p><Button size="sm" className="mt-2" onClick={() => setRecovering(true)}>{rt('recoverOpen')}</Button></Notice>}
        {a.further && (a.one_admin && a.manage ? <p>{rt('furtherOne')}</p> : <><p>{rt('furtherText')}</p><Code code={a.further} /></>)}
        {a.next && <Notice><p className="font-medium">{rt(has ? 'nextTitle' : 'nextTitleCode')}</p><p className="mt-0.5">{has ? rt(a.one_admin && a.manage ? 'nextTextOne' : 'nextText') : rt(a.one_admin && a.manage ? 'nextCode' : 'nextCodeTwo')}</p></Notice>}
        {touch.busy ? !(byCode && !has) && <TouchNow twice={!a.next} /> : (touch.problem ?? confirms.problem) && <ProblemText problem={(touch.problem ?? confirms.problem)!} />}
      </div>

      <div className="mt-5 flex flex-wrap justify-end gap-2">
        {touch.busy ? <Button size="sm" variant="ghost" onClick={() => void service.CancelKey()}>{t('common.cancel')}</Button>
          : a.next ? <>
            <Button size="sm" variant="ghost" onClick={() => void service.ForgetNewKey().then(load)}>{t('common.cancel')}</Button>
            {a.colleague && <Button size="sm" variant="outline" onClick={() => void touch.run(() => service.AskColleague(), () => void load())}>{rt('nextLost')}</Button>}
            <Button size="sm" disabled={confirms.busy} onClick={() => void confirms.go(() => service.ConfirmOwn(a.list))}><KeyRound className="w-3.5 h-3.5" />{rt(has ? 'nextGoOn' : 'recoverIt')}</Button>
          </>
          : waits ? <Button size="sm" variant="ghost" onClick={register}>{rt('registerOther')}</Button>
          : <>
            {!a.own_phone && (a.phones?.length ?? 0) < MAX_PHONES && <Button size="sm" variant="outline" onClick={onPhone}><Smartphone className="w-3.5 h-3.5" />{rt('phoneAdd')}</Button>}
            {a.code && !a.further && <Button size="sm" variant="outline" onClick={() => setAdding(true)}><Laptop className="w-3.5 h-3.5" />{rt('addComputer')}</Button>}
            {byCode && !has && !a.code ? <Button size="sm" onClick={() => void touch.run(() => service.RegisterComputer(), () => void load())}>{rt('goOnStep')}</Button>
              : !a.further && <Button size="sm" variant={has || phoneFirst || a.code || elsewhere ? 'outline' : 'primary'} onClick={register}><KeyRound className="w-3.5 h-3.5" />{has || a.code || elsewhere ? rt('keyAdd') : rt('register')}</Button>}
          </>}
      </div>
      {removing && <RemoveKey k={removing.key} person={a.people.find(p => p.me)?.id ?? ''} list={removing.list} onClose={() => { void load(); setRemoving(null) }} />}
      {recovering && <Recover access={a} load={load} onClose={() => setRecovering(false)} />}
      {adding && <AddComputer access={a} load={load} onClose={() => { setAdding(false); void load() }} />}
      {out && <AskChange danger title={rt('removeComputerTitle', { name: out.computer.model })} label={rt('remove')} say={<p>{rt('removeComputerText')}</p>} make={() => service.RemoveComputer(out.list, me, out.computer.id)} onClose={() => setOut(null)} onDone={() => { setOut(null); void load() }} />}
      {confirms.draft && <Review draft={confirms.draft} onBack={confirms.back} onDone={() => { confirms.back(); void load() }} />}
    </section>
  )
}

/** The code of the server, and the way back. */
function Server({ access: a, load, state, askAgain }: { access: Access; load: () => Promise<void>; state: State; askAgain: () => Promise<void> }) {
  const [recovering, setRecovering] = useState(false)
  return (
    <div className="pt-4 border-t border-border text-xs text-muted-foreground">
      {a.registered && <>
        <p>{rt('serverCode')}</p>
        <p className="mt-1.5 mb-4 font-mono text-sm text-foreground selectable">{a.server}</p>
      </>}
      <PermitLine state={state} askAgain={askAgain} />
      <p>{rt('recoverQuestion')} <button type="button" className="text-primary hover:underline cursor-pointer" onClick={() => setRecovering(true)}>{rt('recoverOpen')}</button></p>
      {recovering && <Recover access={a} load={load} onClose={() => setRecovering(false)} />}
    </div>
  )
}

const MAX_PHONES = 3

/** Phones that approve in the ProIdentity app. A new one counts once two people have confirmed it. Nobody has to compare its code first: the
 *  phone doesn't show it where it asks, so until somebody has, it stands there with a mark. */
function Phones({ access: a, load, wanted }: { access: Access; load: () => Promise<void>; wanted: number }) {
  const asks = useTouch()
  const [comparing, setComparing] = useState(false)
  const [other, setOther] = useState('')
  const [removing, setRemoving] = useState<{ phone: Key; access: Access } | null>(null)
  const phones = a.phones ?? [], me = a.people.find(p => p.me)
  const own = asks.busy ? undefined : a.own_phone, foreign = !!own && other === own.code
  const add = () => { setOther(''); void asks.run(() => service.AddPhone(), () => void load()) }
  const place = useRef<HTMLElement>(null)
  useEffect(() => {
    if (!wanted) return
    place.current?.scrollIntoView({ block: 'nearest' })
    if (a.add_phone && !asks.busy) add()
  }, [wanted])

  return (
    <section ref={place} aria-label={rt('phonesTitle')}>
      <h1 className="text-base font-semibold">{own && !foreign ? rt('phoneWaits') : phones.length ? rt('phonesTitle') : rt('phoneTitle')}</h1>
      <div className="mt-2 text-sm text-muted-foreground space-y-3">
        {asks.busy ? <PhoneNow shows={asks.shows} /> : foreign ? <Notice><p>{rt('phoneOther')}</p></Notice> : own ? <>
          <p>{rt('phoneWaitsText')}</p>
          {comparing && <div><p>{rt('phoneSame')}</p><Code code={own.code} /></div>}
          <p role="status" className="flex items-center gap-2 text-xs"><Loader2 className="w-3.5 h-3.5 animate-spin" />{rt('ownWaiting')}</p>
        </> : !a.add_phone && wanted ? <Notice><p>{rt('phoneNotSet')}</p></Notice> : !phones.length && <p>{rt(a.add_phone ? 'phoneText' : 'phoneNotSet')}</p>}
        {phones.length > 0 && (
          <ul className="rounded-lg border border-border bg-card/60 divide-y divide-border">
            {phones.map(k => (
              <li key={k.id} className="flex items-center gap-3 px-4 py-3">
                <span className="w-8 h-8 rounded-lg flex items-center justify-center border bg-success/10 border-success/30 text-success"><Smartphone className="w-4 h-4" /></span>
                <div className="min-w-0"><p className="text-sm font-semibold text-foreground truncate">{rt('phone')}</p><p className="mt-0.5 text-[11px] font-mono truncate">{k.code}</p>{k.not_compared && <p className="mt-0.5 text-[11px]">{rt('phoneNotCompared')}</p>}</div>
                {(a.keys.length > 0 || phones.length > 1) && <Button size="sm" variant="ghost" className="ml-auto" onClick={() => setRemoving({ phone: k, access: a })} aria-label={`${rt('remove')}: ${k.code}`}>{rt('remove')}</Button>}
              </li>
            ))}
          </ul>
        )}
        {asks.problem && <ProblemText problem={asks.problem} />}
      </div>

      <div className="mt-5 flex flex-wrap justify-end gap-2">
        {asks.busy ? <Button size="sm" variant="ghost" onClick={() => void service.CancelKey()}>{t('common.cancel')}</Button>
          : own && !foreign && comparing ? <>
            <Button size="sm" variant="ghost" onClick={() => { setOther(own.code); setComparing(false) }}>{rt('phoneNo')}</Button>
            <Button size="sm" onClick={() => setComparing(false)}>{rt('phoneYes')}</Button>
          </>
          : own && <>
            {a.add_phone && <Button size="sm" variant="ghost" onClick={add}>{rt(foreign ? 'phoneAdd' : 'phoneAgain')}</Button>}
            {!foreign && <Button size="sm" variant="outline" onClick={() => setComparing(true)}>{rt('phoneCompare')}</Button>}
          </>}
      </div>
      {removing && me && <RemovePhone phone={removing.phone} person={me} access={removing.access} onClose={() => { void load(); setRemoving(null) }} />}
    </section>
  )
}

/** An own one doesn't take itself away. */
export function RemovePhone({ phone: k, person: p, access: a, onClose }: { phone: Key; person: Person; access: Access; onClose: () => void }) {
  const way = useWay(a, !p.me || (a.phones?.length ?? 0) > 1)
  return (
    <AskChange danger title={rt('removePhoneTitle', { name: p.username })} label={rt('remove')} phone={way.phone} choice={way.choice} make={() => service.RemovePhone(a.list, p.id, k.id)} onClose={onClose} onDone={onClose}
      say={<><p>{rt('removePhoneText')}</p><p className="mt-3 text-foreground">{rt('phone')} <span className="font-mono text-xs text-muted-foreground">{k.code}</span></p></>} />
  )
}

export function RemoveKey({ k, person, list, onClose }: { k: Key; person: string; list: number; onClose: () => void }) {
  return (
    <AskChange danger title={rt('removeKeyTitle')} label={rt('remove')} make={() => service.RemoveKey(list, person, k.id)} onClose={onClose} onDone={onClose}
      say={<><p>{rt('removeKeyText')}</p><p className="mt-3 text-foreground">{k.model} <span className="font-mono text-xs text-muted-foreground">{k.code}</span></p></>} />
  )
}

/** The way back when too few people have a security key that counts. The file and its code sign the new list alone, so the
 *  dialog itself says everything that this changes. */
export function Recover({ access: a, load, onClose }: { access: Access; load: () => Promise<void>; onClose: () => void }) {
  const touch = useTouch(), has = a.keys.length > 0 || !!a.code
  const [file, setFile] = useState('')
  const [code, setCode] = useState('')
  const [way, setWay] = useState<'have' | 'key' | 'code'>(a.older_here ? a.keys.length ? 'key' : 'code' : has ? 'have' : a.codes ? 'code' : 'key'), fresh = way !== 'have' // with what this person confirms from then on
  const [keep, setKeep] = useState<string[]>([])
  const [one, setOne] = useState(a.older ? null : !!a.one_admin) // an older list may have another choice than the one that counted last, so the person says it
  const others = a.people.filter(p => p.manages && !p.me && signs(p))
  const cancel = () => { if (touch.busy) void service.CancelKey(); else onClose() }
  const ready = file !== '' && code.trim().length >= 32 && one !== null && !touch.busy
  const lost = touch.problem?.code === 'recordings-lost' // the next click goes on without them
  const go = () => { if (ready) void touch.run(async () => { const older = await service.Recover(code.trim(), keep, fresh, way === 'code', lost, !!one); toast(rt(older ? 'recoverDone' : 'recoverClosed'), older ? 'success' : 'warning') }, () => { void load(); onClose() }) }
  const box = 'mt-0.5 w-4 h-4 shrink-0 accent-[hsl(var(--primary))]', line = 'flex items-start gap-2.5 text-sm font-normal text-foreground cursor-pointer'
  return (
    <DashboardDialog open wide title={rt('recoverTitle')} onClose={cancel} footer={<>
      <Button variant="ghost" size="sm" onClick={cancel}>{t('common.cancel')}</Button>
      <Button size="sm" variant={lost ? 'destructive' : 'primary'} disabled={!ready} onClick={go}>{way === 'key' && <KeyRound className="w-3.5 h-3.5" />}{rt(lost ? 'recoverLose' : way === 'key' ? 'recover' : 'recoverIt')}</Button>
    </>}>
      <form className="max-h-[55vh] overflow-y-auto -mr-3 pr-3" onSubmit={e => { e.preventDefault(); go() }}>
        {a.older_here ? <Notice><p>{rt('recoverBehind', { who: a.older_by?.join(', ') || '?' })}</p></Notice> : <p>{rt('recoverText')}</p>}
        <div className="mt-4 flex items-center gap-3 min-w-0">
          <Button type="button" variant="outline" size="sm" onClick={() => void touch.run(async () => { const name = await service.ChooseRecoveryFile(); if (name) setFile(name) })}>{rt('choose')}</Button>
          <span className="text-xs truncate" title={file}>{file || rt('noFile')}</span>
        </div>
        <label className="block mt-4 text-xs font-medium text-foreground">{rt('recoverCode')}
          <Input autoComplete="off" spellCheck={false} maxLength={60} className="mt-1.5 font-mono" value={code} onChange={e => setCode(e.target.value)} />
        </label>
        <fieldset className="mt-4 space-y-1.5">
          <legend className="mb-1.5 text-xs font-medium text-foreground">{rt('howMany2')}</legend>
          <div className="flex flex-wrap gap-x-6 gap-y-1.5">{[true, false].map(x => <label key={String(x)} className={line}><input type="radio" name="how-many" className={box} checked={one === x} onChange={() => setOne(x)} />{rt(x ? 'oneAdmin' : 'twoAdmins')}</label>)}</div>
          {one !== null && <p className="text-xs">{rt(one ? 'oneAdminText' : 'twoAdminsText')}</p>}
        </fieldset>
        <fieldset className="mt-4 space-y-1.5">
          <legend className="mb-1.5 text-xs font-medium text-foreground">{rt('recoverMine')}</legend>
          <div className="flex flex-wrap gap-x-6 gap-y-1.5">{([...(has && !a.older_here ? ['have'] : []), 'code', 'key'] as const).map(x => <label key={x} className={line}><input type="radio" name="mine" className={box} checked={way === x} onChange={() => setWay(x as typeof way)} />{rt(x === 'have' ? 'recoverHave' : x === 'key' ? 'recoverKey' : 'recoverByCode')}</label>)}</div>
          {way === 'code' && !a.codes && <LessSecure />}
        </fieldset>
        {others.length > 0 && !a.older_here && <fieldset className="mt-4 space-y-1.5">
          <legend className="mb-1.5 text-xs font-medium text-foreground">{rt('recoverWho')}</legend>
          {others.map(p => <label key={p.id} className={line}><input type="checkbox" className={box} checked={keep.includes(p.id)} onChange={e => setKeep(k => e.target.checked ? [...k, p.id] : k.filter(x => x !== p.id))} />{p.username}{p.name && ` · ${p.name}`}</label>)}
          <p className="text-xs">{rt('recoverWhoText')}</p>
        </fieldset>}
      </form>
      {one && !!a.critical && <div className="mt-4"><Notice><p>{rt('recoverMarks', { n: a.critical })}</p></Notice></div>}
      {!keep.length && one === false && <div className="mt-4"><Notice><p>{rt('recoverOnly')}</p></Notice></div>}
      <div className="mt-4">{touch.busy ? file && fresh && <TouchNow twice /> : touch.problem && <ProblemText problem={touch.problem} />}</div>
    </DashboardDialog>
  )
}
