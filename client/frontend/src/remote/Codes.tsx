import { useEffect, useState } from 'react'
import { KeyRound, Laptop, Loader2, Monitor, Package, Save, Server } from 'lucide-react'
import { DashboardDialog } from '../components/dashboard/DashboardDialog'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { toast } from '../components/ui/Toast'
import { t } from '../i18n'
import { cn } from '../lib/cn'
import { confirmLine, problemOf, service, type Access, type InstallerLines, type KeyKind, type NewPhone, type Problem } from './api'
import { AskChange } from './Changes'
import { ct } from './choice'
import { CodeNow } from './CodeNow'
import { Code, Command, Notice, ProblemText, usePolling } from './parts'
import { rt } from './texts'

/** Opens the list of security keys that work, which is the program's own and needs no connection. */
export function WhichKeys({ className }: { className?: string }) {
  const [list, setList] = useState<KeyKind[] | null>(null)
  return <>
    <button type="button" className={cn('text-xs text-primary hover:underline cursor-pointer', className)} onClick={() => void service.KeysThatWork().then(setList)}>{ct('which')}</button>
    {list && <DashboardDialog open wide title={ct('which')} onClose={() => setList(null)} footer={<Button size="sm" variant="ghost" onClick={() => setList(null)}>{rt('done')}</Button>}>
      <table className="w-full text-sm text-foreground">
        <thead><tr className="text-left text-xs text-muted-foreground"><th className="pb-2 pr-4 font-medium">{ct('key')}</th><th className="pb-2 pr-4 font-medium">{ct('plug')}</th><th className="pb-2 font-medium">{ct('firmware')}</th></tr></thead>
        <tbody>{list.map(k => <tr key={k.name} className="border-t border-border align-top"><td className="py-2 pr-4 font-medium">{k.name}</td><td className="py-2 pr-4 text-muted-foreground">{k.connection}</td><td className="py-2">{k.firmware}</td></tr>)}</tbody>
      </table>
      <p className="mt-3 pt-3 border-t border-border text-foreground">{ct('dont')}</p>
      <p className="mt-2 text-xs">{ct('older')} {ct('buy')} {ct('tried')}</p>
    </DashboardDialog>}
  </>
}

/** What somebody has to know before confirming with codes. */
export const LessSecure = () => <Notice><p className="font-medium">{ct('less')}</p><p className="mt-0.5">{ct('lessText')}</p></Notice>

/** A security key or the code from the phone. */
export function HowConfirm({ code, onChange, disabled }: { code: boolean; onChange: (code: boolean) => void; disabled?: boolean }) {
  return (
    <fieldset disabled={disabled} className="space-y-2">
      <legend className="mb-2 text-sm font-medium text-foreground">{ct('how')}</legend>
      {[false, true].map(x => (
        <label key={String(x)} className={cn('flex items-start gap-3 px-3 py-2.5 rounded-lg border cursor-pointer transition-colors', code === x ? 'border-primary/60 bg-primary/10' : 'border-border hover:bg-accent/40')}>
          <input type="radio" name="how-confirm" className="mt-0.5 w-4 h-4 shrink-0 accent-[hsl(var(--primary))]" checked={code === x} onChange={() => onChange(x)} />
          <span className="min-w-0 flex-1 text-sm text-foreground">{ct(x ? 'byCode' : 'byKey')}{!x && <span className="text-xs text-muted-foreground"> · {ct('recommended')}</span>}
            <span className="block text-xs text-muted-foreground">{ct(x ? 'byCodeText' : 'byKeyText')}</span></span>
        </label>
      ))}
      {code && <LessSecure />}
      <div className="flex flex-wrap justify-between gap-x-6 gap-y-1"><WhichKeys />{code && <button type="button" className="text-xs text-primary hover:underline cursor-pointer" onClick={() => onChange(false)}>{ct('instead')}</button>}</div>
    </fieldset>
  )
}

/** The codes of a new phone count for nothing until somebody has confirmed it. */
export function NewPhones({ access: a, load, onRecover }: { access: Access; load: () => Promise<void>; onRecover?: () => void }) {
  const list = a.new_phones ?? []
  return <>{list.map(p => <OnePhone key={p.person} phone={p} access={a} load={load} onRecover={onRecover} />)}</>
}

function OnePhone({ phone: p, access: a, load, onRecover }: { phone: NewPhone; access: Access; load: () => Promise<void>; onRecover?: () => void }) {
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState<Problem | null>(null)
  const can = p.me ? a.keys.length > 0 : a.keys.length > 0 || a.code
  const go = async () => {
    setBusy(true)
    setProblem(null)
    try { await service.ConfirmNewPhone(p.person); toast(rt('newPhoneDone'), 'success') } catch (e) { setProblem(problemOf(e)) } finally { setBusy(false); void load() }
  }
  return (
    <Notice>
      <p className="font-medium">{p.me ? rt('newPhoneMine') : rt('newPhoneOf', { name: p.username })}</p>
      <p className="mt-0.5">{rt(p.me ? 'newPhoneMineText' : 'newPhoneOfText', { name: p.username })}</p>
      {p.me && !can && <><p className="mt-2">{rt('newPhoneRoot')}</p><Command text={confirmLine(p.code, a.docker)} />
        <p className="mt-2 text-xs">{rt(a.colleague ? 'newPhoneOthers' : 'newPhoneFile')} {onRecover && <button type="button" className="text-primary hover:underline cursor-pointer" onClick={onRecover}>{rt('recoverOpen')}</button>}</p></>}
      {can && <Button size="sm" className="mt-2" disabled={busy} onClick={() => void go()}>{rt('newPhoneConfirm')}</Button>}
      {busy && !p.me && !a.keys.length && <div className="mt-3"><CodeNow /></div>}
      {problem && <div className="mt-3"><ProblemText problem={problem} /></div>}
    </Notice>
  )
}

/** The first computer shows 16 characters, and they are typed on the new one. Then it is shown here, and one code lets it in. */
export function AddComputer({ access: a, load, onClose }: { access: Access; load: () => Promise<void>; onClose: () => void }) {
  const [code, setCode] = useState('')
  const [problem, setProblem] = useState<Problem | null>(null)
  const [going, setGoing] = useState<{ list: number; name: string; address: string } | null>(null)
  useEffect(() => { service.InviteComputer().then(setCode, e => setProblem(problemOf(e))) }, [])
  usePolling(!going, load, 2_000)
  const joins = a.joins
  if (going) return <AskChange title={rt('joinsTitle')} make={() => service.LetComputerIn(going.list)} say={<p>{rt('joinsText', { name: going.name, address: going.address })}</p>} onClose={onClose} onDone={onClose} />
  return (
    <DashboardDialog open title={rt('addComputer')} onClose={onClose} footer={<Button size="sm" variant="ghost" onClick={onClose}>{t('common.cancel')}</Button>}>
      {joins ? <>
        <p className="text-foreground">{rt('joinsText', { name: joins.name, address: joins.address })}</p>
        <Button size="sm" className="mt-4" onClick={() => setGoing({ list: a.list, ...joins })}>{rt('goOnStep')}</Button>
      </> : <>
        <p>{rt('addComputerText')}</p>
        {code && <Code code={code} />}
        {code && <p role="status" className="mt-3 flex items-center gap-2 text-xs"><Loader2 className="w-3.5 h-3.5 animate-spin" />{rt('addComputerWaits')}</p>}
      </>}
      {problem && <div className="mt-3"><ProblemText problem={problem} /></div>}
    </DashboardDialog>
  )
}

/** On the new computer: the characters that the first one shows. They also prove that this is the right server. */
export function JoinComputer({ waits, onDone, onRecover }: { waits?: boolean; onDone: () => Promise<void> | void; onRecover: () => void }) {
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState<Problem | null>(null)
  const ready = code.replace(/[^0-9a-zA-Z]/g, '').length === 16 && !busy
  const go = async () => {
    if (!ready) return
    setBusy(true)
    setProblem(null)
    try { await service.JoinComputer(code); await onDone() } catch (e) { setProblem(problemOf(e)) } finally { setBusy(false) }
  }
  if (waits) return <p role="status" className="flex items-center gap-2.5"><Loader2 className="w-4 h-4 animate-spin text-primary" />{rt('joinWaits')}</p>
  return (
    <form onSubmit={e => { e.preventDefault(); void go() }}>
      <p>{rt('joinText')}</p>
      <div className="mt-3 flex gap-2"><Input autoFocus autoComplete="off" spellCheck={false} maxLength={24} aria-label={rt('joinField')} placeholder="XXXX-XXXX-XXXX-XXXX" className="font-mono" value={code} onChange={e => setCode(e.target.value.toUpperCase())} />
        <Button type="submit" size="sm" className="h-9" disabled={!ready}><Laptop className="w-3.5 h-3.5" />{rt('joinIt')}</Button></div>
      <p className="mt-3">{rt('joinLost')} <button type="button" className="text-primary hover:underline cursor-pointer" onClick={onRecover}>{rt('recoverOpen')}</button></p>
      {problem && <div className="mt-3"><ProblemText problem={problem} /></div>}
    </form>
  )
}

/** "Switch the code off?", once there is a security key. */
export function CodeOff({ access: a, load }: { access: Access; load: () => Promise<void> }) {
  const [open, setOpen] = useState(false)
  const here = a.computers?.find(c => c.here), me = a.people.find(p => p.me)
  if (!a.keys.length || !here || !me) return null
  const done = () => { setOpen(false); void load() }
  return <Notice><p>{rt('codeOff')}</p><Button size="sm" className="mt-2" onClick={() => setOpen(true)}><KeyRound className="w-3.5 h-3.5" />{rt('codeOffIt')}</Button>
    {open && <AskChange title={rt('codeOffIt')} make={() => a.manage ? service.SetCodes(a.list, false) : service.RemoveComputer(a.list, me.id, here.id)} say={a.manage && <p>{rt(a.keys.length > 1 ? 'codeOffTouches' : 'reviewThis')}</p>} onClose={done} onDone={done} />}
  </Notice>
}

/** The recovery file is on this same computer: one line, until it lies somewhere else. */
export function FileHere({ onDone }: { onDone: () => void }) {
  const [problem, setProblem] = useState<Problem | null>(null)
  const go = () => service.CopyRecoveryFile().then(elsewhere => { if (elsewhere) toast(rt('fileElsewhere'), 'success'); onDone() }, e => setProblem(problemOf(e)))
  return <Notice>
    <div className="flex items-center gap-4"><p className="min-w-0 flex-1">{rt('fileHere')}</p><Button size="sm" variant="outline" onClick={() => void go()}><Save className="w-3.5 h-3.5" />{rt('fileMove')}</Button></div>
    {problem && <div className="mt-3"><ProblemText problem={problem} /></div>}
  </Notice>
}

/** While there is no computer yet: one click makes the installer for the first one, and the page waits for it. */
export function FirstComputer({ access, onOther }: { access: Access; onOther: () => void }) {
  const [busy, setBusy] = useState(false)
  const [installer, setInstaller] = useState('')
  const [saved, setSaved] = useState('')
  const [lines, setLines] = useState<InstallerLines | null>(null)
  const [problem, setProblem] = useState<Problem | null>(null)
  const go = async (windows: boolean) => {
    setBusy(true)
    setProblem(null)
    try {
      const id = installer || (await service.NewInstaller(access.groups[0].id, 30, 7, false, false)).id
      setInstaller(id)
      if (windows) { const path = await service.SaveInstaller(id); if (path) { setSaved(path); setLines(null) } } else { setLines(await service.InstallerLines(id)); setSaved('') }
    } catch (e) { setProblem(problemOf(e)) } finally { setBusy(false) }
  }
  return (
    <section aria-label={rt('firstTitle')} className="max-w-lg mx-auto py-8 text-sm text-muted-foreground">
      <h2 className="flex items-center gap-2 text-base font-semibold text-foreground"><Package className="w-4 h-4 text-primary" />{rt('firstTitle')}</h2>
      <p className="mt-2">{rt('firstText')}</p>
      <div className="mt-4 flex flex-wrap gap-2">
        <Button size="sm" disabled={busy} onClick={() => void go(true)}><Monitor className="w-3.5 h-3.5" />{rt('firstWindows')}</Button>
        <Button size="sm" variant="outline" disabled={busy} onClick={() => void go(false)}><Server className="w-3.5 h-3.5" />{rt('firstUnix')}</Button>
      </div>
      {saved && <p className="mt-4 text-foreground break-words">{rt('firstSaved', { path: saved })}</p>}
      {lines && <div className="mt-4"><p>{rt('firstRun')}</p><Command text={lines.unix} /></div>}
      {(saved || lines) && <p role="status" className="mt-4 flex items-center gap-2 text-xs"><Loader2 className="w-3.5 h-3.5 animate-spin" />{rt('firstWaits')}</p>}
      {problem && <div className="mt-4"><ProblemText problem={problem} /></div>}
      <button type="button" className="mt-5 text-xs text-primary hover:underline cursor-pointer" onClick={onOther}>{rt('firstOther')}</button>
    </section>
  )
}
