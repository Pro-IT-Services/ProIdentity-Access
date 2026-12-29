import { useState } from 'react'
import { ShieldAlert } from 'lucide-react'
import { DashboardDialog } from '../components/dashboard/DashboardDialog'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { toast } from '../components/ui/Toast'
import { problemOf, service, type Permit, type Problem, type State } from './api'
import { Code, date, ProblemText } from './parts'
import { rt } from './texts'

/** Above the devices, as long as somebody has to do something about the permit. For whoever manages access. */
export function PermitNotice({ state, askAgain }: { state: State; askAgain: () => Promise<void> | void }) {
  const [open, setOpen] = useState(false)
  const p = state.permit
  if (!p || p.state === 'good') return null
  const text = p.state === 'none' ? rt('permitNone') : p.state === 'bad' ? rt('permitBad') : rt(p.state === 'over' ? 'permitOver' : 'permitEnds', { when: date(p.until), last: date(p.until + 30 * 86400) })
  return (
    <section aria-label={rt('permitTitle')} className="mb-4 flex items-start gap-3 rounded-lg border border-warning/40 bg-warning/10 px-4 py-3">
      <ShieldAlert className="w-4 h-4 mt-0.5 shrink-0 text-warning" />
      <div className="min-w-0 flex-1">
        <h2 className="text-sm font-semibold">{rt(p.state === 'none' || p.state === 'bad' ? 'permitTitle' : 'permitSoonTitle')}</h2>
        <p className="mt-0.5 text-xs text-muted-foreground">{text}</p>
      </div>
      <Button size="sm" variant="outline" onClick={() => setOpen(true)}>{rt('permitAsk')}</Button>
      {open && <PermitDialog state={state} permit={p} onClose={() => { setOpen(false); void askAgain() }} />}
    </section>
  )
}

/** At the end of the page of keys: another domain, new working keys or a new main key need a new permit, and the year may be nearly over. */
export function PermitLine({ state, askAgain }: { state: State; askAgain: () => Promise<void> | void }) {
  const [open, setOpen] = useState(false)
  const p = state.permit
  if (!p || p.state !== 'good') return null
  return (
    <p className="mb-4">{rt(p.domain ? 'permitGood' : 'permitGoodIP', { company: p.company, domain: p.domain, when: date(p.until) })} <button type="button" className="text-primary hover:underline cursor-pointer" onClick={() => setOpen(true)}>{rt('permitNew')}</button>
      {open && <PermitDialog state={state} permit={p} onClose={() => { setOpen(false); void askAgain() }} />}</p>
  )
}

/** Three steps: save the request and send it, read out the code on the phone, open the permit that comes back. */
export function PermitDialog({ state, permit, onClose }: { state: State; permit: Permit; onClose: (got?: boolean) => void }) {
  const [company, setCompany] = useState(permit.company), [domain, setDomain] = useState(permit.domain.replace(/^.* \((.*)\)$/, '$1') || state.domain || '')
  const [saved, setSaved] = useState(''), [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState<Problem | null>(null)
  const run = async (what: () => Promise<void>) => {
    setBusy(true)
    setProblem(null)
    try { await what() } catch (e) { setProblem(problemOf(e)) }
    setBusy(false)
  }
  const step = (n: number, title: string, children: React.ReactNode) => (
    <li className="flex gap-3">
      <span className="w-5 h-5 mt-px shrink-0 rounded-full bg-primary/15 text-primary text-[11px] font-semibold flex items-center justify-center">{n}</span>
      <div className="min-w-0 flex-1"><p className="text-sm font-medium text-foreground">{title}</p><div className="mt-1.5 text-xs text-muted-foreground space-y-2">{children}</div></div>
    </li>
  )
  return (
    <DashboardDialog open wide title={rt('permitAsk')} onClose={() => onClose()} footer={<Button variant="ghost" size="sm" onClick={() => onClose()}>{rt('done')}</Button>}>
      <p>{rt('permitWhat')}</p>
      <ol className="mt-4 space-y-5">
        {step(1, rt('permitStep1'), <>
          <div className="grid grid-cols-2 gap-3">
            <label className="block">{rt('permitCompany')}<Input className="mt-1 text-foreground" value={company} maxLength={80} onChange={e => setCompany(e.target.value)} autoFocus /></label>
            <label className="block">{rt('permitDomain')}<Input className="mt-1 text-foreground" autoComplete="off" spellCheck={false} value={domain} maxLength={253} onChange={e => setDomain(e.target.value)} /></label>
          </div>
          <p>{rt('permitDomainHint')}</p>
          <Button size="sm" variant={saved ? 'outline' : 'primary'} disabled={busy || !company.trim()} onClick={() => void run(async () => setSaved(await service.AskPermit(company.trim(), domain.trim()) || saved))}>{rt('permitSave')}</Button>
          {saved && <p role="status" className="break-all text-foreground">{rt('permitSaved', { file: saved })}</p>}
        </>)}
        {step(2, rt('permitStep2'), <><p>{rt('permitCall')}</p><Code code={state.code} /></>)}
        {step(3, rt('permitStep3'), <Button size="sm" variant="outline" disabled={busy} onClick={() => void run(async () => {
          if (!await service.OpenPermit()) return
          toast(rt('permitDone'), 'success')
          onClose(true)
        })}>{rt('permitOpen')}</Button>)}
      </ol>
      {problem && <div className="mt-4"><ProblemText problem={problem} /></div>}
    </DashboardDialog>
  )
}
