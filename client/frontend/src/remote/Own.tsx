import { useEffect, useState } from 'react'
import { CheckCircle2, Loader2, MonitorDown } from 'lucide-react'
import { DashboardDialog } from '../components/dashboard/DashboardDialog'
import { Button } from '../components/ui/Button'
import { isMac } from '../lib/platform'
import { problemOf, service, type Own, type Problem } from './api'
import { Code, ProblemText } from './parts'
import { rt } from './texts'

/** Adding the computer on which this app runs. Windows or macOS asks for an administrator, and then it waits like all others. */
function useOwn() {
  const [own, setOwn] = useState<Own | null>(null)
  const [at, setAt] = useState<'' | 'busy' | 'done'>('')
  const [problem, setProblem] = useState<Problem | null>(null)
  useEffect(() => { service.OwnComputer().then(setOwn, e => setProblem(problemOf(e))) }, [])
  const add = async () => {
    if (!own) return
    setAt('busy')
    setProblem(null)
    try { await service.AddOwn(own.code); setAt('done') } catch (e) { setProblem(problemOf(e)); setAt('') }
  }
  const text = at === 'done' ? <p role="status" className="flex items-start gap-2.5 text-foreground"><CheckCircle2 className="w-4 h-4 mt-0.5 shrink-0 text-success" />{rt('ownDone')}</p> : <>
    <p>{rt('ownText')}</p>
    {own && <p className="mt-3 text-foreground">{rt('ownServer', { server: own.server })}</p>}
    {own && !own.known && <><p className="mt-3">{rt('ownCompare')}</p><Code code={own.code} /><p className="mt-3 text-xs">{rt('codeWarning')}</p></>}
    {at === 'busy' && <p role="status" className="mt-4 flex items-center gap-2.5 text-foreground"><Loader2 className="w-4 h-4 shrink-0 animate-spin text-primary" />{rt('ownBusy')} {rt(isMac ? 'ownAsksMac' : 'ownAsks')}</p>}
    {problem && <div className="mt-4"><ProblemText problem={problem} /></div>}
  </>
  const button = at !== 'done' && <Button size="sm" disabled={!own || at === 'busy'} onClick={() => void add()}>{own && !own.known ? rt('same') : rt('ownTitle')}</Button>
  return { text, button, busy: at === 'busy' }
}

export function OwnDialog({ onClose }: { onClose: () => void }) {
  const o = useOwn()
  return <DashboardDialog open title={rt('ownTitle')} onClose={() => { if (!o.busy) onClose() }} footer={<><Button variant="ghost" size="sm" disabled={o.busy} onClick={onClose}>{rt('done')}</Button>{o.button}</>}>{o.text}</DashboardDialog>
}

/** For people who have no right to anything else here. */
export function OwnPage({ visible, onClose }: { visible: boolean; onClose: () => void }) {
  const o = useOwn()
  if (!visible) return null
  return (
    <div data-page="proidentity-remote-pages" className="flex-1 min-w-0 overflow-y-auto bg-background text-foreground">
      <div className="max-w-lg mx-auto px-6 py-10">
        <h1 className="flex items-center gap-2.5 text-base font-semibold"><MonitorDown className="w-5 h-5 text-primary" />{rt('ownTitle')}</h1>
        <div className="mt-3 text-sm text-muted-foreground">{o.text}</div>
        <div className="mt-6 flex justify-end gap-2"><Button variant="ghost" size="sm" disabled={o.busy} onClick={onClose}>{rt('done')}</Button>{o.button}</div>
      </div>
    </div>
  )
}
