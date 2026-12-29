import { useState } from 'react'
import { FileCheck2, KeyRound, Loader2, Save } from 'lucide-react'
import { Button } from '../components/ui/Button'
import { t } from '../i18n'
import { confirmLine, service, type State } from './api'
import { HowConfirm } from './Codes'
import { Code, Command, HowMany, ProblemText, TouchNow, usePolling, useTouch } from './parts'
import { rt } from './texts'

const Page = ({ title, step, children }: { title: string; step?: number; children: React.ReactNode }) => (
  <div className="max-w-lg mx-auto px-6 py-10">
    {step && <p className="mb-1 text-xs text-muted-foreground">{rt('step', { n: step })}</p>}
    <h1 className="text-base font-semibold">{title}</h1>
    <div className="mt-2 text-sm text-muted-foreground space-y-3">{children}</div>
  </div>
)

/** The first administrator sets up a server: two touches or none, the recovery file, and one line on the server. */
export function SetupPage({ state, visible, askAgain }: { state: State; visible: boolean; askAgain: () => Promise<void> }) {
  const [at, setAt] = useState<'begin' | 'file'>('begin')
  const [code, setCode] = useState('')
  const [written, setWritten] = useState(false)
  const [one, setOne] = useState(true) // one admin, or two people
  const [byCode, setByCode] = useState(false) // from the phone, or with a security key
  const [anew, setAnew] = useState(false) // although a set-up waits for its code
  const touch = useTouch()
  usePolling(visible && !anew && !touch.busy && (state.show === 'confirm' || at === 'begin'), askAgain) // the code may have been typed, or a colleague is faster

  const again = <div className="flex justify-end"><Button size="sm" variant="ghost" onClick={() => { setAnew(true); setAt('begin'); setCode('') }}>{rt('setupAgain')}</Button></div>
  if (state.show === 'confirm' && !anew) return state.code ? (
    <Page title={rt('confirmTitle')} step={3}>
      <p>{rt('confirmText')}</p>
      <Command text={confirmLine(state.code, state.docker)} />
      <p role="status" className="flex items-center gap-2 text-xs"><Loader2 className="w-3.5 h-3.5 animate-spin" />{rt('confirmWaiting')}</p>
      {again}
    </Page>
  ) : <Page title={rt('confirmOtherTitle')}><p>{rt('confirmOtherText')}</p>{again}</Page>

  if (at === 'file') return (
    <Page title={rt('fileTitle')} step={2}>
      <p>{rt('fileText')}</p>
      {code ? <>
        <p className="flex items-center gap-2 text-foreground"><FileCheck2 className="w-4 h-4 text-success" />{rt('fileSaved')}</p>
        <p>{rt('fileCode')}</p>
        <Code code={code} />
        <label className="flex items-start gap-2.5 pt-1 text-foreground cursor-pointer">
          <input type="checkbox" className="mt-0.5 w-4 h-4 accent-[hsl(var(--primary))]" checked={written} onChange={e => setWritten(e.target.checked)} />{rt('fileWritten')}
        </label>
      </> : null}
      {touch.problem && <ProblemText problem={touch.problem} />}
      <div className="pt-2 flex justify-end gap-2">
        <Button size="sm" variant={code ? 'ghost' : 'primary'} onClick={() => void touch.run(async () => { const c = await service.SaveRecoveryFile(); if (c) { setCode(c); setWritten(false) } })}>
          <Save className="w-3.5 h-3.5" />{code ? rt('fileAgain') : rt('fileSave')}
        </Button>
        {code && <Button size="sm" disabled={!written || touch.busy} onClick={() => void touch.run(async () => { await service.Finish(); await askAgain(); setAnew(false) })}>{rt('goOnStep')}</Button>}
      </div>
    </Page>
  )

  return (
    <Page title={rt('setupTitle')} step={1}>
      <p>{rt('setupText')}</p>
      <p className="text-warning">{rt('betaText')}</p>
      <HowConfirm code={byCode} onChange={setByCode} disabled={touch.busy} />
      {!byCode && <p className="text-xs">{rt('keyNeeded')}</p>}
      <HowMany title={rt('onlyAdmin')} one={one} onChange={setOne} disabled={touch.busy} />
      {touch.busy ? !byCode && <TouchNow twice /> : touch.problem && <ProblemText problem={touch.problem} />}
      <div className="pt-2 flex justify-end gap-2">
        {touch.busy ? <Button size="sm" variant="ghost" onClick={() => void service.CancelKey()}>{t('common.cancel')}</Button>
          : <Button size="sm" onClick={() => void touch.run(() => service.SetUp(rt('firstGroup'), one, byCode), () => setAt('file'))}>{byCode ? rt('goOnStep') : <><KeyRound className="w-3.5 h-3.5" />{rt('setupBegin')}</>}</Button>}
      </div>
    </Page>
  )
}
