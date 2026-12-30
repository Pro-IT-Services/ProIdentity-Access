import { useCallback, useEffect, useState } from 'react'
import { api, type ProIdentityState, type ProtectionLine } from '../api/client'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { StatusPill, type StatusKind } from '@/components/StatusPill'
import { WarningCallout } from '@/components/WarningCallout'
import { CopyLine } from '@/components/CopyLine'
import { useAdminConfirm } from '@/components/AdminConfirm'

const PILL: Record<ProtectionLine['state'], [StatusKind, string]> = { on: ['ok', 'On'], off: ['idle', 'Off'], problem: ['down', 'Problem'] }

/** How the ProIdentity API key is protected, in three lines, and the way to signed requests. It looks again when saved changes. */
export function ProIdentityProtection({ saved }: { saved: boolean }) {
  const [state, setState] = useState<ProIdentityState | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [open, setOpen] = useState(false)
  const [id, setId] = useState('')
  const [said, setSaid] = useState<{ ok: boolean; message: string } | null>(null)
  const { confirm, confirmDialog } = useAdminConfirm()

  const run = useCallback(async (what: () => Promise<ProIdentityState>) => {
    setBusy(true); setError('')
    try {
      const s = await what()
      setState(s)
      return s
    } catch (e: any) {
      setError(e.message ?? 'Failed')
      return null
    } finally { setBusy(false) }
  }, [])
  useEffect(() => { run(api.proIdentityState) }, [run])
  useEffect(() => { if (saved) run(api.proIdentityState) }, [run, saved])

  const make = async () => {
    const again = state?.signed.state === 'on'
    const proof = await confirm('security_settings', 'Make a key for signed requests to ProIdentity.' + (again ? ' The present one goes on until ProIdentity takes the new one.' : ''))
    if (!proof) return
    setError(''); setSaid(null); setId('')
    try {
      const { signing_key } = await api.newSigningKey(proof)
      setState(s => s && { ...s, signing_key })
      setOpen(true)
    } catch (e: any) { setError(e.message ?? 'Failed') }
  }

  const test = async (e: React.FormEvent) => {
    e.preventDefault()
    setSaid(null)
    const again = state?.signed.state === 'on'
    const s = await run(() => api.testProIdentity(id.trim()))
    if (!s) return
    setSaid(s.said.ok && again ? { ok: true, message: s.said.message + ' The old key can go there.' } : s.said)
    if (s.said.ok) { setOpen(false); setId('') }
  }

  if (!state?.key) return error ? <WarningCallout tone="error" title={error} /> : null
  const refused = !state.push.ok && !state.notifications.ok
  const steps = open && state.signing_key
  const answer = said && <WarningCallout tone={said.ok ? 'success' : 'warn'} title={said.message} />
  const signedShown = state.signed.state === 'problem' || state.encryption.state !== 'problem'

  return (
    <section data-page="proidentity-protection" className="rounded-xl border border-border bg-card p-4 space-y-3">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 className="text-sm font-medium">Protection of the ProIdentity key</h2>
          <p className="text-[11px] text-muted-foreground mt-0.5">
            For approvals, codes, alerts and remote management. You choose it in <PanelLink />: API keys, this key, Protection.
          </p>
        </div>
        <Button type="button" variant="ghost" size="sm" disabled={busy} onClick={() => { setSaid(null); run(() => api.testProIdentity()) }}>{busy ? 'Testing…' : 'Test'}</Button>
      </div>
      {error && <WarningCallout tone="error" title={error} />}
      {!steps && answer}
      {refused && state.encryption.state !== 'problem' && state.signed.state !== 'problem' && state.address.state !== 'problem' && <WarningCallout tone="error" title={state.push.message} />}

      <ul className="divide-y divide-border">
        <Line name="Second encryption" line={state.encryption} />
        {signedShown && (
          <Line name="Signed requests" line={state.signed}>
            {state.encryption.state === 'on' && !steps && (
              <Button type="button" variant="outline" size="sm" onClick={() => (state.signing_key ? setOpen(true) : make())}>
                {state.signed.state === 'on' ? 'New key' : 'Set up'}
              </Button>
            )}
          </Line>
        )}
        <Line name="Only from these addresses" line={state.address} off="Your choice" />
      </ul>

      {steps && (
        <div className="rounded-lg border border-border p-4 space-y-4">
          <WarningCallout
            tone="warn"
            title="Do steps 2 and 3 right after each other"
            description="In between, approvals, codes and alerts wait. Stay signed in here. If another server uses this API key too, it stops: first give each server an API key of its own."
          />
          <ol className="space-y-4 text-sm">
            <li>
              <p><b>1.</b> Copy this value.</p>
              <CopyLine text={steps} />
            </li>
            <li>
              <p><b>2.</b> In <PanelLink />, open this API key, Protection, "Your own keys". Paste the value there and save.</p>
            </li>
            <li>
              <form onSubmit={test} className="space-y-1.5">
                <label htmlFor="signing-id"><b>3.</b> An ID stands beside it there now. Paste it here.</label>
                <div className="flex gap-2">
                  <Input id="signing-id" className="font-mono text-sm" autoComplete="off" value={id} onChange={e => setId(e.target.value)} />
                  <Button type="submit" disabled={busy || !id.trim()}>{busy ? 'Testing…' : 'Test'}</Button>
                </div>
                {answer}
              </form>
            </li>
          </ol>
          <div className="flex gap-2 justify-end">
            <Button type="button" variant="ghost" size="sm" onClick={make}>Make another value</Button>
            <Button type="button" variant="ghost" size="sm" onClick={() => setOpen(false)}>Later</Button>
          </div>
        </div>
      )}
      {confirmDialog}
    </section>
  )
}

function PanelLink() {
  return <a className="text-primary underline underline-offset-2" href="https://panel.proidentity.cloud" target="_blank" rel="noreferrer">ProIdentity's panel</a>
}

function Line({ name, line, off, children }: { name: string; line: ProtectionLine; off?: string; children?: React.ReactNode }) {
  const [kind, label] = PILL[line.state]
  return (
    <li className="flex items-start gap-3 py-2.5">
      <div className="min-w-0 flex-1">
        <p className="flex flex-wrap items-center gap-2 text-sm font-medium">{name} <StatusPill kind={kind} label={line.state === 'off' && off ? off : label} /></p>
        <p className="mt-0.5 break-words text-xs text-muted-foreground">{line.message}</p>
      </div>
      {children}
    </li>
  )
}
