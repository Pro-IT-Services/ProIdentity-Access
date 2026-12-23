import { useCallback, useEffect, useRef, useState } from 'react'
import { api, type AdminProof, type ConfirmAction } from '../api/client'
import { Smartphone } from 'lucide-react'
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription, DialogFooter } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

type Request = { action: ConfirmAction; what: string; resolve: (proof: AdminProof | null) => void }

/**
 * Asks the admin to prove it is them before a protected change: approval on the
 * phone or a 2FA code, or the password for an account without 2FA.
 * `confirm` resolves with what to send along with the change, or null.
 * Render `confirmDialog` somewhere in the component.
 */
export function useAdminConfirm() {
  const [request, setRequest] = useState<Request | null>(null)
  const confirm = useCallback((action: ConfirmAction, what: string) =>
    new Promise<AdminProof | null>(resolve => setRequest({ action, what, resolve })), [])
  const done = (proof: AdminProof | null) => {
    request?.resolve(proof)
    setRequest(null)
  }
  const confirmDialog = request ? <ConfirmDialog request={request} done={done} /> : null
  return { confirm, confirmDialog }
}

function ConfirmDialog({ request, done }: { request: Request; done: (proof: AdminProof | null) => void }) {
  const [methods, setMethods] = useState<{ method: '2fa' | 'password'; push: boolean } | null>(null)
  const [value, setValue] = useState('')
  const [pushId, setPushId] = useState('')
  const [pushState, setPushState] = useState<'idle' | 'sending' | 'waiting' | 'failed'>('idle')
  const [message, setMessage] = useState('')
  const finished = useRef(false)

  const finish = (proof: AdminProof | null) => {
    if (finished.current) return
    finished.current = true
    done(proof)
  }

  const sendPush = async () => {
    setPushState('sending'); setMessage(''); setPushId('')
    try {
      const res = await api.confirmPush(request.action)
      setPushId(res.request_id)
      setPushState('waiting')
    } catch (e: any) {
      setPushState('failed'); setMessage(e.message ?? 'The approval request could not be sent.')
    }
  }

  // With phone approval available, ask the phone straight away, once.
  const asked = useRef(false)
  useEffect(() => {
    api.confirmMethods().then(m => {
      setMethods(m)
      if (m.push && !asked.current) {
        asked.current = true
        sendPush()
      }
    }).catch(e => setMessage(e.message ?? 'Could not load.'))
  }, [])

  useEffect(() => {
    if (!pushId) return
    const timer = setInterval(async () => {
      try {
        const { status } = await api.pollConfirmPush(pushId)
        if (status === 'approved') {
          clearInterval(timer)
          finish({ admin_push_id: pushId })
        } else if (status === 'denied' || status === 'expired') {
          clearInterval(timer)
          setPushId(''); setPushState('failed')
          setMessage(status === 'denied' ? 'The request was denied on the phone.' : 'The request expired.')
        }
      } catch { /* keep waiting */ }
    }, 2000)
    return () => clearInterval(timer)
  }, [pushId])

  const twoFactor = methods?.method === '2fa'
  const ready = twoFactor ? value.length === 6 : value.length > 0

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    e.stopPropagation() // the dialog may sit inside another form
    if (ready) finish(twoFactor ? { admin_totp_code: value } : { admin_password: value })
  }

  return (
    <Dialog open onOpenChange={open => { if (!open) finish(null) }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Confirm it's you</DialogTitle>
          <DialogDescription>{request.what}</DialogDescription>
        </DialogHeader>

        {methods?.push && (
          <div className="rounded-md border border-border p-3 flex items-center gap-3 text-sm" aria-live="polite">
            <Smartphone className="w-4 h-4 shrink-0" />
            <span className="flex-1">
              {pushState === 'waiting' ? 'Approve the request in the ProIdentity app.' : pushState === 'sending' ? 'Sending a request to your phone…' : message || 'Approve on your phone.'}
            </span>
            {pushState === 'failed' && <Button type="button" size="sm" variant="ghost" onClick={sendPush}>Send again</Button>}
          </div>
        )}

        {methods && (
          <form onSubmit={submit} className="space-y-3">
            <div className="space-y-1.5">
              <Label htmlFor="admin-confirm-value">
                {twoFactor ? (methods.push ? 'Or enter a code from your authenticator' : 'Code from your authenticator') : 'Your password'}
              </Label>
              <Input
                id="admin-confirm-value"
                autoFocus={!methods.push}
                type={twoFactor ? 'text' : 'password'}
                inputMode={twoFactor ? 'numeric' : undefined}
                autoComplete={twoFactor ? 'one-time-code' : 'current-password'}
                maxLength={twoFactor ? 6 : undefined}
                value={value}
                onChange={e => setValue(twoFactor ? e.target.value.replace(/\D/g, '') : e.target.value)}
                className={twoFactor ? 'font-mono tracking-widest' : undefined}
              />
              {!twoFactor && <p className="text-[11px] text-muted-foreground">Turn on 2FA for your account to confirm with your phone or a code instead.</p>}
            </div>
            <DialogFooter>
              <Button type="button" variant="ghost" onClick={() => finish(null)}>Cancel</Button>
              <Button type="submit" disabled={!ready}>Confirm</Button>
            </DialogFooter>
          </form>
        )}
        {!methods && <p className="text-sm text-muted-foreground">{message || 'Loading…'}</p>}
      </DialogContent>
    </Dialog>
  )
}
