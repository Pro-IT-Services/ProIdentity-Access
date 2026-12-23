import { useEffect, useState } from 'react'
import QRCode from 'qrcode'
import { Smartphone, ShieldCheck, Loader2 } from 'lucide-react'
import { api, type ProIdentityEnrollment } from '../api/client'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Alert, AlertDescription } from '@/components/ui/alert'

interface Props {
  /** 'totp': any authenticator app, the secret kept by this server. 'proidentity': the ProIdentity app. */
  method: 'totp' | 'proidentity'
  email: string
  /** Adding 2FA to an account in use needs its password; the first setup doesn't. */
  askPassword?: boolean
  onDone: () => void
  onCancel?: () => void
}

/** Links an authenticator and turns 2FA on once a code from it checks out. */
export function TwoFactorSetup({ method, email, askPassword, onDone, onCancel }: Props) {
  const [password, setPassword] = useState('')
  const [secret, setSecret] = useState<{ secret: string; uri: string } | null>(null)
  const [enrolment, setEnrolment] = useState<ProIdentityEnrollment | null>(null)
  const [qr, setQr] = useState('')
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const start = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true); setError('')
    try {
      if (method === 'proidentity') setEnrolment(await api.proidentityEnroll(password))
      else setSecret(await api.totpSetup(password))
    } catch (e: any) { setError(e.message) }
    finally { setBusy(false) }
  }

  // Our own secret is drawn here: the otpauth URI holds it, so it must never
  // go to a QR-code web service. ProIdentity sends its enrolment as an image.
  useEffect(() => {
    if (!secret) { setQr(''); return }
    let cancelled = false
    QRCode.toDataURL(secret.uri, { width: 200, margin: 1 })
      .then(url => { if (!cancelled) setQr(url) })
      .catch(() => { if (!cancelled) setQr('') })
    return () => { cancelled = true }
  }, [secret])
  const image = method === 'proidentity' ? enrolment?.qr_data_url ?? '' : qr
  const started = method === 'proidentity' ? !!enrolment : !!secret

  const confirm = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true); setError('')
    try {
      if (method === 'proidentity') await api.proidentityConfirm(code, password)
      else await api.totpConfirm(code, password)
      onDone()
    } catch (e: any) { setError(e.message); setCode('') }
    finally { setBusy(false) }
  }

  return (
    <div className="space-y-4">
      {method === 'proidentity' ? (
        <div className="space-y-2 text-sm">
          <p>This server uses the <span className="font-medium">ProIdentity</span> app for sign-in approvals and codes.</p>
          <ol className="list-decimal pl-5 space-y-1 text-muted-foreground">
            <li>Install the ProIdentity app on your phone (App Store or Google Play).</li>
            <li>Sign in to it with <span className="font-mono text-foreground">{email || 'your work email'}</span>.</li>
            <li>Scan the code below in the app, then enter the 6-digit code it shows.</li>
          </ol>
        </div>
      ) : (
        <p className="text-sm text-muted-foreground">
          Use an authenticator app on your phone, for example Microsoft Authenticator or Google Authenticator.
          Scan the code below, then enter the 6-digit code it shows.
        </p>
      )}

      {error && <Alert variant="destructive"><AlertDescription>{error}</AlertDescription></Alert>}

      {!started && (
        <form onSubmit={start} className="space-y-3">
          {askPassword && (
            <div className="space-y-1.5">
              <Label htmlFor="two-factor-password" className="text-xs text-muted-foreground">Your password</Label>
              <Input id="two-factor-password" type="password" autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)} />
            </div>
          )}
          <div className="flex gap-2">
            <Button type="submit" disabled={busy || (askPassword && !password)}>
              {busy ? <Loader2 className="w-4 h-4 animate-spin" /> : method === 'proidentity' ? <Smartphone className="w-4 h-4" /> : <ShieldCheck className="w-4 h-4" />}
              {method === 'proidentity' ? 'Show the code for ProIdentity' : 'Show the setup code'}
            </Button>
            {onCancel && <Button type="button" variant="ghost" onClick={onCancel}>Cancel</Button>}
          </div>
        </form>
      )}

      {started && (
        <div className="space-y-3 bg-secondary/50 rounded-lg p-4">
          {enrolment?.account_created && (
            <p className="text-xs text-muted-foreground">
              Your ProIdentity account was just created. Set up the ProIdentity app with {enrolment.email} first, then scan the code.
            </p>
          )}
          <div className="flex justify-center">
            {image && <img src={image} width={200} height={200} alt="Setup QR code" className="rounded-lg border border-border bg-white" />}
          </div>
          {secret && (
            <p className="text-xs text-center text-muted-foreground">
              Can't scan it? Enter this key in the app: <span className="font-mono text-foreground break-all">{secret.secret}</span>
            </p>
          )}
          <form onSubmit={confirm} className="flex gap-2">
            <Input className="text-center tracking-widest font-mono" value={code} autoComplete="one-time-code" inputMode="numeric"
              onChange={e => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              placeholder="000000" maxLength={6} aria-label="6-digit code" autoFocus />
            <Button type="submit" disabled={busy || code.length !== 6}>
              {busy && <Loader2 className="w-4 h-4 animate-spin" />} Confirm
            </Button>
            {onCancel && <Button type="button" variant="ghost" onClick={onCancel}>Cancel</Button>}
          </form>
        </div>
      )}
    </div>
  )
}
