import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { KeyRound, ShieldCheck, CheckCircle, Loader2, LogOut } from 'lucide-react'
import { api, type SetupStatus } from '../api/client'
import { useAuthStore } from '../stores/useAuthStore'
import { takeSignInPassword } from '../lib/setupHandoff'
import { TwoFactorSetup } from '@/components/TwoFactorSetup'
import { PasswordInput } from '@/components/PasswordInput'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Alert, AlertDescription } from '@/components/ui/alert'

/** The steps an account takes before it can use anything, when the server requires 2FA. */
export default function AccountSetup() {
  const navigate = useNavigate()
  const { setAuth, logout } = useAuthStore()
  const [status, setStatus] = useState<SetupStatus | null>(null)
  const [loadError, setLoadError] = useState('')
  // Taken once: a reload asks for the temporary password instead.
  const [signInPassword] = useState(() => takeSignInPassword())
  // The steps as they were at the start, so finished ones still show.
  const [plan, setPlan] = useState<string[]>([])

  const refresh = async () => {
    try {
      const s = await api.setupStatus()
      if (!s.required) {
        // Done: the latest token is in session storage after each step.
        const token = sessionStorage.getItem('wg_token') ?? ''
        setAuth(token, await api.me())
        navigate('/', { replace: true })
        return
      }
      setStatus(s)
      setPlan(p => p.length ? p : stepsOf(s))
    } catch (e: any) { setLoadError(e.message) }
  }
  useEffect(() => { refresh() }, [])

  const signOut = async () => {
    try { await api.logout() } catch { /* signed out here anyway */ }
    logout()
    navigate('/login', { replace: true })
  }

  const steps = status ? stepsOf(status) : []
  const step = steps[0]

  return (
    <div className="min-h-screen bg-background flex items-center justify-center p-4">
      <div className="w-full max-w-md space-y-5">
        <div className="text-center">
          <h1 className="text-2xl font-semibold">Finish setting up your account</h1>
          <p className="text-sm text-muted-foreground mt-1">
            {plan.includes('two_factor')
              ? `Your organisation requires ${plan.includes('password') ? 'your own password and ' : ''}two-factor authentication before you can continue.`
              : 'Your password was set by an administrator. Choose your own before you continue.'}
          </p>
        </div>

        <div className="bg-card border border-border rounded-xl p-6 shadow-xl space-y-5">
          {plan.length > 1 && (
            <ol className="flex gap-4 text-xs text-muted-foreground" aria-label="Setup steps">
              {plan.map((s, i) => (
                <StepLabel key={s} n={i + 1} label={s === 'password' ? 'Your password' : 'Two-factor authentication'}
                  active={s === step} done={!steps.includes(s)} />
              ))}
            </ol>
          )}

          {loadError && <Alert variant="destructive"><AlertDescription>{loadError}</AlertDescription></Alert>}
          {!status && !loadError && <div className="flex justify-center py-6"><Loader2 className="w-5 h-5 animate-spin text-muted-foreground" /></div>}

          {step === 'password' && <PasswordStep signInPassword={signInPassword} onDone={refresh} />}
          {step === 'two_factor' && status && (
            <div className="space-y-3">
              <div className="flex items-center gap-2 font-medium text-sm">
                <ShieldCheck className="w-4 h-4 text-primary" /> Two-factor authentication
              </div>
              <TwoFactorSetup method={status.method} email={status.email} onDone={refresh} />
            </div>
          )}

          <div className="pt-2 border-t border-border flex justify-end">
            <Button variant="ghost" size="sm" onClick={signOut}><LogOut className="w-4 h-4" /> Sign out</Button>
          </div>
        </div>
      </div>
    </div>
  )
}

function stepsOf(s: SetupStatus): string[] {
  return [s.password && 'password', s.two_factor && 'two_factor'].filter(Boolean) as string[]
}

function StepLabel({ n, label, active, done }: { n: number; label: string; active: boolean; done: boolean }) {
  return (
    <li className={`flex items-center gap-1.5 ${active ? 'text-foreground font-medium' : ''}`} aria-current={active ? 'step' : undefined}>
      {done
        ? <CheckCircle className="w-4 h-4 text-primary" />
        : <span className={`inline-flex w-5 h-5 items-center justify-center rounded-full border text-[11px] ${active ? 'border-primary text-primary' : 'border-border'}`}>{n}</span>}
      {label}
    </li>
  )
}

function PasswordStep({ signInPassword, onDone }: { signInPassword: string | null; onDone: () => void }) {
  const [current, setCurrent] = useState(signInPassword ?? '')
  const [next, setNext] = useState('')
  const [confirm, setConfirm] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    if (next.length < 8) { setError('Use at least 8 characters.'); return }
    if (next !== confirm) { setError('The two passwords are not the same.'); return }
    if (next === current) { setError('Choose a password different from the one you were given.'); return }
    setBusy(true)
    try {
      await api.changePassword(current, next)
      onDone()
    } catch (e: any) { setError(e.message) }
    finally { setBusy(false) }
  }

  return (
    <form onSubmit={submit} className="space-y-3">
      <div className="flex items-center gap-2 font-medium text-sm">
        <KeyRound className="w-4 h-4 text-primary" /> Choose your own password
      </div>
      <p className="text-sm text-muted-foreground">The password you signed in with was set by an administrator. Replace it with one only you know.</p>
      {error && <Alert variant="destructive"><AlertDescription>{error}</AlertDescription></Alert>}
      {signInPassword === null && (
        <div className="space-y-1.5">
          <Label htmlFor="setup-current">Password you were given</Label>
          <Input id="setup-current" type="password" autoComplete="current-password" value={current} onChange={e => setCurrent(e.target.value)} required />
        </div>
      )}
      <div className="space-y-1.5">
        <Label>New password</Label>
        <PasswordInput value={next} onChange={setNext} onGenerate={setConfirm} required />
      </div>
      <div className="space-y-1.5">
        <Label htmlFor="setup-confirm">Confirm new password</Label>
        <Input id="setup-confirm" type="password" autoComplete="new-password" value={confirm} onChange={e => setConfirm(e.target.value)} required />
      </div>
      <Button type="submit" className="w-full" disabled={busy}>
        {busy && <Loader2 className="w-4 h-4 animate-spin" />} Save password
      </Button>
    </form>
  )
}
