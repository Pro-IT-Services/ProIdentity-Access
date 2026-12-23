import { useEffect, useRef, useState } from 'react'
import { AlertCircle, CheckCircle2, Copy, Check, Eye, EyeOff, KeyRound, Loader2, LogOut, ShieldCheck, Smartphone } from 'lucide-react'
import { useManagedStore } from '../stores/useManagedStore'
import { useAccountSetupStore } from '../stores/useAccountSetupStore'
import {
  isSetupRequiredError,
  managedFinishAccountSetup,
  managedGetAccountSetup,
  managedSetupBeginTOTP,
  managedSetupChangePassword,
  managedSetupConfirmProIdentity,
  managedSetupConfirmTOTP,
  managedSetupEnrollProIdentity,
} from '../wailsbridge'
import type { AccountSetupState, ProIdentityEnrollment, TOTPSetupInfo } from '../types'
import { LogoMark } from './brand/LogoMark'
import { errorText } from '../lib/errorText'
import { t } from '../i18n'
import { WindowDragStrip } from './ui/WindowDragStrip'

type Step = 'password' | 'twofactor' | 'done'

const MIN_PASSWORD = 8

/** Error text for the wizard: the app's own markers translated, server messages as returned. */
function errText(e: unknown): string {
  const msg = errorText(e)
  if (msg.includes('password_too_short')) return t('acct.pwTooShort')
  if (msg.includes('password_unchanged') || msg.includes('different from the one you were given')) return t('acct.pwSame')
  if (msg.includes('current_password_required')) return t('acct.pwCurrentNeeded')
  if (msg.includes('current password is incorrect')) return t('acct.pwCurrentWrong')
  if (msg === 'invalid code') return t('totp.invalidCode')
  if (msg.includes('too many failed attempts')) return t('acct.tooManyTries')
  return msg
}

function stepsFor(st: AccountSetupState): Step[] {
  const steps: Step[] = []
  if (st.password) steps.push('password')
  if (st.two_factor) steps.push('twofactor')
  steps.push('done')
  return steps
}

/** Only images the server or the app rendered: a data: URL of a picture, nothing to fetch. */
function safeImage(src: string | undefined): string | null {
  return src && /^data:image\/(png|jpeg|gif|svg\+xml);base64,/.test(src) ? src : null
}

/**
 * Account setup required by the organisation (server setting "require 2FA"):
 * the person sets their own password and/or turns on 2FA before anything else
 * works. Only the steps the server asks for are shown.
 */
export function AccountSetupWizard() {
  const logout = useManagedStore(s => s.logout)
  const loadSettings = useManagedStore(s => s.loadSettings)
  const loadServers = useManagedStore(s => s.loadServers)
  const close = useAccountSetupStore(s => s.close)

  const [state, setState] = useState<AccountSetupState | null>(null)
  const [step, setStep] = useState<Step | null>(null)
  const [loadError, setLoadError] = useState('')
  const [signingOut, setSigningOut] = useState(false)

  const load = async () => {
    setLoadError('')
    try {
      const st = await managedGetAccountSetup()
      setState(st)
      setStep(st.required ? stepsFor(st)[0] : 'done')
      // The Go side now knows setup is pending: logged_in turns false.
      loadSettings()
    } catch (e) {
      setLoadError(errText(e))
    }
  }

  useEffect(() => { load() }, [])

  const next = () => {
    if (!state || !step) return
    const steps = stepsFor(state)
    setStep(steps[Math.min(steps.indexOf(step) + 1, steps.length - 1)])
  }

  const signOut = async () => {
    setSigningOut(true)
    try { await logout() } finally { setSigningOut(false); close() }
  }

  const steps = state ? stepsFor(state) : []
  const index = step ? steps.indexOf(step) : -1

  return (
    <div className="fixed inset-0 z-50 overflow-y-auto bg-bg-base">
      <WindowDragStrip />
      <div className="min-h-full flex items-center justify-center py-8">
        <div className="relative w-full max-w-md mx-4">
          <div className="text-center mb-6">
            <div className="w-14 h-14 rounded-2xl bg-accent/10 border border-accent/20 flex items-center justify-center mx-auto mb-4 text-accent">
              <LogoMark size={30} />
            </div>
            <h1 className="text-xl font-bold text-text-primary">{t('acct.title')}</h1>
            <p className="text-sm text-text-secondary mt-1">{t('acct.intro')}</p>
          </div>

          <div className="bg-bg-surface border border-bg-border rounded-2xl shadow-xl overflow-hidden">
            {!state && !loadError && (
              <div className="p-8 flex items-center justify-center gap-2 text-sm text-text-secondary">
                <Loader2 className="w-4 h-4 animate-spin" /> {t('acct.loading')}
              </div>
            )}
            {!state && loadError && (
              <div className="p-6">
                <ErrorBox message={loadError} />
                <PrimaryButton onClick={load}>{t('common.tryAgain')}</PrimaryButton>
              </div>
            )}
            {state && step === 'password' && (
              <PasswordStep haveSignInPassword={state.have_sign_in_password} onDone={next} />
            )}
            {state && step === 'twofactor' && (state.method === 'proidentity'
              ? <ProIdentityStep email={state.email} onDone={next} />
              : <TOTPStep onDone={next} />)}
            {state && step === 'done' && (
              <DoneStep
                onFinish={async () => {
                  await managedFinishAccountSetup()
                  await loadSettings()
                  close()
                  loadServers()
                }}
                onStillRequired={load}
              />
            )}
          </div>

          <div className="mt-5 flex items-center justify-between">
            <div className="flex items-center gap-2" aria-hidden={steps.length < 2}>
              {steps.length > 1 && steps.map((s, i) => (
                <div key={s} className="flex items-center gap-2">
                  <div className={`w-2 h-2 rounded-full transition-colors ${i === index ? 'bg-accent' : i < index ? 'bg-accent/40' : 'bg-bg-border'}`} />
                  {i < steps.length - 1 && <div className="w-6 h-px bg-bg-border" />}
                </div>
              ))}
            </div>
            <button
              type="button"
              onClick={signOut}
              disabled={signingOut}
              className="inline-flex items-center gap-1.5 text-xs text-text-muted hover:text-text-secondary transition-colors disabled:opacity-50"
            >
              {signingOut ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <LogOut className="w-3.5 h-3.5" />}
              {t('common.signOut')}
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}

export default AccountSetupWizard

// --- Steps ---

function PasswordStep({ haveSignInPassword, onDone }: { haveSignInPassword: boolean; onDone: () => void }) {
  const [askCurrent, setAskCurrent] = useState(!haveSignInPassword)
  const [current, setCurrent] = useState('')
  const [pw, setPw] = useState('')
  const [confirm, setConfirm] = useState('')
  const [show, setShow] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const submit = async (e?: React.FormEvent) => {
    e?.preventDefault()
    setError('')
    if (askCurrent && !current) { setError(t('acct.pwCurrentNeeded')); return }
    if (pw.length < MIN_PASSWORD) { setError(t('acct.pwTooShort')); return }
    if (pw !== confirm) { setError(t('acct.pwMismatch')); return }
    if (askCurrent && pw === current) { setError(t('acct.pwSame')); return }
    setBusy(true)
    try {
      await managedSetupChangePassword(askCurrent ? current : '', pw)
      onDone()
    } catch (err) {
      const msg = errorText(err)
      // The sign-in password didn't work (or is gone): ask for it.
      if (!askCurrent && (msg.includes('current password is incorrect') || msg.includes('current_password_required'))) {
        setAskCurrent(true)
      }
      setError(errText(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit} className="p-6">
      <StepTitle icon={<KeyRound className="w-5 h-5 text-accent" />} title={t('acct.pwTitle')} />
      <p className="text-sm text-text-secondary mb-4">{t('acct.pwDesc')}</p>
      {error && <ErrorBox message={error} />}
      <div className="space-y-4 mb-5">
        {askCurrent && (
          <Field label={t('acct.pwCurrent')} hint={t('acct.pwCurrentHint')}>
            <TextInput type={show ? 'text' : 'password'} value={current} onChange={setCurrent} autoComplete="current-password" autoFocus disabled={busy} />
          </Field>
        )}
        <Field label={t('acct.pwNew')} hint={t('acct.pwRule')}>
          <div className="relative">
            <TextInput type={show ? 'text' : 'password'} value={pw} onChange={setPw} autoComplete="new-password" autoFocus={!askCurrent} disabled={busy} className="pr-9" />
            <button
              type="button"
              onClick={() => setShow(v => !v)}
              aria-label={show ? t('common.hidePassword') : t('common.showPassword')}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-text-muted hover:text-text-secondary transition-colors"
              tabIndex={-1}
            >
              {show ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
          </div>
        </Field>
        <Field label={t('acct.pwConfirm')}>
          <TextInput type={show ? 'text' : 'password'} value={confirm} onChange={setConfirm} autoComplete="new-password" disabled={busy} />
        </Field>
      </div>
      <PrimaryButton type="submit" disabled={busy || !pw || !confirm || (askCurrent && !current)}>
        {busy ? <><Loader2 className="w-4 h-4 animate-spin" /> {t('common.saving')}</> : t('acct.pwSave')}
      </PrimaryButton>
    </form>
  )
}

function TOTPStep({ onDone }: { onDone: () => void }) {
  const [info, setInfo] = useState<TOTPSetupInfo | null>(null)
  const [loadError, setLoadError] = useState('')
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const started = useRef(false)

  const begin = async () => {
    setLoadError('')
    try {
      setInfo(await managedSetupBeginTOTP())
    } catch (e) {
      setLoadError(errText(e))
    }
  }

  // Once: every call makes a new secret, and StrictMode runs effects twice.
  useEffect(() => {
    if (started.current) return
    started.current = true
    begin()
  }, [])

  const submit = async (e?: React.FormEvent) => {
    e?.preventDefault()
    if (code.length !== 6) return
    setError(''); setBusy(true)
    try {
      await managedSetupConfirmTOTP(code)
      onDone()
    } catch (err) {
      setError(errText(err)); setCode('')
    } finally {
      setBusy(false)
    }
  }

  const qr = safeImage(info?.qr_data_url)

  return (
    <form onSubmit={submit} className="p-6">
      <StepTitle icon={<ShieldCheck className="w-5 h-5 text-accent" />} title={t('acct.totpTitle')} />
      <p className="text-sm text-text-secondary mb-4">{t('acct.totpDesc')}</p>
      {loadError && (
        <>
          <ErrorBox message={loadError} />
          <PrimaryButton onClick={begin}>{t('common.tryAgain')}</PrimaryButton>
        </>
      )}
      {!info && !loadError && <Spinner />}
      {info && (
        <>
          {qr && <QRImage src={qr} />}
          <p className="text-xs text-text-muted mb-1.5">{t('acct.totpManual')}</p>
          <SecretChip value={info.secret} />
          {error && <ErrorBox message={error} />}
          <CodeField code={code} onChange={setCode} disabled={busy} />
          <PrimaryButton type="submit" disabled={busy || code.length !== 6}>
            {busy ? <><Loader2 className="w-4 h-4 animate-spin" /> {t('common.verifying')}</> : t('common.verify')}
          </PrimaryButton>
        </>
      )}
    </form>
  )
}

function ProIdentityStep({ email, onDone }: { email: string; onDone: () => void }) {
  const [enrollment, setEnrollment] = useState<ProIdentityEnrollment | null>(null)
  const [enrolling, setEnrolling] = useState(false)
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const enroll = async () => {
    setError(''); setEnrolling(true)
    try {
      setEnrollment(await managedSetupEnrollProIdentity())
    } catch (e) {
      setError(errText(e))
    } finally {
      setEnrolling(false)
    }
  }

  const submit = async (e?: React.FormEvent) => {
    e?.preventDefault()
    if (code.length !== 6) return
    setError(''); setBusy(true)
    try {
      await managedSetupConfirmProIdentity(code)
      onDone()
    } catch (err) {
      setError(errText(err)); setCode('')
    } finally {
      setBusy(false)
    }
  }

  const shownEmail = enrollment?.email || email
  const qr = safeImage(enrollment?.qr_data_url)

  return (
    <form onSubmit={submit} className="p-6">
      <StepTitle icon={<Smartphone className="w-5 h-5 text-accent" />} title={t('acct.piTitle')} />
      {!enrollment ? (
        <>
          <p className="text-sm text-text-secondary mb-3">{t('acct.piDesc')}</p>
          <p className="text-sm text-text-secondary mb-3">{t('acct.piInstall')}</p>
          {shownEmail && (
            <p className="text-sm text-text-secondary mb-4">
              {t('acct.piEmail')} <span className="font-medium text-text-primary break-all">{shownEmail}</span>
            </p>
          )}
          {error && <ErrorBox message={error} />}
          <PrimaryButton onClick={enroll} disabled={enrolling}>
            {enrolling ? <Loader2 className="w-4 h-4 animate-spin" /> : t('common.continue')}
          </PrimaryButton>
        </>
      ) : (
        <>
          {enrollment.account_created && (
            <div className="flex items-start gap-2 px-3 py-2.5 bg-accent/10 border border-accent/20 rounded-lg mb-4">
              <AlertCircle className="w-4 h-4 text-accent shrink-0 mt-0.5" />
              <p className="text-sm text-text-primary">{t('acct.piCreated', { email: shownEmail })}</p>
            </div>
          )}
          <p className="text-sm text-text-secondary mb-4">{t('acct.piScan')}</p>
          {qr && <QRImage src={qr} />}
          {error && <ErrorBox message={error} />}
          <CodeField code={code} onChange={setCode} disabled={busy} />
          <PrimaryButton type="submit" disabled={busy || code.length !== 6}>
            {busy ? <><Loader2 className="w-4 h-4 animate-spin" /> {t('common.verifying')}</> : t('common.verify')}
          </PrimaryButton>
        </>
      )}
    </form>
  )
}

function DoneStep({ onFinish, onStillRequired }: { onFinish: () => Promise<void>; onStillRequired: () => void }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const finish = async () => {
    setError(''); setBusy(true)
    try {
      await onFinish()
    } catch (e) {
      if (isSetupRequiredError(e)) {
        setError(t('acct.stillRequired'))
        onStillRequired()
      } else {
        setError(errText(e))
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="p-6 text-center">
      <CheckCircle2 className="w-10 h-10 text-accent mx-auto mb-3" />
      <h2 className="text-base font-semibold text-text-primary mb-1">{t('acct.doneTitle')}</h2>
      <p className="text-sm text-text-secondary mb-5">{t('acct.doneDesc')}</p>
      {error && <div className="text-left"><ErrorBox message={error} /></div>}
      <PrimaryButton onClick={finish} disabled={busy}>
        {busy ? <Loader2 className="w-4 h-4 animate-spin" /> : t('common.continue')}
      </PrimaryButton>
    </div>
  )
}

// --- Small parts ---

function StepTitle({ icon, title }: { icon: React.ReactNode; title: string }) {
  return (
    <div className="flex items-center gap-2.5 mb-2">
      {icon}
      <h2 className="text-base font-semibold text-text-primary">{title}</h2>
    </div>
  )
}

function Field({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <div>
      <label className="block text-xs font-medium text-text-secondary mb-1.5">{label}</label>
      {children}
      {hint && <p className="text-xs text-text-muted mt-1.5">{hint}</p>}
    </div>
  )
}

function TextInput({ value, onChange, className = '', ...props }: Omit<React.InputHTMLAttributes<HTMLInputElement>, 'onChange'> & { value: string; onChange: (v: string) => void }) {
  return (
    <input
      {...props}
      value={value}
      onChange={e => onChange(e.target.value)}
      className={`w-full px-3 py-2 bg-bg-base border border-bg-border rounded-lg text-sm text-text-primary placeholder:text-text-muted focus:outline-none focus:border-accent transition-colors ${className}`}
    />
  )
}

function CodeField({ code, onChange, disabled }: { code: string; onChange: (v: string) => void; disabled: boolean }) {
  return (
    <div className="mb-5 mt-4">
      <label className="block text-xs font-medium text-text-secondary mb-1.5">{t('totp.label')}</label>
      <TextInput
        value={code}
        onChange={v => onChange(v.replace(/\D/g, '').slice(0, 6))}
        placeholder="000000"
        inputMode="numeric"
        autoComplete="one-time-code"
        maxLength={6}
        autoFocus
        disabled={disabled}
        className="text-center tracking-widest font-mono"
      />
      <p className="text-xs text-text-muted mt-1.5">{t('acct.codeHint')}</p>
    </div>
  )
}

function QRImage({ src }: { src: string }) {
  return (
    <div className="flex justify-center mb-4">
      <div className="bg-white p-3 rounded-xl border border-bg-border">
        <img src={src} alt={t('acct.qrAlt')} width={176} height={176} className="block w-44 h-44 [image-rendering:pixelated]" />
      </div>
    </div>
  )
}

function SecretChip({ value }: { value: string }) {
  const [copied, setCopied] = useState(false)
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value)
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch { /* clipboard unavailable */ }
  }
  return (
    <div className="flex items-center gap-2 px-3 py-2 bg-bg-base border border-bg-border rounded-lg">
      <code className="flex-1 text-xs font-mono text-text-primary break-all select-all">{value.replace(/(.{4})/g, '$1 ').trim()}</code>
      <button
        type="button"
        onClick={copy}
        className="shrink-0 p-1 text-text-muted hover:text-text-secondary transition-colors"
        aria-label={copied ? t('acct.copied') : t('common.copy')}
        title={copied ? t('acct.copied') : t('common.copy')}
      >
        {copied ? <Check className="w-4 h-4" /> : <Copy className="w-4 h-4" />}
      </button>
    </div>
  )
}

function Spinner() {
  return (
    <div className="py-6 flex justify-center text-text-muted">
      <Loader2 className="w-5 h-5 animate-spin" />
    </div>
  )
}

function ErrorBox({ message }: { message: string }) {
  return (
    <div className="flex items-start gap-2 px-3 py-2.5 bg-danger/10 border border-danger/20 rounded-lg mb-4" role="alert">
      <AlertCircle className="w-4 h-4 text-danger shrink-0 mt-0.5" />
      <p className="text-sm text-danger flex-1 break-words">{message}</p>
    </div>
  )
}

function PrimaryButton({ children, type = 'button', ...props }: React.ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button
      type={type}
      {...props}
      className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-medium text-white bg-accent hover:bg-accent-hover disabled:opacity-50 disabled:cursor-not-allowed rounded-lg transition-colors"
    >
      {children}
    </button>
  )
}
