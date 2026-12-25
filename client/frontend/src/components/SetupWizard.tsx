import { useEffect, useRef, useState } from 'react'
import { Shield, Server, Monitor, LogIn, Eye, EyeOff, ChevronRight, Wifi, AlertCircle, X, Trash2, Smartphone, KeyRound, Loader2 } from 'lucide-react'
import { useSetupStore } from '../stores/useSetupStore'
import { useManagedStore } from '../stores/useManagedStore'
import { managedPollPushAuth } from '../wailsbridge'
import { UninstallApp } from '../../wailsjs/go/main/App'
import { errorText } from '../lib/errorText'
import { waitForAnswer } from '../lib/pushApproval'
import { t } from '../i18n'
import { WindowDragStrip } from './ui/WindowDragStrip'

export default function SetupWizard({ onClose }: { onClose?: () => void }) {
  const {
    step, mode, serverURL, deviceName, loading, error,
    chooseMode, saveServerURL, persistServerURL, setDeviceName, ensureDeviceName, registerDevice, completeSetup, clearError,
  } = useSetupStore()
  const { login, loginWithPush, loading: managedLoading, error: managedError, clearError: clearManagedError } = useManagedStore()
  const [showUninstall, setShowUninstall] = useState(false)

  if (showUninstall) {
    return <UninstallConfirm onCancel={() => setShowUninstall(false)} />
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-bg-base">
      <WindowDragStrip />
      <div className="relative w-full max-w-md mx-4">
        {/* Header */}
        <div className="text-center mb-8 relative">
          {onClose && (
            <button
              onClick={onClose}
              className="absolute right-0 top-0 p-1.5 rounded-md text-text-muted hover:text-text-primary hover:bg-bg-border transition-colors"
              title={t('common.close')}
              aria-label={t('common.close')}
            >
              <X className="w-4 h-4" />
            </button>
          )}
          <div className="w-14 h-14 rounded-2xl bg-accent/10 border border-accent/20 flex items-center justify-center mx-auto mb-4">
            <Shield className="w-7 h-7 text-accent" />
          </div>
          <h1 className="text-xl font-bold text-text-primary">{t('wizard.title')}</h1>
          <p className="text-sm text-text-secondary mt-1">{t('wizard.subtitle')}</p>
        </div>

        {/* Step card */}
        <div className="bg-bg-surface border border-bg-border rounded-2xl shadow-xl overflow-hidden">
          {step === 'mode' && <StepMode onChoose={chooseMode} loading={loading} error={error} onClearError={clearError} />}
          {step === 'server' && (
            <StepServer
              serverURL={serverURL}
              onURLChange={saveServerURL}
              onNext={async () => {
                await persistServerURL()
                useSetupStore.setState({ step: 'register' })
              }}
              error={error}
              onClearError={clearError}
            />
          )}
          {step === 'register' && (
            <StepRegister
              deviceName={deviceName}
              onNameChange={setDeviceName}
              onLoadDefaultName={ensureDeviceName}
              onRegister={registerDevice}
              loading={loading}
              error={error}
              onClearError={clearError}
            />
          )}
          {step === 'login' && (
            <StepLogin
              login={login}
              loginWithPush={loginWithPush}
              onComplete={completeSetup}
              loading={loading || managedLoading}
              error={error || managedError}
              onClearError={() => { clearError(); clearManagedError() }}
            />
          )}
        </div>

        {/* Uninstall link — only shown when opened from Settings */}
        {onClose && (
          <div className="mt-4 text-center">
            <button
              onClick={() => setShowUninstall(true)}
              className="text-xs text-text-muted hover:text-danger transition-colors flex items-center gap-1 mx-auto"
            >
              <Trash2 className="w-3 h-3" />
              {t('settings.uninstallApp')}
            </button>
          </div>
        )}

        {/* Step indicator */}
        {mode === 'managed' && (
          <div className="flex items-center justify-center gap-2 mt-6">
            {(['server', 'register', 'login'] as const).map((s, i) => (
              <div key={s} className="flex items-center gap-2">
                <div className={`w-2 h-2 rounded-full transition-colors ${
                  step === s ? 'bg-accent' :
                  ['server', 'register', 'login'].indexOf(step) > i ? 'bg-accent/40' : 'bg-bg-border'
                }`} />
                {i < 2 && <div className="w-6 h-px bg-bg-border" />}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}

// --- Step components ---

function StepMode({ onChoose, loading, error, onClearError }: {
  onChoose: (mode: 'standalone' | 'managed') => Promise<void>
  loading: boolean
  error: string | null
  onClearError: () => void
}) {
  return (
    <div className="p-6">
      <h2 className="text-base font-semibold text-text-primary mb-1">{t('wizard.chooseSetup')}</h2>
      <p className="text-sm text-text-secondary mb-5">{t('wizard.howUse')}</p>

      {error && <ErrorBox message={error} onDismiss={onClearError} />}

      <div className="space-y-3">
        <ModeCard
          icon={<Wifi className="w-5 h-5 text-accent" />}
          title={t('wizard.standalone')}
          description={t('wizard.standaloneDesc')}
          onClick={() => onChoose('standalone')}
          disabled={loading}
        />
        <ModeCard
          icon={<Server className="w-5 h-5 text-accent" />}
          title={t('wizard.managed')}
          description={t('wizard.managedDesc')}
          onClick={() => onChoose('managed')}
          disabled={loading}
        />
      </div>
    </div>
  )
}

function ModeCard({ icon, title, description, onClick, disabled }: {
  icon: React.ReactNode
  title: string
  description: string
  onClick: () => void
  disabled: boolean
}) {
  return (
    <button
      onClick={onClick}
      disabled={disabled}
      className="w-full flex items-start gap-3 p-4 bg-bg-base hover:bg-bg-border border border-bg-border rounded-xl text-left transition-colors group disabled:opacity-50 disabled:cursor-not-allowed"
    >
      <div className="w-9 h-9 rounded-lg bg-accent/10 border border-accent/20 flex items-center justify-center shrink-0 mt-0.5">
        {icon}
      </div>
      <div className="flex-1 min-w-0">
        <p className="text-sm font-medium text-text-primary">{title}</p>
        <p className="text-xs text-text-secondary mt-0.5 leading-relaxed">{description}</p>
      </div>
      <ChevronRight className="w-4 h-4 text-text-muted group-hover:text-text-secondary mt-1 shrink-0 transition-colors" />
    </button>
  )
}

function StepServer({ serverURL, onURLChange, onNext, error, onClearError }: {
  serverURL: string
  onURLChange: (url: string) => void
  onNext: () => Promise<void>
  error: string | null
  onClearError: () => void
}) {
  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!serverURL.trim()) return
    onClearError()
    await onNext()
  }

  return (
    <form onSubmit={handleSubmit} className="p-6">
      <div className="flex items-center gap-2.5 mb-4">
        <Server className="w-5 h-5 text-accent" />
        <h2 className="text-base font-semibold text-text-primary">{t('common.serverUrl')}</h2>
      </div>

      {error && <ErrorBox message={error} onDismiss={onClearError} />}

      <div className="mb-5">
        <label className="block text-xs font-medium text-text-secondary mb-1.5">{t('wizard.managementServerUrl')}</label>
        <input
          className="w-full px-3 py-2 bg-bg-base border border-bg-border rounded-lg text-sm text-text-primary placeholder:text-text-muted focus:outline-none focus:border-accent transition-colors"
          placeholder="vpn.example.com"
          value={serverURL}
          onChange={e => onURLChange(e.target.value)}
          required
          autoFocus
          type="text"
          inputMode="url"
          autoCapitalize="none"
          spellCheck={false}
        />
        <p className="text-xs text-text-muted mt-1.5">{t('wizard.serverUrlHint')}</p>
      </div>

      <button
        type="submit"
        disabled={!serverURL.trim()}
        className="w-full px-4 py-2 text-sm font-medium text-white bg-accent hover:bg-accent-hover disabled:opacity-50 disabled:cursor-not-allowed rounded-lg transition-colors"
      >
        {t('common.continue')}
      </button>
    </form>
  )
}

function StepRegister({ deviceName, onNameChange, onLoadDefaultName, onRegister, loading, error, onClearError }: {
  deviceName: string
  onNameChange: (name: string) => void
  onLoadDefaultName: () => Promise<void>
  onRegister: () => Promise<void>
  loading: boolean
  error: string | null
  onClearError: () => void
}) {
  useEffect(() => {
    if (!deviceName.trim()) {
      void onLoadDefaultName()
    }
  }, [deviceName, onLoadDefaultName])

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    onClearError()
    try {
      await onRegister()
    } catch {
      // error is in store
    }
  }

  return (
    <form onSubmit={handleSubmit} className="p-6">
      <div className="flex items-center gap-2.5 mb-4">
        <Monitor className="w-5 h-5 text-accent" />
        <h2 className="text-base font-semibold text-text-primary">{t('wizard.registerDevice')}</h2>
      </div>
      <p className="text-sm text-text-secondary mb-4">
        {t('wizard.registerDesc')}
      </p>

      {error && <ErrorBox message={error} onDismiss={onClearError} />}

      <div className="mb-5">
        <label className="block text-xs font-medium text-text-secondary mb-1.5">{t('wizard.deviceName')}</label>
        <input
          className="w-full px-3 py-2 bg-bg-base border border-bg-border rounded-lg text-sm text-text-primary placeholder:text-text-muted focus:outline-none focus:border-accent transition-colors"
          placeholder={t('wizard.deviceNamePlaceholder')}
          value={deviceName}
          onChange={e => onNameChange(e.target.value)}
          required
          autoFocus
        />
      </div>

      <button
        type="submit"
        disabled={loading || !deviceName.trim()}
        className="w-full px-4 py-2 text-sm font-medium text-white bg-accent hover:bg-accent-hover disabled:opacity-50 disabled:cursor-not-allowed rounded-lg transition-colors"
      >
        {loading ? t('wizard.registering') : t('wizard.registerDevice')}
      </button>
    </form>
  )
}

function StepLogin({ login, loginWithPush, onComplete, loading, error, onClearError }: {
  login: (username: string, password: string, totpCode: string) => Promise<{ requireTOTP: boolean; pushAuthEnabled: boolean; pushRequestId: string; pushMessage: string }>
  loginWithPush: (username: string, password: string, pushRequestId: string) => Promise<void>
  onComplete: () => Promise<void>
  loading: boolean
  error: string | null
  onClearError: () => void
}) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [totpCode, setTotpCode] = useState('')
  const [mode, setMode] = useState<'credentials' | 'push' | 'totp'>('credentials')
  const [pushRequestId, setPushRequestId] = useState('')
  const [pushStatus, setPushStatus] = useState<'idle' | 'pending' | 'approved' | 'denied' | 'expired'>('idle')
  const [pushError, setPushError] = useState('')
  const [pushOffered, setPushOffered] = useState(false)
  const [showPw, setShowPw] = useState(false)
  const pollRef = useRef<{ cancelled: boolean } | null>(null)
  const completingPushRef = useRef(false)

  const showTOTP = mode === 'totp'

  const stopPolling = () => {
    if (pollRef.current) {
      pollRef.current.cancelled = true
      pollRef.current = null
    }
  }

  const startPolling = async (requestId: string) => {
    stopPolling()
    const run = { cancelled: false }
    pollRef.current = run
    setPushError('')
    setPushStatus('pending')
    const status = await waitForAnswer(() => managedPollPushAuth(requestId), () => run.cancelled)
    if (status) setPushStatus(status)
  }

  useEffect(() => () => stopPolling(), [])

  useEffect(() => {
    if (pushStatus !== 'approved' || !pushRequestId || completingPushRef.current) return
    completingPushRef.current = true
    loginWithPush(username.trim(), password, pushRequestId)
      .then(onComplete)
      .catch(e => {
        completingPushRef.current = false
        // Approved, but not signed in: the reason, next to the code field.
        setPushError(errorText(e))
        setMode('totp')
      })
  }, [pushStatus, pushRequestId, loginWithPush, username, password, onComplete])

  const resetToCredentials = () => {
    stopPolling()
    completingPushRef.current = false
    setMode('credentials')
    setPushRequestId('')
    setPushStatus('idle')
    setPushError('')
    setTotpCode('')
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    onClearError()
    setPushError('')
    try {
      const result = await login(username, password, showTOTP ? totpCode : '')
      if (result.requireTOTP) {
        setPushOffered(!!(result.pushRequestId || result.pushMessage))
        if (!showTOTP && result.pushAuthEnabled && result.pushRequestId) {
          setPushRequestId(result.pushRequestId)
          setMode('push')
          startPolling(result.pushRequestId)
          return
        }
        setMode('totp')
        if (result.pushMessage) setPushError(result.pushMessage)
        return
      }
      await onComplete()
    } catch {
      // error is in store
    }
  }

  const retryPush = async () => {
    onClearError()
    setPushError('')
    completingPushRef.current = false
    try {
      const result = await login(username, password, '')
      if (result.requireTOTP && result.pushAuthEnabled && result.pushRequestId) {
        setPushRequestId(result.pushRequestId)
        setMode('push')
        startPolling(result.pushRequestId)
      } else if (result.requireTOTP) {
        setMode('totp')
        setPushError(result.pushMessage || t('totp.pushCreateFailed'))
      } else {
        await onComplete()
      }
    } catch {
      // error is in store
      setMode('totp') // no request was sent, so there is nothing to wait for
    }
  }

  const displayError = error || pushError

  return (
    <form onSubmit={handleSubmit} className="p-6">
      <div className="flex items-center gap-2.5 mb-4">
        <LogIn className="w-5 h-5 text-accent" />
        <h2 className="text-base font-semibold text-text-primary">{t('common.signIn')}</h2>
      </div>
      <p className="text-sm text-text-secondary mb-4">
        {t('wizard.signInDesc')}
      </p>

      {displayError && <ErrorBox message={displayError} onDismiss={() => { onClearError(); setPushError('') }} />}

      <div className="space-y-4 mb-5">
        {mode !== 'push' && <div>
          <label className="block text-xs font-medium text-text-secondary mb-1.5">{t('common.username')}</label>
          <input
            className="w-full px-3 py-2 bg-bg-base border border-bg-border rounded-lg text-sm text-text-primary placeholder:text-text-muted focus:outline-none focus:border-accent transition-colors"
            placeholder="admin"
            value={username}
            onChange={e => setUsername(e.target.value)}
            required
            autoFocus={!showTOTP}
            disabled={showTOTP}
          />
        </div>}

        {mode !== 'push' && <div>
          <label className="block text-xs font-medium text-text-secondary mb-1.5">{t('common.password')}</label>
          <div className="relative">
            <input
              className="w-full px-3 py-2 pr-9 bg-bg-base border border-bg-border rounded-lg text-sm text-text-primary placeholder:text-text-muted focus:outline-none focus:border-accent transition-colors"
              type={showPw ? 'text' : 'password'}
              placeholder="••••••••"
              value={password}
              onChange={e => setPassword(e.target.value)}
              required
              disabled={showTOTP}
            />
            <button
              type="button"
              onClick={() => setShowPw(v => !v)}
              aria-label={showPw ? t('common.hidePassword') : t('common.showPassword')}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-text-muted hover:text-text-secondary transition-colors"
            >
              {showPw ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
          </div>
        </div>}

        {mode === 'push' && (
          <div className="text-center py-4 space-y-4">
            <div className="w-16 h-16 rounded-2xl bg-accent/10 border border-accent/20 flex items-center justify-center mx-auto">
              {pushStatus === 'approved' || loading
                ? <Loader2 className="w-8 h-8 text-accent animate-spin" />
                : <Smartphone className="w-8 h-8 text-accent animate-pulse" />}
            </div>
            <div>
              <p className="text-sm font-medium text-text-primary">
                {pushStatus === 'pending' && t('push.waiting')}
                {pushStatus === 'approved' && t('login.approvedSigningIn')}
                {pushStatus === 'denied' && t('push.denied')}
                {pushStatus === 'expired' && t('push.expired')}
              </p>
              <p className="text-xs text-text-muted mt-1">
                {pushStatus === 'pending' && t('push.checkPhone')}
                {pushStatus === 'denied' && t('push.deniedBody')}
                {pushStatus === 'expired' && t('push.expiredBody')}
              </p>
            </div>
            {(pushStatus === 'denied' || pushStatus === 'expired') && (
              <button
                type="button"
                onClick={retryPush}
                disabled={loading}
                className="px-3 py-1.5 text-xs font-medium text-text-primary bg-bg-base hover:bg-bg-border border border-bg-border rounded-lg transition-colors disabled:opacity-50"
              >
                {t('common.tryAgain')}
              </button>
            )}
            {pushStatus !== 'approved' && (
              <div className="flex items-center justify-center gap-4">
                <button
                  type="button"
                  onClick={() => { stopPolling(); setPushError(''); setMode('totp') }}
                  className="inline-flex items-center gap-1.5 text-xs text-text-muted hover:text-text-secondary transition-colors"
                >
                  <KeyRound className="w-3.5 h-3.5" /> {t('push.enterCode')}
                </button>
                <button
                  type="button"
                  onClick={resetToCredentials}
                  className="text-xs text-text-muted hover:text-text-secondary transition-colors"
                >
                  {t('wizard.changeAccount')}
                </button>
              </div>
            )}
          </div>
        )}

        {showTOTP && (
          <div>
            <label className="block text-xs font-medium text-text-secondary mb-1.5">{t('wizard.twoFaCode')}</label>
            <input
              className="w-full px-3 py-2 bg-bg-base border border-bg-border rounded-lg text-sm text-text-primary text-center tracking-widest font-mono placeholder:text-text-muted focus:outline-none focus:border-accent transition-colors"
              placeholder="000000"
              value={totpCode}
              onChange={e => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              maxLength={6}
              autoFocus
              required
            />
            <p className="text-xs text-text-muted mt-1.5">{t('totp.hint')}</p>
            {pushOffered && (
              <button
                type="button"
                onClick={() => { setTotpCode(''); retryPush() }}
                disabled={loading}
                className="w-full inline-flex items-center justify-center gap-1.5 mt-3 text-xs text-text-muted hover:text-text-secondary transition-colors"
              >
                <Smartphone className="w-3.5 h-3.5" /> {t('push.usePush')}
              </button>
            )}
          </div>
        )}
      </div>

      <button
        type="submit"
        disabled={loading || (showTOTP && totpCode.length !== 6)}
        className={mode === 'push' ? 'hidden' : 'w-full px-4 py-2 text-sm font-medium text-white bg-accent hover:bg-accent-hover disabled:opacity-50 disabled:cursor-not-allowed rounded-lg transition-colors'}
      >
        {loading ? t('common.signingIn') : showTOTP ? t('common.verify') : t('common.signIn')}
      </button>
    </form>
  )
}

function UninstallConfirm({ onCancel }: { onCancel: () => void }) {
  const [keepData, setKeepData] = useState(true)
  const [state, setState] = useState<'confirm' | 'running' | 'error'>('confirm')
  const [error, setError] = useState('')

  const handleUninstall = async () => {
    setState('running')
    try {
      await UninstallApp(keepData)
      // App will be gone — nothing to do
    } catch (e: any) {
      setError(errorText(e, t('wizard.uninstallFailed')))
      setState('error')
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-bg-base">
      <WindowDragStrip />
      <div className="relative w-full max-w-md mx-4">
        <div className="bg-bg-surface border border-bg-border rounded-2xl shadow-xl overflow-hidden p-6">
          <div className="flex items-center gap-2.5 mb-4">
            <Trash2 className="w-5 h-5 text-danger" />
            <h2 className="text-base font-semibold text-text-primary">{t('settings.uninstallApp')}</h2>
          </div>

          {state === 'error' && <ErrorBox message={error} onDismiss={() => setState('confirm')} />}

          {state !== 'running' ? (
            <>
              <p className="text-sm text-text-secondary mb-5">
                {t('wizard.uninstallBody')}
              </p>

              <label className="flex items-center gap-3 mb-6 cursor-pointer">
                <input
                  type="checkbox"
                  checked={keepData}
                  onChange={e => setKeepData(e.target.checked)}
                  className="w-4 h-4 accent-accent"
                />
                <span className="text-sm text-text-secondary">{t('wizard.keepData')}</span>
              </label>

              <div className="flex gap-2">
                <button
                  onClick={onCancel}
                  className="flex-1 px-4 py-2 text-sm text-text-secondary hover:text-text-primary bg-bg-base hover:bg-bg-border border border-bg-border rounded-lg transition-colors"
                >
                  {t('common.cancel')}
                </button>
                <button
                  onClick={handleUninstall}
                  className="flex-1 px-4 py-2 text-sm font-medium text-white bg-danger hover:bg-danger/80 rounded-lg transition-colors"
                >
                  {t('wizard.uninstall')}
                </button>
              </div>
            </>
          ) : (
            <p className="text-sm text-text-secondary">{t('wizard.uninstallRunning')}</p>
          )}
        </div>
      </div>
    </div>
  )
}

function ErrorBox({ message, onDismiss }: { message: string; onDismiss: () => void }) {
  return (
    <div className="flex items-start gap-2 px-3 py-2.5 bg-danger/10 border border-danger/20 rounded-lg mb-4">
      <AlertCircle className="w-4 h-4 text-danger shrink-0 mt-0.5" />
      <p className="text-sm text-danger flex-1">{message}</p>
      <button
        type="button"
        onClick={onDismiss}
        className="text-danger/60 hover:text-danger text-xs shrink-0"
        aria-label={t('common.dismiss')}
      >
        ✕
      </button>
    </div>
  )
}
