import { useEffect, useRef, useState } from 'react'
import { AlertCircle, Loader2, ShieldCheck, Smartphone, KeyRound } from 'lucide-react'
import { Sheet } from './ui/Sheet'
import { Button } from './ui/Button'
import { Input } from './ui/Input'
import { managedCreatePushAuth, managedPollPushAuth } from '../wailsbridge'
import { errorText } from '../lib/errorText'
import { t } from '../i18n'

interface Props {
  open: boolean
  serverName?: string
  pushAuthEnabled?: boolean
  /** When set, the parent drives the push poll and this is its live status;
   *  the sheet then only displays it (no own polling). */
  externalPushStatus?: string
  /** Called when the user switches from parent-driven push to entering a code. */
  onSwitchToCode?: () => void
  onCancel: () => void
  onSubmit: (code: string) => Promise<void>
  onPushApproved?: (requestId: string) => Promise<void>
}

export function TotpPromptSheet({ open, serverName, pushAuthEnabled, externalPushStatus, onSwitchToCode, onCancel, onSubmit, onPushApproved }: Props) {
  const [mode, setMode] = useState<'push' | 'totp'>('totp')
  const [code, setCode] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [pushStatus, setPushStatus] = useState<string>('pending')
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null)
  const onPushRef = useRef(onPushApproved)
  onPushRef.current = onPushApproved

  const stopPolling = () => {
    if (pollRef.current) { clearInterval(pollRef.current); pollRef.current = null }
  }

  useEffect(() => {
    if (!open) return
    setCode(''); setError(''); setLoading(false)
    setPushStatus('pending')
    stopPolling()
    setMode(pushAuthEnabled ? 'push' : 'totp')
  }, [open, pushAuthEnabled])

  // Parent-driven push (connect-time): the parent owns the poll, we only display.
  const parentDriven = externalPushStatus !== undefined
  const shownStatus = externalPushStatus ?? pushStatus

  useEffect(() => {
    if (!open || mode !== 'push' || parentDriven) return
    let cancelled = false

    const startPush = async () => {
      try {
        const resp = await managedCreatePushAuth(serverName ? `Connect to ${serverName}` : 'VPN connection')
        if (cancelled) return
        setPushStatus('pending')

        pollRef.current = setInterval(async () => {
          try {
            const status = await managedPollPushAuth(resp.request_id)
            if (cancelled) return
            setPushStatus(status)
            if (status === 'approved') {
              stopPolling()
              setLoading(true)
              try {
                await onPushRef.current?.(resp.request_id)
              } catch (e: any) {
                setError(errorText(e))
              } finally { setLoading(false) }
            } else if (status === 'denied' || status === 'expired') {
              stopPolling()
              setError(status === 'denied' ? t('totp.requestDenied') : t('totp.requestExpired'))
            }
          } catch { /* keep polling */ }
        }, 2000)
      } catch (e: any) {
        console.warn('push request failed', e)
        if (!cancelled) setError(t('totp.pushCreateFailed'))
      }
    }
    startPush()
    return () => { cancelled = true; stopPolling() }
  }, [open, mode, parentDriven])

  const submitTotp = async () => {
    if (code.length !== 6) return
    setLoading(true); setError('')
    try {
      await onSubmit(code)
    } catch (e: any) {
      const msg = errorText(e)
      setError(msg.includes('totp') || msg.includes('2FA') ? t('totp.invalidCode') : msg)
      setCode('')
    } finally { setLoading(false) }
  }

  return (
    <Sheet
      open={open}
      onClose={() => { if (!loading) { stopPolling(); onCancel() } }}
      title={t('totp.title')}
      description={serverName ? t('totp.connectTo', { name: serverName }) : t('totp.verifyDesc')}
      widthPx={400}
      footer={mode === 'totp' ? (
        <>
          <Button variant="ghost" onClick={() => { stopPolling(); onCancel() }} disabled={loading}>{t('common.cancel')}</Button>
          <Button onClick={submitTotp} disabled={loading || code.length !== 6}>
            {loading
              ? <><Loader2 className="w-3.5 h-3.5 animate-spin" /> {t('common.verifying')}</>
              : <><ShieldCheck className="w-3.5 h-3.5" /> {t('common.connect')}</>}
          </Button>
        </>
      ) : (
        <Button variant="ghost" onClick={() => { stopPolling(); onCancel() }} disabled={loading}>{t('common.cancel')}</Button>
      )}
    >
      <div className="space-y-4">
        {error && (
          <div className="flex items-start gap-2 px-3 py-2.5 bg-destructive/10 border border-destructive/30 rounded-md">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-destructive" />
            <span className="text-sm text-destructive break-words">{error}</span>
          </div>
        )}

        {mode === 'push' ? (
          <div className="text-center py-6 space-y-4">
            <div className="w-16 h-16 rounded-2xl bg-primary/10 border border-primary/20 flex items-center justify-center mx-auto">
              {shownStatus === 'approved'
                ? <ShieldCheck className="w-8 h-8 text-success" />
                : <Smartphone className="w-8 h-8 text-primary animate-pulse" />}
            </div>
            <div>
              <p className="text-sm font-medium">
                {shownStatus === 'pending' && t('push.waiting')}
                {shownStatus === 'approved' && t('totp.approvedConnecting')}
                {shownStatus === 'denied' && t('push.denied')}
                {shownStatus === 'expired' && t('push.expired')}
              </p>
              <p className="text-xs text-muted-foreground mt-1">
                {shownStatus === 'pending' && t('totp.checkPhone')}
                {shownStatus === 'denied' && t('totp.deniedUseCode')}
                {shownStatus === 'expired' && t('totp.expiredUseCode')}
              </p>
            </div>
            {(shownStatus === 'pending' || shownStatus === 'denied' || shownStatus === 'expired') && (
              <button
                onClick={() => { stopPolling(); setError(''); setMode('totp'); onSwitchToCode?.() }}
                className="inline-flex items-center gap-1.5 text-xs text-muted-foreground hover:text-foreground transition-colors cursor-pointer"
              >
                <KeyRound className="w-3.5 h-3.5" /> {t('push.enterCode')}
              </button>
            )}
          </div>
        ) : (
          <div className="space-y-3">
            <Input
              value={code}
              onChange={e => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              onKeyDown={e => { if (e.key === 'Enter' && code.length === 6) submitTotp() }}
              placeholder="000000"
              autoFocus
              inputMode="numeric"
              maxLength={6}
              disabled={loading}
              className="text-center font-mono tracking-[0.45em] text-lg h-12"
            />
            <p className="text-xs text-muted-foreground text-center">
              {t('totp.hint')}
            </p>
            {pushAuthEnabled && (
              <button
                onClick={() => { setError(''); setCode(''); setMode('push') }}
                className="w-full inline-flex items-center justify-center gap-1.5 text-xs text-muted-foreground hover:text-foreground transition-colors cursor-pointer mt-2"
              >
                <Smartphone className="w-3.5 h-3.5" /> {t('push.usePush')}
              </button>
            )}
          </div>
        )}
      </div>
    </Sheet>
  )
}
