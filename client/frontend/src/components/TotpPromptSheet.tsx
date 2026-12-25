import { useEffect, useRef, useState } from 'react'
import { AlertCircle, Loader2, ShieldCheck, Smartphone, KeyRound } from 'lucide-react'
import { Sheet } from './ui/Sheet'
import { Button } from './ui/Button'
import { Input } from './ui/Input'
import { managedCreatePushAuth, managedPollPushAuth } from '../wailsbridge'
import { errorText } from '../lib/errorText'
import { askPhone, type PushState } from '../lib/pushApproval'
import { t } from '../i18n'

interface Props {
  open: boolean
  serverName?: string
  pushAuthEnabled?: boolean
  /** While the parent asks for the approval: where that stands. The sheet then
   *  only displays it. Without it, the sheet asks for approvals itself. */
  externalPush?: PushState | null
  /** The user enters a code or wants another request: the sheet goes on by
   *  itself, and the parent stops asking. */
  onTakeOver?: () => void
  onCancel: () => void
  onSubmit: (code: string) => Promise<void>
  onPushApproved?: (requestId: string) => Promise<void>
}

export function TotpPromptSheet({ open, serverName, pushAuthEnabled, externalPush, onTakeOver, onCancel, onSubmit, onPushApproved }: Props) {
  const [mode, setMode] = useState<'push' | 'totp'>('totp')
  const [code, setCode] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [ownPush, setOwnPush] = useState<PushState>({ status: 'pending' })
  const [asked, setAsked] = useState(0) // counts up to ask again
  const onPushRef = useRef(onPushApproved)
  onPushRef.current = onPushApproved

  useEffect(() => {
    if (!open) return
    setCode(''); setError(''); setLoading(false)
    setOwnPush({ status: 'pending' })
    setMode(pushAuthEnabled ? 'push' : 'totp')
  }, [open, pushAuthEnabled])

  // Parent-driven push (connect-time): the parent owns the poll, we only display.
  const parentDriven = !!externalPush
  const push = externalPush ?? ownPush
  const shownStatus = push.status
  // No request was sent, so there is nothing to wait for: the reason and the code field.
  const unsent = mode === 'push' && push.status === 'unsent' ? push : null

  useEffect(() => {
    if (!open || mode !== 'push' || parentDriven) return
    let cancelled = false

    const startPush = async () => {
      const answer = await askPhone(
        () => managedCreatePushAuth(serverName ? `Connect to ${serverName}` : 'VPN connection'),
        managedPollPushAuth, () => cancelled)
      if (!answer) return
      if (answer.status === 'ended') { onCancel(); return }
      setOwnPush(answer)
      if (answer.status === 'approved') {
        setLoading(true)
        try {
          await onPushRef.current?.(answer.requestId)
        } finally { setLoading(false) }
      } else if (answer.status === 'denied' || answer.status === 'expired') {
        setError(answer.status === 'denied' ? t('totp.requestDenied') : t('totp.requestExpired'))
      }
    }
    startPush()
    return () => { cancelled = true }
  }, [open, mode, parentDriven, asked])

  const askAgain = () => {
    setError(''); setCode('')
    setOwnPush({ status: 'pending' })
    setMode('push')
    setAsked(n => n + 1)
    onTakeOver?.()
  }

  const submitTotp = async () => {
    if (code.length !== 6) return
    // Off "push" first: the parent stops asking now, and the sheet would start to.
    setMode('totp')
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
      onClose={() => { if (!loading) onCancel() }}
      title={t('totp.title')}
      description={serverName ? t('totp.connectTo', { name: serverName }) : t('totp.verifyDesc')}
      widthPx={400}
      footer={mode === 'totp' || unsent ? (
        <>
          <Button variant="ghost" onClick={onCancel} disabled={loading}>{t('common.cancel')}</Button>
          <Button onClick={submitTotp} disabled={loading || code.length !== 6}>
            {loading
              ? <><Loader2 className="w-3.5 h-3.5 animate-spin" /> {t('common.verifying')}</>
              : <><ShieldCheck className="w-3.5 h-3.5" /> {t('common.connect')}</>}
          </Button>
        </>
      ) : (
        <Button variant="ghost" onClick={onCancel} disabled={loading}>{t('common.cancel')}</Button>
      )}
    >
      <div className="space-y-4">
        {error && (
          <div className="flex items-start gap-2 px-3 py-2.5 bg-destructive/10 border border-destructive/30 rounded-md">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-destructive" />
            <span className="text-sm text-destructive break-words">{error}</span>
          </div>
        )}

        {unsent && (
          <div className="flex items-start gap-2 px-3 py-2.5 bg-destructive/10 border border-destructive/30 rounded-md">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-destructive" />
            <div className="min-w-0 text-sm text-destructive break-words">
              <p className="font-medium">{t('push.notSent')}</p>
              <p className="mt-0.5">{unsent.reason || t('totp.pushCreateFailed')}</p>
            </div>
          </div>
        )}

        {mode === 'push' && !unsent ? (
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
            {(shownStatus === 'denied' || shownStatus === 'expired') && (
              <Button variant="outline" size="sm" className="mr-4" onClick={askAgain}>{t('common.tryAgain')}</Button>
            )}
            {(shownStatus === 'pending' || shownStatus === 'denied' || shownStatus === 'expired') && (
              <button
                onClick={() => { setError(''); setMode('totp'); onTakeOver?.() }}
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
                onClick={askAgain}
                disabled={loading}
                className="w-full inline-flex items-center justify-center gap-1.5 text-xs text-muted-foreground hover:text-foreground transition-colors cursor-pointer mt-2"
              >
                <Smartphone className="w-3.5 h-3.5" /> {unsent ? t('common.tryAgain') : t('push.usePush')}
              </button>
            )}
          </div>
        )}
      </div>
    </Sheet>
  )
}
