import { useState } from 'react'
import { AlertCircle, Loader2, Monitor, MonitorSmartphone, Trash2 } from 'lucide-react'
import type { TunnelInfo } from '../types'
import { useTunnelStore } from '../stores/useTunnelStore'
import { DashboardDialog } from './dashboard/DashboardDialog'
import { Button } from './ui/Button'
import { toast } from './ui/Toast'
import { errorText } from '../lib/errorText'
import { isShared, newPage, tellHere } from '../lib/sharedProfiles'
import { keepOnlyHere } from '../wailsbridge'
import { t } from '../i18n'

/** Where an imported profile is, on the line under its row, with an optional action. */
export function ProfilePlace({ shared, onShare }: { shared: boolean; onShare?: () => void }) {
  const Icon = shared ? MonitorSmartphone : Monitor
  return (
    <p className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
      <span className="inline-flex items-center gap-1">
        <Icon className="w-3 h-3 shrink-0" /> {shared ? t('profile.onAll') : t('profile.onlyHere')}
      </span>
      {onShare && (
        <button onClick={onShare} className="text-primary hover:underline cursor-pointer">{t('profile.share')}</button>
      )}
    </p>
  )
}

export function DeleteButton({ onClick }: { onClick: () => void }) {
  return (
    <button onClick={e => { e.stopPropagation(); onClick() }} aria-label={t('common.delete')} title={t('common.delete')}
      className="h-8 w-8 inline-flex items-center justify-center rounded-md text-muted-foreground hover:text-destructive hover:bg-destructive/10 transition-colors">
      <Trash2 className="w-3.5 h-3.5" />
    </button>
  )
}

export interface ProfileQuestion {
  kind: 'share' | 'delete'
  profile: TunnelInfo
}

/** Asks before an imported profile is shared or deleted, and shows why it failed. */
export function ProfileDialog({ ask: { kind, profile }, onClose }: { ask: ProfileQuestion; onClose: () => void }) {
  const { share, delete: remove } = useTunnelStore()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [page] = useState(newPage)
  const failedToShare = kind === 'share' && !!error

  // It is here already. What was sent to the server goes.
  const onlyHere = () => {
    keepOnlyHere(page, profile.id).catch(e => toast(errorText(e), 'warning', 10_000))
    onClose()
  }

  const run = async () => {
    setBusy(true); setError('')
    try {
      await (kind === 'share' ? share(page, profile.id) : remove(profile.id))
      onClose()
    } catch (e) {
      if (tellHere(e)) setError(errorText(e))
      else onClose()
    } finally { setBusy(false) }
  }

  return (
    <DashboardDialog
      open
      onClose={() => { if (!busy) onClose() }}
      title={kind === 'share' ? t('profile.share') : t('profile.deleteConfirm', { name: profile.name })}
      footer={
        <>
          <Button variant="ghost" size="sm" autoFocus onClick={failedToShare ? onlyHere : onClose} disabled={busy}>
            {failedToShare ? t('profile.onlyHere') : t('common.cancel')}
          </Button>
          <Button variant={kind === 'share' ? 'primary' : 'destructive'} size="sm" onClick={run} disabled={busy}>
            {busy && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            {error ? t('common.tryAgain') : kind === 'share' ? t('profile.share') : t('common.delete')}
          </Button>
        </>
      }
    >
      <div className="space-y-2.5">
        {kind === 'share' ? (
          <>
            <p className="break-words">{t('profile.shareDesc', { name: profile.name })}</p>
            <p>{t('profile.serverCopy')}</p>
            <p>{t('profile.oneAtATime')}</p>
          </>
        ) : (
          <p>{isShared(profile.id) ? t('profile.deleteShared') : t('profile.deleteLocal')}</p>
        )}
        {error && (
          <p className="flex items-start gap-2 text-destructive" role="alert">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" /> <span className="min-w-0 break-words">{error}</span>
          </p>
        )}
      </div>
    </DashboardDialog>
  )
}
