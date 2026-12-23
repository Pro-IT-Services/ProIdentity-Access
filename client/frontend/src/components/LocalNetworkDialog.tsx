import { Loader2 } from 'lucide-react'
import { DashboardDialog } from './dashboard/DashboardDialog'
import { Button } from './ui/Button'
import { useLocalNetworkStore } from '../stores/useLocalNetworkStore'
import { t } from '../i18n'

interface Props {
  /** The server being connected to while on its own network; null = closed. */
  serverName: string | null
  onCancel: () => void
  onConnectAnyway: () => void
}

/** Connect on a server whose network the device is on: Cancel (default) or Connect anyway. */
export function LocalNetworkDialog({ serverName, onCancel, onConnectAnyway }: Props) {
  return (
    <DashboardDialog
      open={serverName !== null}
      onClose={onCancel}
      title={t('localnet.title', { name: serverName ?? '' })}
      footer={
        <>
          <Button variant="ghost" size="sm" onClick={onConnectAnyway}>{t('localnet.connectAnyway')}</Button>
          <Button size="sm" autoFocus onClick={onCancel}>{t('common.cancel')}</Button>
        </>
      }
    >
      <p>{t('localnet.desc', { name: serverName ?? '' })}</p>
    </DashboardDialog>
  )
}

/** The short busy state while the network is checked before acting. */
export function LocalNetworkChecking() {
  const checking = useLocalNetworkStore(s => s.checking)
  if (!checking) return null
  return (
    <div
      role="status"
      className="fixed bottom-5 left-1/2 -translate-x-1/2 z-40 inline-flex items-center gap-2 rounded-full border border-border bg-card/95 px-3.5 py-1.5 text-xs text-muted-foreground shadow-lg animate-fade-in"
    >
      <Loader2 className="w-3.5 h-3.5 animate-spin" />
      {t('localnet.checking')}
    </div>
  )
}
