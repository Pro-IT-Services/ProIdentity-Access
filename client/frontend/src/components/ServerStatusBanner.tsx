import { useState } from 'react'
import { CloudOff, RefreshCw } from 'lucide-react'
import { useServerStatusStore } from '../stores/useServerStatusStore'
import { managedCheckServerNow } from '../wailsbridge'
import { Button } from './ui/Button'
import { cn } from '../lib/cn'
import { t } from '../i18n'

/**
 * Says so when the management server can't be reached, so an outage doesn't
 * look like a frozen app or a list that lost its connections. Renders nothing
 * while the server answers.
 */
export function ServerStatusBanner({ compact = false, className }: { compact?: boolean; className?: string }) {
  const status = useServerStatusStore(s => s.status)
  const [checking, setChecking] = useState(false)
  if (status.reachable) return null

  const retry = async () => {
    setChecking(true)
    await managedCheckServerNow().catch(() => {})
    // The answer arrives as an event; this only keeps the button from flickering.
    setTimeout(() => setChecking(false), 2000)
  }

  const title = status.http_status
    ? t('server.problemTitle', { host: status.host, status: status.http_status })
    : t('server.unreachableTitle', { host: status.host })
  const since = new Date(status.down_since * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })

  return (
    <div role="status" className={cn('flex items-start gap-2.5 border border-warning/30 bg-warning/10 text-warning', compact ? 'rounded-lg px-3 py-2' : 'rounded-lg px-3.5 py-2.5', className)}>
      <CloudOff className="w-4 h-4 shrink-0 mt-0.5" />
      <div className="min-w-0 flex-1">
        <p className="text-xs font-semibold break-words">{title}</p>
        {!compact && (
          <p className="text-[11px] text-foreground/80 mt-0.5">
            {!status.http_status && `${t('server.checkInternet')} `}{t('server.body')}
          </p>
        )}
        <p className="text-[11px] text-foreground/60 mt-0.5">{t('server.downSince', { time: since })}</p>
      </div>
      {!compact && (
        <Button variant="secondary" size="sm" onClick={retry} disabled={checking} className="shrink-0">
          <RefreshCw className={cn('w-3.5 h-3.5', checking && 'animate-spin')} /> {t('server.retry')}
        </Button>
      )}
    </div>
  )
}
