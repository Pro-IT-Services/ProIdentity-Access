import { Button } from './ui/Button'
import { WindowDragStrip } from './ui/WindowDragStrip'
import { useOwnCertificate } from '../lib/ownCertificate'
import { t } from '../i18n'

/** Asks once whether an unknown certificate is the one of the person's server. Over every other window, because the sign-in waits for it. */
export function OwnCertificateDialog() {
  const asks = useOwnCertificate(s => s.asks)
  if (!asks) return null
  return (
    <div className="fixed inset-0 z-[70] flex items-center justify-center p-6 bg-black/55 no-drag" role="alertdialog" aria-modal="true" aria-labelledby="own-certificate">
      <WindowDragStrip />
      <div className="w-full max-w-md rounded-lg border border-border bg-card p-5 space-y-3 shadow-2xl">
        <h2 id="own-certificate" className="text-base font-semibold">{t('cert.title')}</h2>
        {asks.other && <p className="text-sm text-destructive">{t('cert.other')}</p>}
        <p className="text-sm text-muted-foreground">{t('cert.desc', { host: asks.host })}</p>
        <p className="font-mono text-lg text-center tracking-wider py-2 select-text">{asks.code}</p>
        <p className="text-xs text-muted-foreground">{t('cert.where')}</p>
        <p className="font-mono text-xs select-text break-all">sudo /opt/proidentity/bin/proidentity https-code</p>
        <p className="text-xs text-muted-foreground">Docker:</p>
        <p className="font-mono text-xs select-text break-all">sudo docker exec proidentity-server /app/proidentity https-code</p>
        <div className="flex justify-end gap-2 pt-2">
          <Button variant="ghost" size="sm" autoFocus onClick={() => asks.answer(false)}>{t('common.cancel')}</Button>
          <Button size="sm" onClick={() => asks.answer(true)}>{t('cert.same')}</Button>
        </div>
      </div>
    </div>
  )
}
