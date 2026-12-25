import { useEffect, useState, useRef } from 'react'
import { Upload, FileText, AlertCircle, Loader2, X } from 'lucide-react'
import { useTunnelStore } from '../stores/useTunnelStore'
import { useManagedStore } from '../stores/useManagedStore'
import { Sheet } from './ui/Sheet'
import { Button } from './ui/Button'
import { Input } from './ui/Input'
import { cn } from '../lib/cn'
import { toast } from './ui/Toast'
import { errorText } from '../lib/errorText'
import { afterFailedImport, canStoreForAll, choiceLost, importErrorText, importsAllowed, newPage, tellHere } from '../lib/sharedProfiles'
import { keepOnlyHere } from '../wailsbridge'
import { t, tNode } from '../i18n'

export function ImportSheet({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { import: importTunnel } = useTunnelStore()
  const { settings, loadSettings } = useManagedStore()
  const [name, setName] = useState('')
  const [content, setContent] = useState('')
  const [dragging, setDragging] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [forAll, setForAll] = useState(true)
  const [asked, setAsked] = useState(false)
  // The last import failed with this.
  const [failed, setFailed] = useState<{ e: unknown; forAll: boolean } | null>(null)
  const page = useRef(newPage())
  const fileRef = useRef<HTMLInputElement>(null)
  const errorRef = useRef<HTMLDivElement>(null)
  const choice = canStoreForAll(settings)
  const lost = !loading && choiceLost(asked, forAll, settings)
  const next = failed && (failed.forAll || lost) ? afterFailedImport(failed.e, settings) : null
  const problem = error || (lost ? t('app.sessionExpired') : '')

  useEffect(() => { if (choice && content) setAsked(true) }, [choice, content])

  // In a small window the error would be below the edge of the sheet.
  useEffect(() => { if (problem) errorRef.current?.scrollIntoView({ block: 'nearest' }) }, [problem])

  const clearError = () => { setError(''); setFailed(null) }
  const reset = () => { setName(''); setContent(''); clearError(); setForAll(true); setAsked(false); setLoading(false); setDragging(false); page.current = newPage() }

  const edit = (text: string) => { setContent(text); clearError() }

  const handleFile = (file: File) => {
    const defaultName = file.name.replace(/\.conf$/i, '')
    if (!name) setName(defaultName)
    file.text().then(edit)
  }

  const submit = async (toAll: boolean) => {
    if (!content.trim()) { setError(t('import.errNoConfig')); return }
    setLoading(true); clearError()
    try {
      const id = await importTunnel(page.current, name.trim(), content.trim(), toAll)
      if (!toAll) await keepOnlyHere(page.current, id).catch(e => toast(errorText(e), 'warning', 10_000))
      reset()
      onClose()
    } catch (e: any) {
      if (toAll) await loadSettings() // the server may have turned imports off, or ended the sign-in
      setFailed({ e, forAll: toAll })
      setError(tellHere(e) ? importErrorText(e) : t('app.sessionExpired'))
    } finally { setLoading(false) }
  }

  return (
    <Sheet
      open={open}
      onClose={() => { if (!loading) { reset(); onClose() } }}
      title={t('import.title')}
      description={content ? undefined : t('import.desc')}
      footer={
        <>
          <Button variant="ghost" onClick={() => { reset(); onClose() }} disabled={loading}>{t('common.cancel')}</Button>
          <Button onClick={() => submit(choice && forAll)} disabled={loading || !content.trim() || lost || next?.tryAgain === false}>
            {loading && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            {loading ? t('common.importing') : next?.tryAgain ? t('common.tryAgain') : t('common.import')}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <div className="space-y-1.5">
          <label className="block text-xs text-muted-foreground">
            {t('import.tunnelName')} <span className="text-muted-foreground/70">{t('import.tunnelNameHint')}</span>
          </label>
          <Input value={name} onChange={e => setName(e.target.value)} placeholder={t('import.namePlaceholder')} disabled={loading} />
        </div>

        <div className="space-y-1.5">
          <label className="block text-xs text-muted-foreground">{t('import.config')}</label>
          <div
            onDragOver={e => { e.preventDefault(); setDragging(true) }}
            onDragLeave={() => setDragging(false)}
            onDrop={e => { e.preventDefault(); setDragging(false); const f = e.dataTransfer.files[0]; if (f) handleFile(f) }}
            onClick={() => !content && !loading && fileRef.current?.click()}
            className={`relative rounded-lg border-2 border-dashed transition-colors ${
              dragging ? 'border-primary bg-primary/5'
              : content ? 'border-border cursor-default'
              : 'border-border hover:border-primary/40 cursor-pointer'
            }`}
          >
            {content ? (
              <div className="relative">
                <textarea
                  value={content}
                  onChange={e => edit(e.target.value)}
                  spellCheck={false}
                  disabled={loading}
                  className={cn(
                    'w-full px-3 py-2.5 bg-transparent text-xs font-mono text-foreground/85 resize-none focus:outline-none selectable disabled:opacity-50',
                    // Room for the choice below: both places are in sight, also in the smallest
                    // window (580 high, on Windows about 40 of it for the title bar).
                    choice ? 'h-24 [@media(max-height:600px)]:h-10' : 'h-56',
                  )}
                />
                {!loading && (
                  <button
                    onClick={e => { e.stopPropagation(); edit('') }}
                    aria-label={t('import.clear')}
                    title={t('import.clear')}
                    className="absolute top-2 right-2 p-1 rounded text-muted-foreground hover:text-foreground hover:bg-secondary transition-colors cursor-pointer"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            ) : (
              <div className="flex flex-col items-center gap-3 py-12">
                <div className="w-10 h-10 rounded-md bg-secondary border border-border flex items-center justify-center">
                  <Upload className="w-5 h-5 text-muted-foreground" />
                </div>
                <div className="text-center">
                  <p className="text-sm text-foreground">{tNode('import.drop', { file: <span key="f" className="font-mono">.conf</span> })}</p>
                  <p className="text-xs text-muted-foreground mt-0.5">{t('import.browse')}</p>
                </div>
              </div>
            )}
          </div>
        </div>

        {!content && !loading && (
          <button
            onClick={() => navigator.clipboard.readText().then(text => {
              if (text.includes('[Interface]')) edit(text)
              else setError(t('import.clipboardNoConfig'))
            }).catch(() => setError(t('import.clipboardError')))}
            className="inline-flex items-center gap-2 text-xs text-muted-foreground hover:text-foreground transition-colors cursor-pointer"
          >
            <FileText className="w-3.5 h-3.5" /> {t('import.paste')}
          </button>
        )}

        {choice && content && (
          <fieldset className="space-y-1.5" disabled={loading}>
            <legend className="text-xs text-muted-foreground mb-1.5">{t('import.where')}</legend>
            <Place label={t('profile.onAll')} checked={forAll} onChange={() => { setForAll(true); clearError() }}>
              <span className="block">{t('profile.serverCopy')}</span>
              <span className="block">{t('profile.oneAtATime')}</span>
            </Place>
            <Place label={t('profile.onlyHere')} checked={!forAll} onChange={() => { setForAll(false); clearError() }}>
              {t('import.staysHere')}
            </Place>
          </fieldset>
        )}

        {problem && (
          <div ref={errorRef} role="alert" className="flex items-start gap-2 px-3 py-2.5 bg-destructive/10 border border-destructive/30 rounded-md">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-destructive" />
            <div className="min-w-0 space-y-2">
              <p className="text-sm text-destructive break-words">{problem}</p>
              {(next ? next.onlyHere : lost && importsAllowed(settings)) && (
                <Button variant="outline" size="sm" onClick={() => submit(false)}>{t('profile.onlyHere')}</Button>
              )}
            </div>
          </div>
        )}

        <input
          ref={fileRef}
          type="file"
          accept=".conf"
          className="hidden"
          onChange={e => { const f = e.target.files?.[0]; if (f) handleFile(f); e.target.value = '' }}
        />
      </div>
    </Sheet>
  )
}

/** One place a profile can be kept in, with what that means while it is chosen. */
function Place({ label, checked, onChange, children }: {
  label: string
  checked: boolean
  onChange: () => void
  children: React.ReactNode
}) {
  return (
    <label className={cn(
      'flex items-start gap-2.5 px-3 py-2 rounded-md border transition-colors cursor-pointer',
      checked ? 'border-primary/50 bg-primary/5' : 'border-border hover:border-primary/40',
    )}>
      <input type="radio" name="import-place" checked={checked} onChange={onChange} className="mt-0.5 accent-primary" />
      <span className="min-w-0">
        <span className="block text-sm">{label}</span>
        {checked && <span className="block mt-1 space-y-1 text-xs text-muted-foreground">{children}</span>}
      </span>
    </label>
  )
}
