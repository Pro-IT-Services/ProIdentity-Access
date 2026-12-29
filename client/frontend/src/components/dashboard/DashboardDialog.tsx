import { useEffect } from 'react'
import { cn } from '../../lib/cn'
import { WindowDragStrip } from '../ui/WindowDragStrip'

interface Props {
  open: boolean
  title: string
  onClose: () => void
  children: React.ReactNode
  footer: React.ReactNode
  wide?: boolean | 'table'
}

/** Small centered dialog for the app's questions. Esc / overlay close it. */
export function DashboardDialog({ open, title, onClose, children, footer, wide }: Props) {
  useEffect(() => {
    if (!open) return
    // Before anything else sees the key: Esc must not also close a sheet below.
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') { e.stopPropagation(); onClose() } }
    window.addEventListener('keydown', onKey, true)
    return () => window.removeEventListener('keydown', onKey, true)
  }, [open, onClose])

  if (!open) return null
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-6" role="dialog" aria-modal="true" aria-label={title}>
      <button
        type="button"
        aria-hidden="true"
        tabIndex={-1}
        onClick={onClose}
        className="absolute inset-0 bg-black/55 backdrop-blur-sm cursor-default no-drag animate-fade-in"
      />
      <WindowDragStrip />
      <div className={cn('relative w-full rounded-lg border border-border bg-card shadow-2xl no-drag animate-slide-up', wide === 'table' ? 'max-w-3xl' : wide ? 'max-w-xl' : 'max-w-md')}>
        <div className="px-5 pt-5 pb-4">
          <h2 className="text-base font-semibold leading-tight">{title}</h2>
          <div className="mt-2 text-sm text-muted-foreground">{children}</div>
        </div>
        <div className="px-5 py-3 border-t border-border flex flex-wrap items-center justify-end gap-2">{footer}</div>
      </div>
    </div>
  )
}
