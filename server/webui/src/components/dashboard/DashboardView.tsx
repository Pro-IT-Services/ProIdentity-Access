import { useEffect, useState } from 'react'
import { Lock, MonitorSmartphone } from 'lucide-react'
import type { DashboardPayload, DashboardViewItem } from '../../api/client'
import { DashIcon } from './DashIcon'
import { cn } from '@/lib/utils'

const LAST_KEY = 'dashboard.last'

/** One person's dashboards as the web panel shows them (also the admin preview). */
export function DashboardView({ payload, rememberChoice = true }: { payload: DashboardPayload; rememberChoice?: boolean }) {
  const dashboards = payload.dashboards
  const [selected, setSelected] = useState<string>(() =>
    (rememberChoice && localStorage.getItem(LAST_KEY)) || dashboards[0]?.id || '')
  useEffect(() => {
    if (!dashboards.some(d => d.id === selected)) setSelected(dashboards[0]?.id ?? '')
  }, [payload])
  const current = dashboards.find(d => d.id === selected) ?? dashboards[0]
  if (!current) return null

  const choose = (id: string) => {
    setSelected(id)
    if (rememberChoice) localStorage.setItem(LAST_KEY, id)
  }

  return (
    <div className="space-y-6">
      {dashboards.length > 1 && (
        <div role="tablist" aria-label="Dashboards" className="inline-flex flex-wrap gap-1 rounded-lg bg-secondary p-1">
          {dashboards.map(d => (
            <button key={d.id} role="tab" aria-selected={d.id === current.id} onClick={() => choose(d.id)}
              className={cn('px-3 py-1.5 text-sm rounded-md transition-colors cursor-pointer',
                d.id === current.id ? 'bg-background shadow-sm font-medium' : 'text-muted-foreground hover:text-foreground')}>
              {d.name}
            </button>
          ))}
        </div>
      )}
      {current.description && <p className="text-sm text-muted-foreground">{current.description}</p>}

      <ItemList items={current.items} payload={payload} />
      {current.sections.map(s => (
        <section key={`${s.type}:${s.id}`} className="space-y-3">
          <h2 className="text-xs font-semibold text-muted-foreground uppercase tracking-wider">{s.name}</h2>
          <ItemList items={s.items} payload={payload} />
        </section>
      ))}
      {current.items.length === 0 && current.sections.length === 0 && (
        <p className="text-sm text-muted-foreground">Nothing here yet.</p>
      )}
    </div>
  )
}

/** Items in order: headings start a new group of tiles, notes span the width. */
function ItemList({ items, payload }: { items: DashboardViewItem[]; payload: DashboardPayload }) {
  const blocks: ({ type: 'tiles'; items: DashboardViewItem[] } | { type: 'item'; item: DashboardViewItem })[] = []
  for (const it of items) {
    if (it.kind === 'link' || it.kind === 'launch') {
      const last = blocks[blocks.length - 1]
      if (last?.type === 'tiles') last.items.push(it)
      else blocks.push({ type: 'tiles', items: [it] })
    } else {
      blocks.push({ type: 'item', item: it })
    }
  }
  return (
    <div className="space-y-3">
      {blocks.map((b, i) => b.type === 'tiles' ? (
        <div key={i} className="grid gap-3 grid-cols-1 sm:grid-cols-2 xl:grid-cols-3">
          {b.items.map(it => <Tile key={it.id} item={it} payload={payload} />)}
        </div>
      ) : b.item.kind === 'heading' ? (
        <h3 key={b.item.id} className="text-sm font-semibold pt-2">{b.item.title}</h3>
      ) : (
        <div key={b.item.id} className="text-sm rounded-lg border border-border bg-secondary/40 px-4 py-3">
          {b.item.title && <p className="font-medium">{b.item.title}</p>}
          {b.item.description && <p className="text-muted-foreground whitespace-pre-line">{b.item.description}</p>}
        </div>
      ))}
    </div>
  )
}

function safeHref(url?: string): string | undefined {
  if (!url) return undefined
  try {
    const u = new URL(url)
    return ['http:', 'https:', 'mailto:', 'tel:'].includes(u.protocol) ? url : undefined
  } catch { return undefined }
}

function Tile({ item, payload }: { item: DashboardViewItem; payload: DashboardPayload }) {
  const servers = (item.server_ids ?? []).map(id => payload.servers[id]).filter(Boolean)
  const vpnHint = item.needs_vpn
    ? servers.length ? `Needs a VPN connection to ${servers.join(' or ')}` : 'Needs a VPN connection'
    : undefined
  const body = (
    <>
      <DashIcon kind={item.kind} icon={item.icon} color={item.color} image={item.image_id ? payload.images[item.image_id] : undefined} />
      <span className="min-w-0 flex-1">
        <span className="flex items-start gap-1.5 font-medium text-sm">
          <span className="line-clamp-2 break-words">{item.title}</span>
          {item.needs_vpn && <Lock className="w-3.5 h-3.5 text-muted-foreground shrink-0" aria-label={vpnHint} />}
        </span>
        {item.description && <span className="block text-xs text-muted-foreground line-clamp-2">{item.description}</span>}
        {item.kind === 'launch' && (
          <span className="flex items-center gap-1 text-[11px] text-muted-foreground mt-0.5">
            <MonitorSmartphone className="w-3 h-3" /> Opens in the desktop app
          </span>
        )}
      </span>
    </>
  )
  const cls = 'flex items-start gap-3 rounded-xl border border-border bg-card p-3 min-h-[64px] text-left transition-colors duration-150'
  const href = item.kind === 'link' ? safeHref(item.url) : undefined
  if (!href) {
    return <div className={cn(cls, 'opacity-80')} title={item.kind === 'launch' ? item.url : vpnHint}>{body}</div>
  }
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" title={vpnHint ?? item.url}
      className={cn(cls, 'cursor-pointer hover:bg-secondary/60 hover:border-primary/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring')}>
      {body}
    </a>
  )
}
