import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Lock, LockOpen, RefreshCw, X, CloudOff } from 'lucide-react'
import { useDashboardStore } from '../../stores/useDashboardStore'
import { useManagedStore } from '../../stores/useManagedStore'
import { useLocalNetworkStore, isLocalServer, isConfirmedLocal } from '../../stores/useLocalNetworkStore'
import { dashboardOpen } from '../../wailsbridge'
import { Button } from '../ui/Button'
import { toast } from '../ui/Toast'
import { DashboardDialog } from './DashboardDialog'
import { tileColor, tileIcon } from './tileIcons'
import { cn } from '../../lib/cn'
import { t } from '../../i18n'
import type { DashboardItem, ServerInfo } from '../../types'

interface Props {
  /** The app's managed connect flow (2FA prompts included). */
  onConnectManaged: (srv: ServerInfo) => Promise<void>
  onClose: () => void
}

// maybeLocal: this looks like the office network but the server didn't confirm
// it, so the person may open the tile without the VPN.
type Ask =
  | { kind: 'connect'; item: DashboardItem; options: ServerInfo[]; chosen: string; maybeLocal: boolean }
  | { kind: 'noServer'; item: DashboardItem; maybeLocal: boolean }
  | { kind: 'confirm'; item: DashboardItem; target: string; host: string }

// How long a tile waits for its VPN connection (2FA included) before giving up.
const PENDING_OPEN_MS = 120_000

/** Only pictures as data URLs (PNG/JPEG/...), never anything else, go into <img>. */
function imageSrc(images: Record<string, string>, id?: string): string | null {
  if (!id) return null
  const src = images[id]
  return src && /^data:image\/(png|jpeg|jpg|gif|webp);base64,/i.test(src) ? src : null
}

export function DashboardView({ onConnectManaged, onClose }: Props) {
  const { dashboards, images, servers: serverNames, stale, loading, selectedId, select, refresh } = useDashboardStore()
  const username = useManagedStore(s => s.settings.username)
  const managedServers = useManagedStore(s => s.servers)

  const current = dashboards.find(d => d.id === selectedId) ?? dashboards[0]
  const [ask, setAsk] = useState<Ask | null>(null)
  const [busyId, setBusyId] = useState<string | null>(null)
  const pending = useRef<{ item: DashboardItem; serverIds: string[]; until: number } | null>(null)

  const isConnected = useCallback(
    (id: string) => managedServers.some(s => s.server.id === id && s.connected),
    [managedServers],
  )

  // How a needs-VPN tile is reachable right now: over a connected VPN (blue),
  // directly on the office network of one of its servers, confirmed by that
  // server (green), or not yet: opening it asks first.
  const localServers = useLocalNetworkStore(s => s.servers)
  const accessOf = useCallback((item: DashboardItem): Access => {
    if (!item.needs_vpn) return null
    const ids = item.server_ids ?? []
    if (ids.some(isConnected)) return 'vpn'
    if (ids.some(id => isConfirmedLocal(localServers, id))) return 'local'
    return null
  }, [isConnected, localServers])

  const open = useCallback(async (item: DashboardItem, confirmed: boolean) => {
    setBusyId(item.id)
    try {
      const r = await dashboardOpen(item.id, confirmed)
      if (r.needs_confirm) setAsk({ kind: 'confirm', item, target: r.target ?? item.url ?? '', host: r.host ?? '' })
    } catch (e: any) {
      console.warn('dashboard open failed', e)
      toast(t('dash.openFailed', { title: item.title }), 'warning', 6000)
    } finally {
      setBusyId(null)
    }
  }, [])

  const activate = useCallback(async (item: DashboardItem) => {
    pending.current = null
    if (item.needs_vpn) {
      const ids = item.server_ids ?? []
      if (!ids.some(isConnected)) {
        // On the network of one of its servers the VPN isn't needed: open it
        // directly when the server confirmed that, else ask. The verdict is
        // made fresh first (the tile shows busy).
        setBusyId(item.id)
        const local = await useLocalNetworkStore.getState().ensureFresh()
        setBusyId(null)
        if (ids.some(id => isConfirmedLocal(local, id))) {
          void open(item, false)
          return
        }
        const maybeLocal = ids.some(id => isLocalServer(local, id))
        const options = ids
          .map(id => managedServers.find(s => s.server.id === id)?.server)
          .filter((s): s is ServerInfo => !!s)
        if (!options.length) setAsk({ kind: 'noServer', item, maybeLocal })
        else setAsk({ kind: 'connect', item, options, chosen: options[0].id, maybeLocal })
        return
      }
    }
    void open(item, false)
  }, [isConnected, managedServers, open])

  // A tile waiting for its VPN opens as soon as one of its servers is connected.
  useEffect(() => {
    const p = pending.current
    if (!p) return
    if (Date.now() > p.until) { pending.current = null; return }
    if (p.serverIds.some(isConnected)) {
      pending.current = null
      void open(p.item, false)
    }
  }, [managedServers, isConnected, open])

  const connectThenOpen = async (item: DashboardItem, srv: ServerInfo) => {
    setAsk(null)
    pending.current = { item, serverIds: [srv.id], until: Date.now() + PENDING_OPEN_MS }
    try {
      await onConnectManaged(srv)
    } catch {
      /* the connect flow reports its own errors */
    }
  }

  const openWithoutVpn = (item: DashboardItem) => (
    <Button variant="ghost" size="sm" onClick={() => { setAsk(null); void open(item, false) }}>
      {t('dash.openWithoutVpn')}
    </Button>
  )

  const sections = current?.sections ?? []
  const items = current?.items ?? []
  const isEmpty = !items.length && !sections.some(s => (s.items ?? []).length)

  const serverName = (srv: ServerInfo) => serverNames[srv.id] || srv.name

  return (
    <div className="relative flex-1 min-w-0 flex flex-col">
      {/* Header: switcher, offline note, refresh, close */}
      <div className="flex items-center gap-3 px-6 pt-4 pb-3 border-b border-border">
        {dashboards.length > 1 ? (
          <div role="tablist" aria-label={t('dash.switcher')} className="flex items-center gap-1 p-0.5 rounded-md bg-secondary/60 min-w-0 overflow-x-auto">
            {dashboards.map(d => (
              <button
                key={d.id}
                role="tab"
                aria-selected={d.id === current?.id}
                onClick={() => select(d.id)}
                className={cn(
                  'h-7 px-3 rounded text-[13px] font-medium whitespace-nowrap transition-colors cursor-pointer',
                  d.id === current?.id ? 'bg-primary/15 text-primary' : 'text-muted-foreground hover:text-foreground',
                )}
              >
                {d.name}
              </button>
            ))}
          </div>
        ) : (
          <h1 className="text-base font-semibold truncate">{current?.name ?? t('dash.title')}</h1>
        )}

        <div className="ml-auto flex items-center gap-1.5 shrink-0">
          {stale && (
            <span className="inline-flex items-center gap-1.5 text-[11px] text-warning mr-1" title={t('dash.staleHint')}>
              <CloudOff className="w-3.5 h-3.5" /> {t('dash.stale')}
            </span>
          )}
          <button
            onClick={() => void refresh(username)}
            aria-label={t('dash.refresh')}
            title={t('dash.refresh')}
            className="inline-flex items-center justify-center w-8 h-8 rounded-md text-muted-foreground hover:text-foreground hover:bg-secondary transition-colors cursor-pointer"
          >
            <RefreshCw className={cn('w-4 h-4', loading && 'animate-spin')} />
          </button>
          <button
            onClick={onClose}
            aria-label={t('dash.close')}
            title={t('dash.close')}
            className="inline-flex items-center justify-center w-8 h-8 rounded-md text-muted-foreground hover:text-foreground hover:bg-secondary transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      </div>

      <div className="flex-1 overflow-y-auto px-6 py-5">
        {current?.description && (
          <p className="text-xs text-muted-foreground mb-4 -mt-1">{current.description}</p>
        )}

        {isEmpty ? (
          <p className="text-sm text-muted-foreground py-12 text-center">{t('dash.empty')}</p>
        ) : (
          <>
            <ItemGrid items={items} images={images} busyId={busyId} accessOf={accessOf} onActivate={activate} />
            {sections.map(sec => (sec.items ?? []).length > 0 && (
              <section key={`${sec.type}:${sec.id}`} className="mt-7" aria-label={sec.name}>
                <h2 className="text-[10px] uppercase tracking-[0.18em] font-semibold text-muted-foreground mb-2.5">{sec.name}</h2>
                <ItemGrid items={sec.items ?? []} images={images} busyId={busyId} accessOf={accessOf} onActivate={activate} />
              </section>
            ))}
          </>
        )}
      </div>

      {/* Needs VPN: connect first */}
      <DashboardDialog
        open={ask?.kind === 'connect'}
        onClose={() => setAsk(null)}
        title={ask?.kind === 'connect' && ask.options.length === 1
          ? t('dash.connectFirstTitle', { name: serverName(ask.options[0]) })
          : t('dash.connectPickTitle')}
        footer={ask?.kind === 'connect' && (
          <>
            <Button variant="ghost" size="sm" onClick={() => setAsk(null)}>{t('common.cancel')}</Button>
            {ask.maybeLocal && openWithoutVpn(ask.item)}
            <Button
              size="sm"
              onClick={() => {
                const srv = ask.options.find(o => o.id === ask.chosen) ?? ask.options[0]
                void connectThenOpen(ask.item, srv)
              }}
            >
              {t('dash.connectAndOpen')}
            </Button>
          </>
        )}
      >
        {ask?.kind === 'connect' && (
          <>
            <p>{t(ask.maybeLocal ? 'dash.maybeLocal' : 'dash.connectFirstDesc', { title: ask.item.title })}</p>
            {ask.options.length > 1 && (
              <div role="radiogroup" className="mt-3 space-y-1.5">
                {ask.options.map(o => (
                  <label
                    key={o.id}
                    className={cn(
                      'flex items-center gap-2.5 rounded-md border px-3 py-2 cursor-pointer text-foreground',
                      o.id === ask.chosen ? 'border-primary/50 bg-primary/5' : 'border-border hover:bg-secondary/50',
                    )}
                  >
                    <input
                      type="radio"
                      name="dash-server"
                      checked={o.id === ask.chosen}
                      onChange={() => setAsk({ ...ask, chosen: o.id })}
                      className="accent-[hsl(var(--primary))]"
                    />
                    <span className="text-sm">{serverName(o)}</span>
                  </label>
                ))}
              </div>
            )}
          </>
        )}
      </DashboardDialog>

      {/* Needs VPN, but no server for it */}
      <DashboardDialog
        open={ask?.kind === 'noServer'}
        onClose={() => setAsk(null)}
        title={t('dash.noServerTitle')}
        footer={ask?.kind === 'noServer' && (
          <>
            {ask.maybeLocal && openWithoutVpn(ask.item)}
            <Button size="sm" onClick={() => setAsk(null)}>{t('common.close')}</Button>
          </>
        )}
      >
        {ask?.kind === 'noServer' && <p>{t(ask.maybeLocal ? 'dash.maybeLocal' : 'dash.noServerDesc', { title: ask.item.title })}</p>}
      </DashboardDialog>

      {/* Launcher: confirm the exact target once */}
      <DashboardDialog
        open={ask?.kind === 'confirm'}
        onClose={() => setAsk(null)}
        title={t('dash.confirmTitle', { title: ask?.kind === 'confirm' ? ask.item.title : '' })}
        footer={ask?.kind === 'confirm' && (
          <>
            <Button variant="ghost" size="sm" onClick={() => setAsk(null)}>{t('common.cancel')}</Button>
            <Button size="sm" onClick={() => { const it = ask.item; setAsk(null); void open(it, true) }}>
              {t('dash.open')}
            </Button>
          </>
        )}
      >
        {ask?.kind === 'confirm' && (
          <>
            {ask.host && (
              <div className="mb-3">
                <p>{t('dash.confirmHost')}</p>
                <p className="mt-0.5 text-lg font-semibold leading-snug text-foreground break-all select-text">{ask.host}</p>
              </div>
            )}
            <p>{t('dash.confirmDesc')}</p>
            <p className="mt-2 px-3 py-2 rounded-md bg-secondary/70 border border-border font-mono text-xs text-foreground break-all select-text">
              {ask.target}
            </p>
            <p className="mt-3 text-xs">{t('dash.confirmNote')}</p>
          </>
        )}
      </DashboardDialog>
    </div>
  )
}

type Access = 'vpn' | 'local' | null

function ItemGrid({
  items, images, busyId, accessOf, onActivate,
}: { items: DashboardItem[]; images: Record<string, string>; busyId: string | null; accessOf: (it: DashboardItem) => Access; onActivate: (it: DashboardItem) => void | Promise<void> }) {
  return (
    <div className="grid gap-2.5 grid-cols-[repeat(auto-fill,minmax(190px,1fr))]">
      {items.map(it => {
        if (it.kind === 'heading') {
          return (
            <h3 key={it.id} className="col-span-full mt-4 first:mt-0 text-sm font-semibold text-foreground">
              {it.title}
            </h3>
          )
        }
        if (it.kind === 'text') {
          return (
            <div key={it.id} className="col-span-full rounded-lg border border-border bg-secondary/30 px-4 py-3">
              {it.title && <p className="text-sm font-semibold">{it.title}</p>}
              {it.description && <p className="text-[13px] text-muted-foreground whitespace-pre-line">{it.description}</p>}
            </div>
          )
        }
        if (it.kind !== 'link' && it.kind !== 'launch') return null // unknown kinds from newer servers
        return <Tile key={it.id} item={it} images={images} busy={busyId === it.id} access={accessOf(it)} onActivate={onActivate} />
      })}
    </div>
  )
}

function Tile({
  item, images, busy, access, onActivate,
}: { item: DashboardItem; images: Record<string, string>; busy: boolean; access: Access; onActivate: (it: DashboardItem) => void | Promise<void> }) {
  const src = imageSrc(images, item.image_id)
  const Icon = useMemo(() => tileIcon(item.icon, item.kind), [item.icon, item.kind])
  const color = tileColor(item.color)
  return (
    <button
      type="button"
      onClick={() => void onActivate(item)}
      disabled={busy}
      title={item.url}
      className={cn(
        'group relative flex items-start gap-3 min-h-[64px] rounded-lg border border-border bg-card px-3 py-3 text-left',
        'transition-colors hover:border-primary/40 hover:bg-secondary/40 cursor-pointer disabled:cursor-wait disabled:opacity-70',
        'focus:outline-none focus-visible:ring-2 focus-visible:ring-ring',
      )}
    >
      <span
        className={cn('w-10 h-10 shrink-0 rounded-md flex items-center justify-center overflow-hidden',
          // Uploaded logos sit on a light plate, so dark logos show in the dark theme too.
          src ? 'bg-white/90 border border-border' : !color && 'bg-primary/10 text-primary')}
        style={!src && color ? { backgroundColor: `${color}26`, color } : undefined}
      >
        {src
          ? <img src={src} alt="" className="w-full h-full object-contain" draggable={false} />
          : <Icon className="w-5 h-5" />}
      </span>
      <span className="min-w-0 flex-1">
        <span className="block text-sm font-medium leading-snug truncate pr-4">{item.title}</span>
        {item.description && (
          <span className="block text-xs text-muted-foreground leading-snug mt-0.5 line-clamp-2">{item.description}</span>
        )}
      </span>
      {item.needs_vpn && (() => {
        const label = access === 'vpn' ? t('dash.reachVpn') : access === 'local' ? t('dash.reachLocal') : t('dash.needsVpn')
        return (
          <span
            className={cn('absolute top-2 right-2',
              access === 'vpn' ? 'text-blue-500' : access === 'local' ? 'text-emerald-500' : 'text-muted-foreground')}
            title={label}
            aria-label={label}
          >
            {access ? <LockOpen className="w-3 h-3" /> : <Lock className="w-3 h-3" />}
          </span>
        )
      })()}
    </button>
  )
}
