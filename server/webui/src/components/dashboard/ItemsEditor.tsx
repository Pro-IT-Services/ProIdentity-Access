import { useEffect, useRef, useState } from 'react'
import { Plus, Pencil, Trash2, ArrowUp, ArrowDown, ImagePlus, X, Lock, Heading, StickyNote, Link as LinkIcon, MonitorPlay } from 'lucide-react'
import { api, type DashboardItem, type DashboardItemInput, type DashboardItemKind, type DashboardOwnerType } from '../../api/client'
import { DashIcon, DASH_COLORS } from './DashIcon'
import { useAdminConfirm } from '@/components/AdminConfirm'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription, DialogFooter } from '@/components/ui/dialog'
import { cn } from '@/lib/utils'

type Options = Awaited<ReturnType<typeof api.dashboardOptions>>

const KINDS: { kind: DashboardItemKind; label: string; hint: string; icon: React.ElementType }[] = [
  { kind: 'link', label: 'Link', hint: 'Opens a web address, email or phone number', icon: LinkIcon },
  { kind: 'launch', label: 'App launcher', hint: 'Desktop app: opens a share, a program or an app link', icon: MonitorPlay },
  { kind: 'heading', label: 'Heading', hint: 'Starts a new group of tiles', icon: Heading },
  { kind: 'text', label: 'Note', hint: 'A short text', icon: StickyNote },
]

/** Tiles, headings and notes of a dashboard, resource or bundle. */
export function ItemsEditor({ ownerType, ownerId }: { ownerType: DashboardOwnerType; ownerId: string }) {
  const [items, setItems] = useState<DashboardItem[]>([])
  const [images, setImages] = useState<Record<string, string>>({})
  const [options, setOptions] = useState<Options | null>(null)
  const [editing, setEditing] = useState<DashboardItem | 'new' | null>(null)
  const [error, setError] = useState('')

  const load = () => api.dashboardItems(ownerType, ownerId)
    .then(r => { setItems(r.items ?? []); setImages(r.images ?? {}) })
    .catch(e => setError(e.message))
  useEffect(() => { load() }, [ownerType, ownerId])
  useEffect(() => { api.dashboardOptions().then(setOptions).catch(() => {}) }, [])

  const move = async (i: number, d: -1 | 1) => {
    const next = [...items]
    const [it] = next.splice(i, 1)
    next.splice(i + d, 0, it)
    setItems(next)
    try { await api.reorderDashboardItems(ownerType, ownerId, next.map(x => x.id)) } catch (e: any) { setError(e.message); load() }
  }
  const remove = async (it: DashboardItem) => {
    try { await api.deleteDashboardItem(it.id); load() } catch (e: any) { setError(e.message) }
  }

  return (
    <div className="space-y-2">
      {error && <Alert variant="destructive"><AlertDescription>{error}</AlertDescription></Alert>}
      {items.length === 0 && <p className="text-sm text-muted-foreground">No tiles yet.</p>}
      <ul className="space-y-1.5">
        {items.map((it, i) => (
          <li key={it.id} className="flex items-center gap-3 rounded-lg border border-border px-3 py-2">
            {it.kind === 'heading' ? <Heading className="w-4 h-4 text-muted-foreground" />
              : it.kind === 'text' ? <StickyNote className="w-4 h-4 text-muted-foreground" />
              : <DashIcon size="sm" kind={it.kind} icon={it.icon} color={it.color} image={it.image_id ? images[it.image_id] : undefined} />}
            <div className="min-w-0 flex-1">
              <p className={cn('text-sm truncate', it.kind === 'heading' && 'font-semibold')}>
                {it.title || it.description}
                {it.needs_vpn && <Lock className="inline w-3 h-3 ml-1.5 text-muted-foreground" aria-label="Needs VPN" />}
              </p>
              {(it.kind === 'link' || it.kind === 'launch') && <p className="text-[11px] text-muted-foreground font-mono truncate">{it.url}</p>}
            </div>
            <div className="flex items-center">
              <Button variant="ghost" size="sm" aria-label="Move up" disabled={i === 0} onClick={() => move(i, -1)}><ArrowUp className="w-4 h-4" /></Button>
              <Button variant="ghost" size="sm" aria-label="Move down" disabled={i === items.length - 1} onClick={() => move(i, 1)}><ArrowDown className="w-4 h-4" /></Button>
              <Button variant="ghost" size="sm" aria-label="Edit" onClick={() => setEditing(it)}><Pencil className="w-4 h-4" /></Button>
              <Button variant="ghost" size="sm" aria-label="Delete" onClick={() => remove(it)}><Trash2 className="w-4 h-4" /></Button>
            </div>
          </li>
        ))}
      </ul>
      <Button size="sm" variant="outline" onClick={() => setEditing('new')}><Plus className="w-4 h-4" /> Add tile</Button>
      {editing && options && (
        <ItemDialog ownerType={ownerType} ownerId={ownerId} options={options}
          item={editing === 'new' ? null : editing} image={editing !== 'new' && editing.image_id ? images[editing.image_id] : undefined}
          onClose={() => setEditing(null)} onSaved={() => { setEditing(null); load() }} />
      )}
    </div>
  )
}

/** Draws an uploaded picture (also SVG) at most 256 px wide or high, as PNG. */
async function toPng(file: File): Promise<string> {
  const url = URL.createObjectURL(file)
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const i = new Image()
      i.onload = () => resolve(i)
      i.onerror = () => reject(new Error('This file is not an image the browser can read.'))
      i.src = url
    })
    const w = img.naturalWidth || 256, h = img.naturalHeight || 256
    const scale = Math.min(1, 256 / Math.max(w, h))
    const canvas = document.createElement('canvas')
    canvas.width = Math.max(1, Math.round(w * scale))
    canvas.height = Math.max(1, Math.round(h * scale))
    canvas.getContext('2d')!.drawImage(img, 0, 0, canvas.width, canvas.height)
    return canvas.toDataURL('image/png')
  } finally { URL.revokeObjectURL(url) }
}

function ItemDialog({ ownerType, ownerId, options, item, image, onClose, onSaved }: {
  ownerType: DashboardOwnerType
  ownerId: string
  options: Options
  item: DashboardItem | null
  image?: string
  onClose: () => void
  onSaved: () => void
}) {
  const [form, setForm] = useState<DashboardItemInput>(() => item ? { ...item } : {
    owner_type: ownerType, owner_id: ownerId, kind: 'link', title: '', description: null, url: '',
    icon: '', image_id: null, color: '', needs_vpn: ownerType !== 'dashboard', server_id: null,
  })
  const [preview, setPreview] = useState(image)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const fileRef = useRef<HTMLInputElement>(null)
  const set = (p: Partial<DashboardItemInput>) => setForm(f => ({ ...f, ...p }))
  const tile = form.kind === 'link' || form.kind === 'launch'
  const { confirm, confirmDialog } = useAdminConfirm()
  // What a launcher opens is decided by a full admin, who confirms it.
  const newTarget = form.kind === 'launch' && (item?.kind !== 'launch' || form.url.trim() !== item.url)
  const targetLocked = form.kind === 'launch' && !options.may_add_launchers
  const launchLocked = !options.may_edit_launchers && (form.kind === 'launch' || item?.kind === 'launch')

  const upload = async (file: File) => {
    setError('')
    try {
      const r = await api.uploadDashboardImage(await toPng(file))
      set({ image_id: r.id }); setPreview(r.data_url)
    } catch (e: any) { setError(e.message) }
  }

  const save = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true); setError('')
    try {
      const proof = newTarget ? await confirm('launcher', `This tile opens ${form.url.trim()} on people's computers.`) : {}
      if (!proof) return
      if (item) await api.updateDashboardItem(item.id, form, proof)
      else await api.createDashboardItem(form, proof)
      onSaved()
    } catch (e: any) { setError(e.message) }
    finally { setBusy(false) }
  }

  return (
    <Dialog open onOpenChange={v => { if (!v) onClose() }}>
      <DialogContent className="max-w-lg max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{item ? 'Edit tile' : 'Add tile'}</DialogTitle>
          <DialogDescription>
            {ownerType === 'dashboard' ? 'Shown on this dashboard.' : `Shown to everyone who reaches this ${ownerType}, on their dashboard.`}
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={save} className="space-y-4">
          <div className="grid grid-cols-2 gap-2" role="radiogroup" aria-label="Kind">
            {KINDS.filter(k => k.kind !== 'launch' || options.may_add_launchers || item?.kind === 'launch').map(k => (
              <button type="button" key={k.kind} role="radio" aria-checked={form.kind === k.kind} onClick={() => set({ kind: k.kind })}
                disabled={!!item && launchLocked}
                className={cn('flex items-start gap-2 rounded-lg border p-2.5 text-left cursor-pointer transition-colors',
                  form.kind === k.kind ? 'border-primary bg-primary/5' : 'border-border hover:bg-secondary/50')}>
                <k.icon className="w-4 h-4 mt-0.5 text-primary shrink-0" />
                <span><span className="block text-sm font-medium">{k.label}</span><span className="block text-[11px] text-muted-foreground">{k.hint}</span></span>
              </button>
            ))}
          </div>
          {launchLocked && <p className="text-xs text-muted-foreground">App launchers can start programs on people's computers, so only admins with Manage settings can change them.</p>}

          <div className="space-y-1.5">
            <Label htmlFor="tile-title">{form.kind === 'text' ? 'Title (optional)' : 'Title'}</Label>
            <Input id="tile-title" value={form.title} maxLength={120} onChange={e => set({ title: e.target.value })} required={form.kind !== 'text'} />
          </div>
          {form.kind !== 'heading' && (
            <div className="space-y-1.5">
              <Label htmlFor="tile-desc">{form.kind === 'text' ? 'Text' : 'Description (optional)'}</Label>
              <textarea id="tile-desc" rows={form.kind === 'text' ? 4 : 2} maxLength={1000}
                className="w-full rounded-md border border-input bg-background px-3 py-2 text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                value={form.description ?? ''} onChange={e => set({ description: e.target.value || null })} />
            </div>
          )}
          {tile && (
            <div className="space-y-1.5">
              <Label htmlFor="tile-url">{form.kind === 'link' ? 'Address' : 'Opens'}</Label>
              <Input id="tile-url" className="font-mono text-xs" value={form.url} onChange={e => set({ url: e.target.value })} required disabled={targetLocked}
                placeholder={form.kind === 'link' ? 'https://intranet.example.com' : '\\\\files\\public  or  rdp://host'} />
              <p className="text-[11px] text-muted-foreground">
                {form.kind === 'link'
                  ? 'http, https, mailto: or tel: addresses. They open in the browser.'
                  : `A share (\\\\server\\share), a full path to a program or file, or an app link: ${options.launch_schemes.join(', ')}. People confirm the first time they open it.`}
              </p>
              {targetLocked && <p className="text-[11px] text-muted-foreground">Only a full admin can change what a launcher opens.</p>}
            </div>
          )}

          {tile && (
            <div className="space-y-2">
              <Label>Picture</Label>
              <div className="flex items-center gap-3">
                <DashIcon kind={form.kind} icon={form.icon} color={form.color} image={form.image_id ? preview : undefined} />
                <input ref={fileRef} type="file" accept="image/png,image/jpeg,image/webp,image/svg+xml" className="hidden"
                  onChange={e => { const f = e.target.files?.[0]; if (f) upload(f); e.target.value = '' }} />
                <Button type="button" size="sm" variant="outline" onClick={() => fileRef.current?.click()}><ImagePlus className="w-4 h-4" /> Upload image</Button>
                {form.image_id && <Button type="button" size="sm" variant="ghost" onClick={() => set({ image_id: null })}><X className="w-4 h-4" /> Use an icon</Button>}
              </div>
              {!form.image_id && (
                <>
                  <div className="grid grid-cols-10 gap-1" role="radiogroup" aria-label="Icon">
                    {options.icons.map(name => (
                      <button type="button" key={name} role="radio" aria-checked={form.icon === name} title={name} aria-label={name}
                        onClick={() => set({ icon: form.icon === name ? '' : name })}
                        className={cn('rounded-md p-0.5 cursor-pointer', form.icon === name ? 'ring-2 ring-primary' : 'hover:bg-secondary')}>
                        <DashIcon size="sm" kind={form.kind} icon={name} color={form.color} />
                      </button>
                    ))}
                  </div>
                  <div className="flex flex-wrap gap-1.5" role="radiogroup" aria-label="Color">
                    {['', ...options.colors].map(c => (
                      <button type="button" key={c || 'default'} role="radio" aria-checked={form.color === c} aria-label={c || 'default'} title={c || 'default'}
                        onClick={() => set({ color: c })}
                        className={cn('w-7 h-7 rounded-full border cursor-pointer', DASH_COLORS[c] ?? 'bg-primary/10', form.color === c ? 'ring-2 ring-primary ring-offset-1 ring-offset-background' : 'border-border')} />
                    ))}
                  </div>
                </>
              )}
            </div>
          )}

          {tile && (
            <div className="space-y-2">
              <label className="flex items-start gap-2 text-sm cursor-pointer">
                <input type="checkbox" className="mt-0.5" checked={form.needs_vpn} onChange={e => set({ needs_vpn: e.target.checked })} />
                <span>Needs a VPN connection<span className="block text-[11px] text-muted-foreground">
                  {ownerType === 'dashboard' ? 'The apps offer to connect first.' : `The apps offer to connect to a server that reaches this ${ownerType} first.`}
                </span></span>
              </label>
              {form.needs_vpn && ownerType === 'dashboard' && (
                <select aria-label="Server" value={form.server_id ?? ''} onChange={e => set({ server_id: e.target.value || null })}
                  className="w-full rounded-md border border-input bg-background px-3 py-2 text-sm">
                  <option value="">Any of the person's servers</option>
                  {options.servers.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
                </select>
              )}
            </div>
          )}

          {error && <Alert variant="destructive"><AlertDescription>{error}</AlertDescription></Alert>}
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={onClose}>Cancel</Button>
            <Button type="submit" disabled={busy || launchLocked}>{busy ? 'Saving…' : 'Save'}</Button>
          </DialogFooter>
        </form>
        {confirmDialog}
      </DialogContent>
    </Dialog>
  )
}
