import { useEffect, useMemo, useState } from 'react'
import { Plus, LayoutGrid, Trash2, Eye } from 'lucide-react'
import { api, type Dashboard, type DashboardPayload, type Group, type User } from '../api/client'
import { useHasPerm } from '../stores/useAuthStore'
import { ItemsEditor } from '@/components/dashboard/ItemsEditor'
import { DashboardView } from '@/components/dashboard/DashboardView'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Combobox } from '@/components/ui/combobox'
import { Chip } from '@/components/Chip'
import { Empty } from '@/components/Empty'
import { ConfirmDelete } from '@/components/ConfirmDelete'
import { cn } from '@/lib/utils'

/** Dashboards for the apps: what's on them and who sees them. */
export default function Dashboards() {
  const [list, setList] = useState<Dashboard[]>([])
  const [users, setUsers] = useState<User[]>([])
  const [groups, setGroups] = useState<Group[]>([])
  const [selected, setSelected] = useState<string | null>(null)
  const [newName, setNewName] = useState('')
  const [error, setError] = useState('')
  const canSeePeople = useHasPerm('users.manage')
  const canSeeRoles = useHasPerm('roles.manage')

  const load = () => api.listDashboards().then(d => {
    setList(d ?? [])
    setSelected(s => s && d.some(x => x.id === s) ? s : d[0]?.id ?? null)
  }).catch(e => setError(e.message))
  useEffect(() => { load() }, [])
  useEffect(() => { if (canSeePeople) api.listUsers().then(u => setUsers(u ?? [])).catch(() => {}) }, [canSeePeople])
  useEffect(() => { if (canSeeRoles || canSeePeople) api.listGroups().then(g => setGroups(g ?? [])).catch(() => {}) }, [canSeeRoles, canSeePeople])

  const create = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!newName.trim()) return
    try {
      const d = await api.createDashboard({ name: newName.trim() })
      setNewName(''); await load(); setSelected(d.id)
    } catch (e: any) { setError(e.message) }
  }

  const current = list.find(d => d.id === selected)

  return (
    <div className="p-6 max-w-6xl mx-auto space-y-4">
      <div>
        <h1 className="text-2xl font-semibold">Dashboards</h1>
        <p className="text-sm text-muted-foreground">
          Tiles shown in the desktop and mobile apps and here. People see a dashboard only when it's assigned to them or to one of their roles;
          tiles you add to resources and bundles show on their dashboards when they reach them.
        </p>
      </div>
      {error && <Alert variant="destructive"><AlertDescription>{error}</AlertDescription></Alert>}

      <div className="grid gap-4 md:grid-cols-[240px_1fr]">
        <aside className="space-y-2">
          <form onSubmit={create} className="flex gap-2">
            <Input aria-label="New dashboard name" placeholder="New dashboard" value={newName} onChange={e => setNewName(e.target.value)} />
            <Button type="submit" size="sm" aria-label="Create dashboard" disabled={!newName.trim()}><Plus className="w-4 h-4" /></Button>
          </form>
          <nav className="space-y-1" aria-label="Dashboards">
            {list.map(d => (
              <button key={d.id} onClick={() => setSelected(d.id)}
                className={cn('w-full text-left rounded-md px-3 py-2 text-sm cursor-pointer transition-colors',
                  d.id === selected ? 'bg-primary/15 text-primary font-medium' : 'hover:bg-secondary')}>
                <span className="block truncate">{d.name}</span>
                <span className="block text-[11px] text-muted-foreground">
                  {d.item_count} tile{d.item_count === 1 ? '' : 's'} · {d.user_ids.length + d.group_ids.length === 0 ? 'not assigned' : `${d.user_ids.length} people, ${d.group_ids.length} roles`}
                </span>
              </button>
            ))}
          </nav>
        </aside>

        <main>
          {!current ? (
            <Empty icon={LayoutGrid} title="No dashboards yet" hint="Create one, add tiles, and assign it to people or roles." />
          ) : (
            <DashboardEditor key={current.id} dashboard={current} users={users} groups={groups}
              canSeePeople={canSeePeople} onChanged={load} onDeleted={() => { setSelected(null); load() }} />
          )}
        </main>
      </div>
    </div>
  )
}

function DashboardEditor({ dashboard, users, groups, canSeePeople, onChanged, onDeleted }: {
  dashboard: Dashboard
  users: User[]
  groups: Group[]
  canSeePeople: boolean
  onChanged: () => void
  onDeleted: () => void
}) {
  const [name, setName] = useState(dashboard.name)
  const [description, setDescription] = useState(dashboard.description ?? '')
  const [error, setError] = useState('')
  const [confirm, setConfirm] = useState(false)
  const [previewUser, setPreviewUser] = useState('')
  const [preview, setPreview] = useState<DashboardPayload | null>(null)
  const dirty = name !== dashboard.name || description !== (dashboard.description ?? '')

  const save = async (patch: Parameters<typeof api.updateDashboard>[1]) => {
    setError('')
    try { await api.updateDashboard(dashboard.id, patch); onChanged() } catch (e: any) { setError(e.message) }
  }
  const assign = async (userIds: string[], groupIds: string[]) => {
    setError('')
    try { await api.setDashboardAssignments(dashboard.id, userIds, groupIds); onChanged() } catch (e: any) { setError(e.message) }
  }
  const userName = (id: string) => users.find(u => u.id === id)?.username ?? id.slice(0, 8)
  const groupName = (id: string) => groups.find(g => g.id === id)?.name ?? id.slice(0, 8)
  const freeUsers = useMemo(() => users.filter(u => !dashboard.user_ids.includes(u.id)), [users, dashboard.user_ids])
  const freeGroups = useMemo(() => groups.filter(g => !dashboard.group_ids.includes(g.id)), [groups, dashboard.group_ids])

  useEffect(() => {
    if (!previewUser) { setPreview(null); return }
    api.previewDashboards(previewUser).then(setPreview).catch(e => setError(e.message))
  }, [previewUser, dashboard])

  return (
    <div className="space-y-6">
      {error && <Alert variant="destructive"><AlertDescription>{error}</AlertDescription></Alert>}

      <Block title="Details">
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="space-y-1.5">
            <Label htmlFor="dash-name">Name</Label>
            <Input id="dash-name" value={name} maxLength={120} onChange={e => setName(e.target.value)} />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="dash-desc">Description (optional)</Label>
            <Input id="dash-desc" value={description} maxLength={1000} onChange={e => setDescription(e.target.value)} />
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-4 mt-3">
          <Button size="sm" disabled={!dirty || !name.trim()} onClick={() => save({ name, description })}>Save</Button>
          <label className="flex items-center gap-2 text-sm cursor-pointer">
            <input type="checkbox" checked={dashboard.show_resource_items} onChange={e => save({ show_resource_items: e.target.checked })} />
            Show tiles of the resources and bundles each person reaches
          </label>
        </div>
      </Block>

      <Block title="Who sees it" hint="People directly, or everyone in a role">
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-xs text-muted-foreground w-14">People</span>
            {dashboard.user_ids.map(id => <Chip key={id} label={userName(id)} onRemove={() => assign(dashboard.user_ids.filter(x => x !== id), dashboard.group_ids)} />)}
            {canSeePeople && freeUsers.length > 0 && (
              <Combobox placeholder="Add person" options={freeUsers.map(u => ({ value: u.id, label: u.username, hint: u.email }))}
                onSelect={id => assign([...dashboard.user_ids, id], dashboard.group_ids)} />
            )}
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-xs text-muted-foreground w-14">Roles</span>
            {dashboard.group_ids.map(id => <Chip key={id} label={groupName(id)} onRemove={() => assign(dashboard.user_ids, dashboard.group_ids.filter(x => x !== id))} />)}
            {freeGroups.length > 0 && (
              <Combobox placeholder="Add role" options={freeGroups.map(g => ({ value: g.id, label: g.name }))}
                onSelect={id => assign(dashboard.user_ids, [...dashboard.group_ids, id])} />
            )}
          </div>
          {!canSeePeople && <p className="text-[11px] text-muted-foreground">Assigning people needs the Manage users permission.</p>}
        </div>
      </Block>

      <Block title="Tiles">
        <ItemsEditor ownerType="dashboard" ownerId={dashboard.id} />
      </Block>

      {canSeePeople && (
        <Block title="Preview" hint="What a person's apps show, with all their dashboards">
          <div className="flex items-center gap-2 mb-3">
            <Eye className="w-4 h-4 text-muted-foreground" />
            <select aria-label="Preview as" value={previewUser} onChange={e => setPreviewUser(e.target.value)}
              className="rounded-md border border-input bg-background px-3 py-1.5 text-sm">
              <option value="">Choose a person…</option>
              {users.map(u => <option key={u.id} value={u.id}>{u.username}</option>)}
            </select>
          </div>
          {preview && (preview.dashboards.length === 0
            ? <p className="text-sm text-muted-foreground">This person has no dashboard: their apps show none.</p>
            : <div className="rounded-xl border border-border p-4"><DashboardView payload={preview} rememberChoice={false} /></div>)}
        </Block>
      )}

      <div className="pt-2 border-t border-border">
        <Button variant="destructive" size="sm" onClick={() => setConfirm(true)}><Trash2 className="w-4 h-4" /> Delete dashboard</Button>
      </div>
      <ConfirmDelete open={confirm} onOpenChange={setConfirm} title={`Delete dashboard "${dashboard.name}"`}
        description={<>Its tiles are deleted, and people it was assigned to no longer see it.</>}
        confirmText={dashboard.name} actionLabel="Delete dashboard"
        onConfirm={async () => { await api.deleteDashboard(dashboard.id); onDeleted() }} />
    </div>
  )
}

function Block({ title, hint, children }: { title: string; hint?: string; children: React.ReactNode }) {
  return (
    <section className="rounded-xl border border-border bg-card p-4">
      <div className="flex items-baseline justify-between mb-3">
        <h2 className="text-xs font-semibold text-muted-foreground uppercase tracking-wider">{title}</h2>
        {hint && <span className="text-[11px] text-muted-foreground">{hint}</span>}
      </div>
      {children}
    </section>
  )
}
