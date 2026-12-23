import { useAdminConfirm } from '@/components/AdminConfirm'
import { useEffect, useMemo, useState } from 'react'
import { api, type User, type ReachRow, type DenialRow, type ResourceGroup, type ConfirmAction, type UserPasskey } from '../../api/client'
import { useAuthStore } from '../../stores/useAuthStore'
import { Plus, Trash2, KeyRound, Pencil, Shield, ShieldOff, Search, ChevronRight, ShieldAlert, Package, Lock, Route, Fingerprint } from 'lucide-react'
import { Activity } from '@/components/Activity'
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Sheet, SheetContent, SheetHeader, SheetTitle, SheetDescription, SheetBody, SheetFooter } from '@/components/ui/sheet'
import { Combobox } from '@/components/ui/combobox'
import { StatusPill } from '@/components/StatusPill'
import { MonoChip } from '@/components/MonoChip'
import { Chip } from '@/components/Chip'
import { Empty } from '@/components/Empty'
import { ConfirmDelete } from '@/components/ConfirmDelete'
import { DangerZone, DangerAction } from '@/components/DangerZone'
import { PasswordInput } from '@/components/PasswordInput'

type Mode = { kind: 'closed' } | { kind: 'create' } | { kind: 'edit'; id: string }

export default function People() {
  const [users, setUsers] = useState<User[]>([])
  const [allServers, setAllServers] = useState<{ id: string; name: string; subnet: string }[]>([])
  const [query, setQuery] = useState('')
  const [mode, setMode] = useState<Mode>({ kind: 'closed' })
  const [selectedId, setSelectedId] = useState<string | null>(null)

  const load = () => {
    api.listUsers().then(d => setUsers(d ?? []))
    api.adminListServers().then(d => setAllServers((d ?? []).map(s => ({ id: s.id, name: s.name, subnet: s.subnet }))))
  }
  useEffect(() => { load() }, [])

  const filtered = useMemo(() => {
    const q = query.toLowerCase()
    if (!q) return users
    return users.filter(u =>
      u.username.toLowerCase().includes(q) ||
      u.email.toLowerCase().includes(q) ||
      `${u.first_name} ${u.last_name}`.toLowerCase().includes(q),
    )
  }, [users, query])

  const selected = users.find(u => u.id === selectedId) ?? null

  return (
    <div className="flex gap-3">
      <div className="flex-1 min-w-0 space-y-3">
        <div className="flex items-center gap-2">
          <div className="relative flex-1">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-muted-foreground" />
            <Input
              value={query}
              onChange={e => setQuery(e.target.value)}
              placeholder={`Search ${users.length} ${users.length === 1 ? 'user' : 'users'}…`}
              className="pl-9"
            />
          </div>
          <Button onClick={() => setMode({ kind: 'create' })}>
            <Plus className="w-4 h-4" /> New User
          </Button>
        </div>

        {filtered.length === 0 ? (
          <Empty
            title={users.length === 0 ? 'No users yet' : 'No matches'}
            hint={users.length === 0 ? 'Create the first user account.' : 'Try a different search term.'}
            action={users.length === 0 ? <Button onClick={() => setMode({ kind: 'create' })}><Plus className="w-4 h-4" /> New User</Button> : undefined}
          />
        ) : (
          <div className="rounded-xl border border-border bg-card overflow-hidden">
            {filtered.map(u => (
              <button
                key={u.id}
                onClick={() => setSelectedId(u.id)}
                className="w-full grid grid-cols-[auto_1fr_auto_auto] gap-3 items-center text-left px-4 py-3 border-b border-border last:border-0 hover:bg-secondary/30 transition-colors cursor-pointer"
              >
                <div className="w-8 h-8 rounded-full bg-primary/15 border border-primary/25 flex items-center justify-center shrink-0">
                  <span className="text-xs font-bold text-primary">{u.username[0]?.toUpperCase()}</span>
                </div>
                <div className="min-w-0">
                  <p className="text-sm font-medium truncate">
                    {u.username}
                    {(u.first_name || u.last_name) && (
                      <span className="text-muted-foreground font-normal ml-2">{u.first_name} {u.last_name}</span>
                    )}
                  </p>
                  <p className="text-[11px] text-muted-foreground truncate">{u.email}</p>
                </div>
                <div className="flex items-center gap-1.5">
                  {u.is_admin && <StatusPill kind="info" label="admin" />}
                  {!u.is_active && <StatusPill kind="idle" label="disabled" />}
                  {u.totp_enabled && <StatusPill kind="ok" label="2FA" />}
                </div>
                <ChevronRight className="w-4 h-4 text-muted-foreground" />
              </button>
            ))}
          </div>
        )}
      </div>

      <PersonSheet
        mode={mode}
        onClose={() => setMode({ kind: 'closed' })}
        onSaved={() => { load(); setMode({ kind: 'closed' }) }}
        editing={mode.kind === 'edit' ? users.find(u => u.id === mode.id) : undefined}
      />

      {selected && (
        <PersonDrawer
          user={selected}
          allServers={allServers}
          onClose={() => setSelectedId(null)}
          onChanged={() => { load() }}
          onEdit={() => { setMode({ kind: 'edit', id: selected.id }); setSelectedId(null) }}
          onDelete={() => { load(); setSelectedId(null) }}
        />
      )}
    </div>
  )
}

function PersonSheet({
  mode, onClose, onSaved, editing,
}: {
  mode: Mode
  onClose: () => void
  onSaved: () => void
  editing?: User
}) {
  const open = mode.kind !== 'closed'
  const isEdit = mode.kind === 'edit'

  const [form, setForm] = useState({
    username: '', email: '', password: '', first_name: '', last_name: '', is_admin: false,
  })
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const { confirm: confirmAdmin, confirmDialog } = useAdminConfirm()
  const self = useAuthStore(s => s.user)?.id === editing?.id

  useEffect(() => {
    if (mode.kind === 'create') {
      setForm({ username: '', email: '', password: '', first_name: '', last_name: '', is_admin: false })
    } else if (mode.kind === 'edit' && editing) {
      setForm({
        username: editing.username,
        email: editing.email,
        password: '',
        first_name: editing.first_name ?? '',
        last_name: editing.last_name ?? '',
        is_admin: editing.is_admin,
      })
    }
    setError('')
  }, [mode.kind, editing?.id])

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true); setError('')
    try {
      if (isEdit && editing) {
        const patch: any = { email: form.email, first_name: form.first_name, last_name: form.last_name, is_admin: form.is_admin }
        if (form.password) patch.password = form.password
        // Everything to confirm is asked for at once, as a code or approval
        // counts only once. The server uses the same rule for the action.
        const promote = form.is_admin && !editing.is_admin
        const adminPassword = !!form.password && editing.is_admin
        const what: string[] = []
        if (promote) what.push(`Make ${editing.username} a full admin.`)
        if (adminPassword) what.push(`Set a new password for the full admin ${editing.username}.`)
        // Sign-in approvals (and ProIdentity 2FA codes) follow the email, so
        // changing it on an account with 2FA needs the same proof as turning 2FA off.
        const adminEmail = editing.is_admin && form.email !== editing.email
        if (adminEmail && !editing.totp_enabled) what.push(`Change the email of the full admin ${editing.username}.`)
        if (editing.totp_enabled && form.email !== editing.email) {
          what.push(editing.totp_method === 'proidentity'
            ? `Change ${editing.username}'s email. Their 2FA is linked to the ProIdentity app by email, so it is turned off and they set it up again at their next sign-in.${self ? '' : ' Their passkeys are removed.'}`
            : `Change ${editing.username}'s email. Their sign-in approvals go to the ProIdentity account of the new email.`)
        }
        if (what.length > 0) {
          const proof = await confirmAdmin(promote || adminPassword || adminEmail ? 'admin_account' : 'disable_user_2fa', what.join(' '))
          if (!proof) return
          Object.assign(patch, proof)
        }
        await api.updateUser(editing.id, patch)
      } else {
        const proof = form.is_admin ? await confirmAdmin('admin_account', `Create the full admin ${form.username}.`) : {}
        if (!proof) return
        await api.createUser({ ...form, ...proof })
      }
      onSaved()
    } catch (e: any) { setError(e.message ?? 'Failed') }
    finally { setBusy(false) }
  }

  return (
    <Sheet open={open} onOpenChange={(v) => { if (!v) onClose() }}>
      <SheetContent>
        <SheetHeader>
          <SheetTitle>{isEdit ? `Edit ${editing?.username}` : 'New User'}</SheetTitle>
          <SheetDescription>
            {isEdit ? 'Change profile details, role, or reset password.' : 'Create a new account. They can sign in immediately.'}
          </SheetDescription>
        </SheetHeader>
        <form onSubmit={submit} className="contents">
          <SheetBody>
            <div className="space-y-4">
              {error && <p className="text-sm text-destructive">{error}</p>}
              <div className="grid grid-cols-2 gap-3">
                <Field label="Username">
                  <Input value={form.username} onChange={e => setForm(p => ({ ...p, username: e.target.value }))} disabled={isEdit} required autoFocus />
                </Field>
                <Field label="Email">
                  <Input type="email" value={form.email} onChange={e => setForm(p => ({ ...p, email: e.target.value }))} />
                </Field>
                <Field label="First name">
                  <Input value={form.first_name} onChange={e => setForm(p => ({ ...p, first_name: e.target.value }))} />
                </Field>
                <Field label="Last name">
                  <Input value={form.last_name} onChange={e => setForm(p => ({ ...p, last_name: e.target.value }))} />
                </Field>
              </div>
              <Field label={isEdit ? 'New password (leave blank to keep)' : 'Password'} hint={!isEdit ? 'They\'ll use this to sign in.'
                : self ? 'Only set this if you want to reset. You are signed out everywhere.'
                : 'Only set this if you want to reset. It also removes their passkeys, signs them out everywhere and disconnects their VPN.'}>
                <PasswordInput value={form.password} onChange={v => setForm(p => ({ ...p, password: v }))} required={!isEdit} />
              </Field>
              <label className="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" checked={form.is_admin} onChange={e => setForm(p => ({ ...p, is_admin: e.target.checked }))} />
                <span className="text-sm">Administrator <span className="text-muted-foreground">— full access to this panel</span></span>
              </label>
            </div>
          </SheetBody>
          <SheetFooter>
            <Button type="button" variant="ghost" onClick={onClose}>Cancel</Button>
            <Button type="submit" disabled={busy}>{busy ? 'Saving…' : isEdit ? 'Save' : 'Create User'}</Button>
          </SheetFooter>
        </form>
        {confirmDialog}
      </SheetContent>
    </Sheet>
  )
}

function PersonDrawer({
  user, allServers, onClose, onChanged, onEdit, onDelete,
}: {
  user: User
  allServers: { id: string; name: string; subnet: string }[]
  onClose: () => void
  onChanged: () => void
  onEdit: () => void
  onDelete: () => void
}) {
  const [servers, setServers] = useState<{ id: string; name: string; subnet: string }[]>([])
  const [reach, setReach] = useState<ReachRow[]>([])
  const [denials, setDenials] = useState<DenialRow[]>([])
  const [confirm, setConfirm] = useState(false)
  const [showReach, setShowReach] = useState(false)
  const { confirm: confirmAdmin, confirmDialog } = useAdminConfirm()
  const [accountError, setAccountError] = useState('')
  const self = useAuthStore(s => s.user)?.id === user.id
  const [passkeys, setPasskeys] = useState<UserPasskey[]>([])
  const [removing, setRemoving] = useState<UserPasskey | null>(null)
  const [userBundles, setUserBundles] = useState<Record<string, ResourceGroup[]>>({})
  const [serverAllowedBundles, setServerAllowedBundles] = useState<Record<string, ResourceGroup[]>>({})

  const load = () => {
    api.adminUserServers(user.id).then(d => {
      const srvs = d ?? []
      setServers(srvs)
      for (const s of srvs) {
        api.adminUserBundles(user.id, s.id).then(b => setUserBundles(prev => ({ ...prev, [s.id]: b ?? [] })))
        api.adminServerBundles(s.id).then(b => setServerAllowedBundles(prev => ({ ...prev, [s.id]: b ?? [] })))
      }
    })
    api.userReach(user.id).then(d => setReach(d ?? []))
    api.adminDenials({ user_id: user.id, limit: 20 }).then(d => setDenials(d.items ?? [])).catch(() => {})
    loadPasskeys()
  }
  const loadPasskeys = () => { api.adminUserPasskeys(user.id).then(d => setPasskeys(d ?? [])).catch(() => setPasskeys([])) }
  useEffect(load, [user.id])

  // Changes the account, after the admin confirms it when what is given.
  const change = async (patch: Parameters<typeof api.updateUser>[1], action?: ConfirmAction, what = '') => {
    setAccountError('')
    const proof = action ? await confirmAdmin(action, what) : {}
    if (!proof) return
    try {
      await api.updateUser(user.id, { ...patch, ...proof })
      onChanged()
      loadPasskeys()
    } catch (e: any) { setAccountError(e.message || 'Failed') }
  }

  const addServer = async (sid: string) => { await api.adminAddUserServer(user.id, sid); load() }
  const removeServer = async (sid: string) => { await api.adminRemoveUserServer(user.id, sid); load() }
  const addBundle = async (serverId: string, bundleId: string) => { await api.adminAddUserBundle(user.id, serverId, bundleId); load() }
  const removeBundle = async (serverId: string, bundleId: string) => { await api.adminRemoveUserBundle(user.id, serverId, bundleId); load() }

  // Group reach by resource
  const reachByResource = useMemo(() => {
    const m: Record<string, ReachRow[]> = {}
    for (const r of reach) (m[r.resource_id] ??= []).push(r)
    return m
  }, [reach])

  const reachableCount = Object.keys(reachByResource).length

  return (
    <Sheet open onOpenChange={(v) => { if (!v) onClose() }}>
      <SheetContent width="w-full sm:max-w-2xl">
        <SheetHeader>
          <div className="flex items-start gap-3">
            <div className="w-10 h-10 rounded-full bg-primary/15 border border-primary/25 flex items-center justify-center shrink-0">
              <span className="text-sm font-bold text-primary">{user.username[0]?.toUpperCase()}</span>
            </div>
            <div className="flex-1 min-w-0">
              <SheetTitle>
                {user.username}
                {(user.first_name || user.last_name) && <span className="text-muted-foreground font-normal ml-2">{user.first_name} {user.last_name}</span>}
              </SheetTitle>
              <SheetDescription>{user.email}</SheetDescription>
              <div className="flex items-center gap-1.5 mt-2">
                {user.is_admin && <StatusPill kind="info" label="admin" />}
                {user.is_active ? <StatusPill kind="ok" label="active" /> : <StatusPill kind="idle" label="disabled" />}
                {user.totp_enabled && <StatusPill kind="ok" label="2FA on" />}
              </div>
            </div>
          </div>
        </SheetHeader>
        <SheetBody>
          <div className="space-y-6">
            <Section title="WG VPN servers & bundles" hint={`${servers.length} server${servers.length === 1 ? '' : 's'}`}>
              <div className="space-y-3">
                {servers.map(s => {
                  const assigned = userBundles[s.id] ?? []
                  const allowed = serverAllowedBundles[s.id] ?? []
                  const available = allowed.filter(b => !assigned.some(a => a.id === b.id))
                  return (
                    <div key={s.id} className="rounded-md border border-border bg-card/60 px-3 py-2.5 space-y-2">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <Chip label={s.name} hint={s.subnet} tone="warning" onRemove={() => removeServer(s.id)} />
                        </div>
                      </div>
                      <div className="pl-1 space-y-1.5">
                        <p className="text-[11px] text-muted-foreground uppercase tracking-wider font-semibold flex items-center gap-1">
                          <Package className="w-3 h-3" /> Assigned bundles
                        </p>
                        <div className="flex flex-wrap items-center gap-1.5">
                          {assigned.map(b => <Chip key={b.id} label={b.name} tone="primary" onRemove={() => removeBundle(s.id, b.id)} />)}
                          {available.length > 0 && (
                            <Combobox
                              placeholder="Assign bundle"
                              options={available.map(b => ({ value: b.id, label: b.name }))}
                              onSelect={(bid) => addBundle(s.id, bid)}
                            />
                          )}
                          {assigned.length === 0 && available.length === 0 && (
                            <p className="text-[11px] text-muted-foreground italic">No allowed bundles on this server.</p>
                          )}
                        </div>
                      </div>
                    </div>
                  )
                })}
                <Combobox
                  placeholder="Assign WG VPN server"
                  options={allServers.filter(s => !servers.some(x => x.id === s.id)).map(s => ({ value: s.id, label: s.name, hint: s.subnet }))}
                  onSelect={addServer}
                />
              </div>
              <p className="text-[11px] text-muted-foreground mt-2">
                Assign a WG VPN server, then bundles on it to control which resources this user can reach. Only bundles allowed on the server are available.
              </p>
              <Button variant="outline" size="sm" className="mt-3 w-full" onClick={() => setShowReach(true)}>
                <Route className="w-4 h-4" />
                Show what this user can reach
                <span className="ml-auto text-xs text-muted-foreground">
                  {reachableCount} resource{reachableCount === 1 ? '' : 's'}
                </span>
              </Button>
            </Section>

            {denials.length > 0 && (
              <Section title="Recent denials" hint={`${denials.length} blocked`}>
                <div className="rounded-md border border-warning/30 bg-warning/5 divide-y divide-warning/15">
                  {denials.slice(0, 8).map(d => (
                    <div key={d.id} className="px-3 py-2 flex items-center gap-2 text-xs">
                      <ShieldAlert className="w-3.5 h-3.5 text-warning shrink-0" />
                      <span className="font-mono truncate">{d.dst_ip}{d.dst_port ? `:${d.dst_port}` : ''}</span>
                      <span className="text-muted-foreground uppercase">{d.proto}</span>
                      <span className="text-muted-foreground ml-auto">×{d.count}</span>
                    </div>
                  ))}
                </div>
                <p className="text-[11px] text-muted-foreground mt-2">
                  This user tried to reach destinations they aren't allowed to. Often a hint that a resource is missing from one of their roles.
                </p>
              </Section>
            )}

            <Section title="Activity" hint="Last 24 hours">
              <Activity userId={user.id} topBy="resource" topTitle="Top resources reached" emptyLabel="No traffic recorded yet — try connecting via the desktop client." />
            </Section>

            <Section title="Account">
              <div className="grid grid-cols-2 gap-2">
                <Button variant="ghost" onClick={onEdit}><Pencil className="w-4 h-4" /> Edit profile</Button>
                <Button variant="ghost" onClick={() => change({ is_active: !user.is_active })}>
                  {user.is_active ? <><ShieldOff className="w-4 h-4" /> Disable</> : <><Shield className="w-4 h-4" /> Enable</>}
                </Button>
                <Button variant="ghost" onClick={() => user.is_admin
                  ? change({ is_admin: false })
                  : change({ is_admin: true }, 'admin_account', `Make ${user.username} a full admin, with access to everything in this panel.`)}>
                  <KeyRound className="w-4 h-4" /> {user.is_admin ? 'Demote to user' : 'Promote to admin'}
                </Button>
                {user.totp_enabled && (
                  <Button variant="ghost" onClick={() => change({ disable_totp: true }, 'disable_user_2fa',
                    `Turn off 2FA for ${user.username}. Their sign-ins will need only the password.${self ? '' : ' Their passkeys are removed too, and they are signed out everywhere and disconnected.'}`)}>
                    <Lock className="w-4 h-4" /> Disable 2FA
                  </Button>
                )}
              </div>
              {accountError && <p className="text-xs text-destructive mt-2">{accountError}</p>}
              {confirmDialog}
            </Section>

            {passkeys.length > 0 && (
              <Section title="Passkeys" hint="Sign in without a password or 2FA">
                <div className="rounded-md border border-border bg-card/60 divide-y divide-border">
                  {passkeys.map(p => (
                    <div key={p.id} className="px-3 py-2 flex items-center gap-3">
                      <Fingerprint className="w-4 h-4 text-muted-foreground shrink-0" />
                      <div className="flex-1 min-w-0">
                        <p className="text-sm truncate">{p.name}</p>
                        <p className="text-[11px] text-muted-foreground">
                          Added {new Date(p.created_at).toLocaleDateString()}
                          {p.last_used && ` · last used ${new Date(p.last_used).toLocaleString()}`}
                        </p>
                      </div>
                      {!self && (
                        <Button variant="ghost" size="sm" onClick={() => setRemoving(p)}><Trash2 className="w-4 h-4" /> Remove</Button>
                      )}
                    </div>
                  ))}
                </div>
                {self && <p className="text-[11px] text-muted-foreground mt-2">Remove your own passkeys on your Profile page.</p>}
              </Section>
            )}

            <DangerZone>
              <DangerAction
                title="Delete this user"
                description="Removes the account and all assignments, and ends their active VPN sessions."
                action={
                  <Button variant="destructive" size="sm" onClick={() => setConfirm(true)}>
                    <Trash2 className="w-4 h-4" /> Delete
                  </Button>
                }
              />
            </DangerZone>
          </div>
        </SheetBody>
      </SheetContent>

      <Dialog open={showReach} onOpenChange={setShowReach}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>What {user.username} can reach</DialogTitle>
            <DialogDescription>
              {reachableCount} resource{reachableCount === 1 ? '' : 's'}, with the WG VPN server and bundle that give access.
            </DialogDescription>
          </DialogHeader>
          <div className="max-h-[60vh] overflow-y-auto pr-1">
              {reachableCount === 0 ? (
                <p className="text-sm text-muted-foreground italic">
                  No reachable resources yet. Assign a WG VPN server and bundles to control what they can reach.
                </p>
              ) : (
                <div className="space-y-2">
                  {Object.entries(reachByResource).map(([rid, rows]) => {
                    const first = rows[0]
                    const cidr = first.type === 'network' && first.mask != null ? `${first.ip_address}/${first.mask}` : first.ip_address
                    return (
                      <div key={rid} className="rounded-md border border-border bg-card/60 px-3 py-2.5">
                        <div className="flex items-center justify-between gap-2 mb-1.5">
                          <p className="text-sm font-medium truncate">{first.resource_name}</p>
                          <MonoChip value={cidr} bare />
                        </div>
                        <ul className="space-y-1 text-[11px] text-muted-foreground">
                          {rows.map((r, i) => (
                            <li key={`${r.server_id}-${r.bundle_id}-${i}`} className="flex items-center gap-1.5">
                              on <span className="text-foreground/85">{r.server_name}</span>
                              {' via '}<span className="text-foreground/85">{r.bundle_name}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )
                  })}
                </div>
              )}
          </div>
        </DialogContent>
      </Dialog>

      <ConfirmDelete
        open={removing !== null}
        onOpenChange={open => { if (!open) setRemoving(null) }}
        title={`Remove passkey "${removing?.name ?? ''}"`}
        description={<>{user.username} can't sign in with it any more, and is signed out everywhere.</>}
        confirmText={user.username}
        actionLabel="Remove passkey"
        onConfirm={async () => {
          setAccountError('')
          try { if (removing) await api.adminRemoveUserPasskey(user.id, removing.id) }
          catch (e: any) { setAccountError(e.message || 'Failed') }
          loadPasskeys()
        }}
      />

      <ConfirmDelete
        open={confirm}
        onOpenChange={setConfirm}
        title={`Delete user "${user.username}"`}
        description={<>This permanently removes the account and unlinks them from every role. Their active VPN sessions end immediately.</>}
        confirmText={user.username}
        actionLabel="Delete user"
        onConfirm={async () => { await api.deleteUser(user.id); onDelete() }}
      />
    </Sheet>
  )
}

function Field({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <div className="space-y-1.5">
      <Label className="text-xs">{label}</Label>
      {children}
      {hint && <p className="text-[11px] text-muted-foreground">{hint}</p>}
    </div>
  )
}

function Section({ title, hint, children }: { title: string; hint?: string; children: React.ReactNode }) {
  return (
    <section>
      <div className="flex items-baseline justify-between mb-2">
        <h3 className="text-xs font-semibold text-muted-foreground uppercase tracking-wider">{title}</h3>
        {hint && <span className="text-[11px] text-muted-foreground">{hint}</span>}
      </div>
      {children}
    </section>
  )
}
