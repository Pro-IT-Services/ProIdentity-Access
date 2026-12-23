import { useEffect, useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { api, type LocalNetworkConfig, type WGServer, type AdminSession, type ResourceGroup, type ServerUser, type User, type Installation, type WGServerEndpointInput } from '../api/client'
import {
  ArrowLeft, Globe, Activity, KeyRound, Settings as SettingsIcon, Trash2, Monitor, Save,
} from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { StatusPill, StatusDot } from '@/components/StatusPill'
import { MonoChip } from '@/components/MonoChip'
import { Empty } from '@/components/Empty'
import { Combobox } from '@/components/ui/combobox'
import { Chip } from '@/components/Chip'
import { ConfirmDelete } from '@/components/ConfirmDelete'
import { DangerZone, DangerAction } from '@/components/DangerZone'
import { cn } from '@/lib/utils'

type Tab = 'live' | 'access' | 'config' | 'devices'

const TABS: { id: Tab; label: string; icon: React.ElementType }[] = [
  { id: 'live',    label: 'Live',          icon: Activity },
  { id: 'access',  label: 'Access',        icon: KeyRound },
  { id: 'config',  label: 'Configuration', icon: SettingsIcon },
  { id: 'devices', label: 'Devices',       icon: Monitor },
]

function relTime(ts: string | null | undefined): string {
  if (!ts) return '—'
  const diff = Math.floor((Date.now() - new Date(ts).getTime()) / 1000)
  if (diff < 0) return 'just now'
  if (diff < 60) return `${diff}s ago`
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`
  return `${Math.floor(diff / 86400)}d ago`
}

export default function ServerDetail() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const [srv, setSrv] = useState<WGServer | null>(null)
  const [tab, setTab] = useState<Tab>(() => {
    const h = window.location.hash.replace('#', '')
    return TABS.find(t => t.id === h)?.id ?? 'live'
  })

  const load = async () => {
    if (!id) return
    const list = await api.adminListServers()
    setSrv((list ?? []).find(s => s.id === id) ?? null)
  }
  useEffect(() => { load() }, [id])

  const onTab = (t: Tab) => { setTab(t); window.history.replaceState(null, '', `#${t}`) }

  if (!srv) {
    return (
      <div className="p-6 max-w-3xl mx-auto">
        <Button variant="ghost" onClick={() => navigate('/servers')}><ArrowLeft className="w-4 h-4" /> Back</Button>
        <p className="text-muted-foreground text-sm mt-4">Loading…</p>
      </div>
    )
  }

  const running = srv.running ?? srv.is_active

  return (
    <div className="p-6 max-w-7xl mx-auto">
      <Button variant="ghost" size="sm" onClick={() => navigate('/servers')} className="mb-4 -ml-2"><ArrowLeft className="w-4 h-4" /> All servers</Button>

      <div className="flex flex-wrap items-start justify-between gap-3 mb-6">
        <div className="flex items-center gap-3 min-w-0">
          <div className="w-10 h-10 rounded-lg bg-primary/15 border border-primary/25 flex items-center justify-center shrink-0">
            <Globe className="w-5 h-5 text-primary" />
          </div>
          <div className="min-w-0">
            <h1 className="text-xl sm:text-2xl font-semibold tracking-tight">{srv.name}</h1>
            <div className="flex items-center gap-2 mt-1 text-xs text-muted-foreground flex-wrap">
              <MonoChip value={`${srv.endpoint}:${srv.port}`} />
              <span>·</span>
              <MonoChip value={srv.interface_name} copy={false} />
              <span>·</span>
              <MonoChip value={srv.subnet} />
            </div>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <StatusPill
            kind={running ? 'ok' : srv.is_active ? 'warn' : 'idle'}
            label={running ? 'running' : srv.is_active ? 'down' : 'inactive'}
            pulse={running}
          />
          {srv.external && <StatusPill kind="warn" label="external" />}
        </div>
      </div>

      <div className="border-b border-border mb-6">
        <div className="flex gap-1 overflow-x-auto scrollbar-thin">
          {TABS.map(t => (
            <button
              key={t.id}
              onClick={() => onTab(t.id)}
              className={cn(
                'inline-flex items-center gap-2 px-4 py-2.5 text-sm border-b-2 transition-colors cursor-pointer -mb-px whitespace-nowrap',
                tab === t.id ? 'border-primary text-foreground font-medium' : 'border-transparent text-muted-foreground hover:text-foreground hover:border-border',
              )}
            >
              <t.icon className="w-4 h-4" /> {t.label}
            </button>
          ))}
        </div>
      </div>

      {tab === 'live'    && <LiveTab serverId={srv.id} />}
      {tab === 'access'  && <AccessTab serverId={srv.id} />}
      {tab === 'config'  && <ConfigTab server={srv} onSaved={load} onDeleted={() => navigate('/servers')} />}
      {tab === 'devices' && <DevicesTab serverId={srv.id} />}
    </div>
  )
}

function LiveTab({ serverId }: { serverId: string }) {
  const [sessions, setSessions] = useState<AdminSession[]>([])

  const load = () => api.listAllSessions().then(d => setSessions((d ?? []).filter(s => s.server_id === serverId))).catch(() => {})
  useEffect(() => { load(); const t = setInterval(load, 5_000); return () => clearInterval(t) }, [serverId])

  const terminate = async (id: string) => {
    if (!confirm('Terminate this session?')) return
    await api.terminateSession(id)
    load()
  }

  if (sessions.length === 0) {
    return <Empty icon={Activity} title="No live sessions" hint="When a user connects via the desktop client, their session will appear here in real time." />
  }

  return (
    <div className="rounded-xl border border-border bg-card overflow-hidden">
      <div className="grid grid-cols-[1fr_auto_auto_auto_auto] gap-4 px-4 py-2.5 border-b border-border bg-secondary/40 text-[11px] uppercase tracking-wider text-muted-foreground font-semibold">
        <span>User</span>
        <span>Assigned IP</span>
        <span>Started</span>
        <span>Last seen</span>
        <span></span>
      </div>
      {sessions.map(s => (
        <div key={s.id} className="grid grid-cols-[1fr_auto_auto_auto_auto] gap-4 items-center px-4 py-2.5 border-b border-border last:border-0 hover:bg-secondary/30 transition-colors">
          <div className="flex items-center gap-2 min-w-0">
            <StatusDot kind="ok" pulse />
            <span className="text-sm truncate">{s.username}</span>
            <span className="text-[11px] text-muted-foreground truncate">{s.email}</span>
          </div>
          <MonoChip value={s.assigned_ip} bare />
          <span className="text-xs text-muted-foreground whitespace-nowrap">{relTime(s.created_at)}</span>
          <span className="text-xs text-muted-foreground whitespace-nowrap">{relTime(s.last_keepalive)}</span>
          <Button size="sm" variant="ghost" onClick={() => terminate(s.id)} className="text-destructive hover:text-destructive hover:bg-destructive/10">Terminate</Button>
        </div>
      ))}
    </div>
  )
}

function AccessTab({ serverId }: { serverId: string }) {
  const [bundles, setBundles] = useState<ResourceGroup[]>([])
  const [users, setUsers] = useState<ServerUser[]>([])
  const [error, setError] = useState('')
  const [allBundles, setAllBundles] = useState<ResourceGroup[]>([])
  const [allUsers, setAllUsers] = useState<User[]>([])

  const load = () => {
    api.adminServerBundles(serverId).then(d => setBundles(d ?? []))
    api.adminServerUsers(serverId).then(d => setUsers(d ?? []))
    api.listResourceGroups().then(d => setAllBundles(d ?? []))
    api.listUsers().then(d => setAllUsers(d ?? []))
  }
  useEffect(() => { load() }, [serverId])

  const change = async (call: Promise<unknown>) => {
    setError('')
    try { await call; load() } catch (e: any) { setError(e.message ?? 'Failed') }
  }
  const addBundle = (bid: string) => change(api.adminAddServerBundle(serverId, bid))
  const removeBundle = (bid: string) => change(api.adminRemoveServerBundle(serverId, bid))
  const addUser = (uid: string) => change(api.adminAddServerUser(serverId, uid))
  const removeUser = (uid: string) => change(api.adminRemoveServerUser(serverId, uid))

  return (
    <div className="space-y-6">
      {error && <p className="text-sm text-destructive">{error}</p>}
      <Section title="People with access" hint={`${users.length} ${users.length === 1 ? 'user' : 'users'}`}
        description="These users can connect to this server. Assign bundles per user in their profile to control what they can reach.">
        <div className="flex flex-wrap items-center gap-1.5">
          {users.map(u => <Chip key={u.id} label={u.username} hint={u.email} tone="primary" onRemove={() => removeUser(u.id)} />)}
          <Combobox
            placeholder="Grant access"
            options={allUsers.filter(u => !users.some(x => x.id === u.id)).map(u => ({ value: u.id, label: u.username, hint: u.email }))}
            onSelect={addUser}
          />
        </div>
      </Section>

      <Section title="Allowed bundles" hint={`${bundles.length} ${bundles.length === 1 ? 'bundle' : 'bundles'}`}
        description="Bundles that can be assigned to users on this server. Adding a bundle here makes it available for assignment — it does not give access to anyone automatically.">
        <div className="flex flex-wrap items-center gap-1.5">
          {bundles.map(b => <Chip key={b.id} label={b.name} tone="success" onRemove={() => removeBundle(b.id)} />)}
          <Combobox
            placeholder="Allow bundle"
            options={allBundles.filter(b => !bundles.some(x => x.id === b.id)).map(b => ({ value: b.id, label: b.name, hint: b.description ?? undefined }))}
            onSelect={addBundle}
          />
        </div>
      </Section>
    </div>
  )
}

function ConfigTab({ server, onSaved, onDeleted }: { server: WGServer; onSaved: () => void; onDeleted: () => void }) {
  const [form, setForm] = useState({ name: server.name, endpoint: server.endpoint, port: String(server.port), dns: server.dns ?? '' })
  const [endpoints, setEndpoints] = useState<WGServerEndpointInput[]>(() => endpointForms(server))
  const [busy, setBusy] = useState(false)
  const [confirm, setConfirm] = useState(false)

  useEffect(() => {
    setForm({ name: server.name, endpoint: server.endpoint, port: String(server.port), dns: server.dns ?? '' })
    setEndpoints(endpointForms(server))
  }, [server.id])

  const dirty = form.name !== server.name || form.endpoint !== server.endpoint || parseInt(form.port) !== server.port || (form.dns ?? '') !== (server.dns ?? '') || JSON.stringify(endpoints) !== JSON.stringify(endpointForms(server))

  const save = async () => {
    setBusy(true)
    try {
      const port = parseInt(form.port) || server.port || 51820
      const cleanEndpoints = endpoints
        .map((ep, i) => ({ ...ep, host: ep.host.trim(), name: ep.name || (i === 0 ? 'Primary' : 'Failover'), port: ep.port || port, priority: i === 0 ? 0 : ep.priority || i * 10, enabled: ep.enabled ?? true }))
        .filter(ep => ep.host)
      await api.adminUpdateServer(server.id, { name: form.name, endpoint: form.endpoint, port, dns: form.dns, endpoints: cleanEndpoints })
      onSaved()
    } finally { setBusy(false) }
  }

  return (
    <div className="space-y-6 max-w-3xl">
      <section className="rounded-xl border border-border bg-card divide-y divide-border">
        <KV label="Endpoint" edit>
          <Input value={form.endpoint} onChange={e => setForm(p => ({ ...p, endpoint: e.target.value }))} className="max-w-xs" />
        </KV>
        <KV label="UDP port" edit>
          <Input type="number" value={form.port} onChange={e => setForm(p => ({ ...p, port: e.target.value }))} className="max-w-xs font-mono" />
        </KV>
        <KV label="Interface"><MonoChip value={server.interface_name} copy={false} /></KV>
        <KV label="Subnet"><MonoChip value={server.subnet} /></KV>
        <KV label="Display name" edit>
          <Input value={form.name} onChange={e => setForm(p => ({ ...p, name: e.target.value }))} className="max-w-xs" />
        </KV>
        <KV label="DNS servers" edit>
          <Input value={form.dns} onChange={e => setForm(p => ({ ...p, dns: e.target.value }))} placeholder="1.1.1.1,8.8.8.8" className="max-w-xs" />
        </KV>
        <KV label="Type"><span className="text-sm">{server.external ? 'External (manual peer)' : 'Managed by controller'}</span></KV>
        <KV label="Created"><span className="text-sm text-muted-foreground">{relTime(server.created_at)}</span></KV>
      </section>

      <Section title="Connection endpoints" hint={`${endpoints.length} configured`}
        description="Clients receive resolved IP endpoints in priority order. The first enabled row is primary; later rows are failover candidates.">
        <div className="rounded-xl border border-border bg-card divide-y divide-border">
          {endpoints.map((ep, i) => (
            <div key={i} className="grid grid-cols-[110px_1fr_96px_84px_auto] gap-2 items-center p-3">
              <Input value={ep.name} onChange={e => setEndpoints(prev => prev.map((x, idx) => idx === i ? { ...x, name: e.target.value } : x))} placeholder={i === 0 ? 'Primary' : 'Failover'} />
              <Input value={ep.host} onChange={e => {
                const host = e.target.value
                setEndpoints(prev => prev.map((x, idx) => idx === i ? { ...x, host } : x))
                if (i === 0) setForm(p => ({ ...p, endpoint: host }))
              }} placeholder="vpn.example.com" />
              <Input type="number" value={String(ep.port || '')} onChange={e => {
                const port = parseInt(e.target.value) || 0
                setEndpoints(prev => prev.map((x, idx) => idx === i ? { ...x, port } : x))
                if (i === 0) setForm(p => ({ ...p, port: e.target.value }))
              }} />
              <Input type="number" value={String(ep.priority ?? i * 10)} onChange={e => setEndpoints(prev => prev.map((x, idx) => idx === i ? { ...x, priority: parseInt(e.target.value) || 0 } : x))} />
              <Button type="button" variant="ghost" size="sm" disabled={endpoints.length === 1} onClick={() => setEndpoints(prev => prev.filter((_, idx) => idx !== i))}>Remove</Button>
            </div>
          ))}
        </div>
        <Button type="button" variant="outline" size="sm" className="mt-3" onClick={() => setEndpoints(prev => [...prev, { name: 'Failover', host: '', port: parseInt(form.port) || server.port || 51820, priority: prev.length * 10, enabled: true }])}>Add failover endpoint</Button>
      </Section>

      <div className="flex justify-end">
        <Button onClick={save} disabled={!dirty || busy}><Save className="w-4 h-4" /> {busy ? 'Saving…' : 'Save changes'}</Button>
      </div>

      <LocalNetworkSection serverId={server.id} serverName={server.name} />

      <DangerZone>
        <DangerAction
          title="Delete this server"
          description="Tears down the kernel interface, removes the firewall MASQUERADE rule, and drops every session and IP-pool entry tied to it."
          action={
            <Button variant="destructive" size="sm" onClick={() => setConfirm(true)}>
              <Trash2 className="w-4 h-4" /> Delete
            </Button>
          }
        />
      </DangerZone>

      <ConfirmDelete
        open={confirm}
        onOpenChange={setConfirm}
        title={`Delete server "${server.name}"`}
        description={
          <>
            <p>The kernel WireGuard interface <span className="font-mono text-foreground">{server.interface_name}</span> will be torn down. Any user currently connected to this server will be disconnected.</p>
            <p className="text-warning text-xs mt-2">This cannot be undone — the keypair will be destroyed.</p>
          </>
        }
        confirmText={server.name}
        actionLabel="Delete server"
        onConfirm={async () => { await api.adminDeleteServer(server.id); onDeleted() }}
      />
    </div>
  )
}

/** "Disable VPN on local network": how the apps tell that someone is already
 *  on this server's own network, where they warn before connecting and open
 *  tiles that need this server directly. */
function LocalNetworkSection({ serverId, serverName }: { serverId: string; serverName: string }) {
  const [saved, setSaved] = useState<LocalNetworkConfig | null>(null)
  const [enabled, setEnabled] = useState(false)
  const [publicIPs, setPublicIPs] = useState('')
  const [subnets, setSubnets] = useState('')
  const [probe, setProbe] = useState('')
  const [yourIP, setYourIP] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [done, setDone] = useState(false)

  const apply = (c: LocalNetworkConfig) => {
    setSaved(c); setEnabled(c.enabled); setPublicIPs(c.public_ips.join('\n')); setSubnets(c.subnets.join('\n')); setProbe(c.probe)
  }
  useEffect(() => {
    api.adminServerLocalNetwork(serverId).then(r => { apply(r.config); setYourIP(r.your_ip) }).catch(e => setError(e.message))
  }, [serverId])

  const lines = (s: string) => s.split(/[\s,]+/).map(x => x.trim()).filter(Boolean)
  const current: LocalNetworkConfig = { enabled, public_ips: lines(publicIPs), subnets: lines(subnets), probe: probe.trim() }
  const dirty = saved !== null && JSON.stringify(current) !== JSON.stringify(saved)

  const save = async () => {
    setBusy(true); setError(''); setDone(false)
    try { const r = await api.adminSetServerLocalNetwork(serverId, current); apply(r.config); setDone(true) }
    catch (e: any) { setError(e.message) }
    finally { setBusy(false) }
  }
  const addYourIP = () => {
    if (yourIP && !lines(publicIPs).includes(yourIP)) setPublicIPs(p => (p.trim() ? p.trim() + '\n' : '') + yourIP)
  }

  return (
    <Section title="Local network"
      description={`When someone is already on ${serverName}'s own network (the office), the apps warn before connecting (with "Connect anyway") and open dashboard tiles that need this server directly. Every check you fill in must pass; leave a check empty to skip it. The apps don't check while a VPN connection is up.`}>
      <div className="rounded-xl border border-border bg-card p-4 space-y-4">
        <label className="flex items-center gap-2 text-sm cursor-pointer">
          <input type="checkbox" checked={enabled} onChange={e => setEnabled(e.target.checked)} />
          Disable VPN on local network
        </label>
        <div className={cn('grid gap-4 sm:grid-cols-2', !enabled && 'opacity-60')}>
          <div className="space-y-1.5">
            <label htmlFor="ln-public" className="text-xs font-medium">Office public addresses</label>
            <textarea id="ln-public" rows={3} value={publicIPs} onChange={e => setPublicIPs(e.target.value)} placeholder={'203.0.113.10\n198.51.100.0/28'}
              className="w-full rounded-md border border-input bg-background px-3 py-2 text-sm font-mono" />
            <p className="text-[11px] text-muted-foreground">
              As this server sees them, one per line. {yourIP && <>Yours right now: <span className="font-mono">{yourIP}</span> <button type="button" onClick={addYourIP} className="text-primary hover:underline cursor-pointer">add</button></>}
            </p>
          </div>
          <div className="space-y-1.5">
            <label htmlFor="ln-subnets" className="text-xs font-medium">Office subnets</label>
            <textarea id="ln-subnets" rows={3} value={subnets} onChange={e => setSubnets(e.target.value)} placeholder="192.168.100.0/24"
              className="w-full rounded-md border border-input bg-background px-3 py-2 text-sm font-mono" />
            <p className="text-[11px] text-muted-foreground">The device has an address in one of these. Home networks often use 192.168.0.x or 192.168.1.x, so pair a common range with another check.</p>
          </div>
          <div className="space-y-1.5 sm:col-span-2">
            <label htmlFor="ln-probe" className="text-xs font-medium">Address to reach</label>
            <Input id="ln-probe" value={probe} onChange={e => setProbe(e.target.value)} placeholder="192.168.100.1:443" className="max-w-xs font-mono" />
            <p className="text-[11px] text-muted-foreground">Something only reachable at the office. With a port (192.168.100.1:443) the apps open a TCP connection; without one they ping it, which iPhones can't do, so add a port if people use iPhones.</p>
          </div>
        </div>
        {error && <p className="text-sm text-destructive">{error}</p>}
        <div className="flex items-center justify-end gap-3">
          {done && !dirty && <span className="text-xs text-muted-foreground">Saved</span>}
          <Button size="sm" onClick={save} disabled={!dirty || busy}><Save className="w-4 h-4" /> {busy ? 'Saving…' : 'Save local network'}</Button>
        </div>
      </div>
    </Section>
  )
}

function endpointForms(server: WGServer): WGServerEndpointInput[] {
  const rows = (server.endpoints ?? [])
    .filter(ep => ep.enabled)
    .map(ep => ({ name: ep.name, host: ep.host, port: ep.port, priority: ep.priority, enabled: ep.enabled }))
  if (rows.length > 0) return rows
  return [{ name: 'Primary', host: server.endpoint, port: server.port || 51820, priority: 0, enabled: true }]
}

function DevicesTab({ serverId }: { serverId: string }) {
  const [installs, setInstalls] = useState<Installation[]>([])
  useEffect(() => { api.listInstallations().then(d => setInstalls(d ?? [])) }, [serverId])

  if (installs.length === 0) {
    return <Empty icon={Monitor} title="No registered devices" hint="Devices register themselves the first time they pair with the server." />
  }
  return (
    <div className="rounded-xl border border-border bg-card divide-y divide-border">
      {installs.map(i => (
        <div key={i.id} className="grid grid-cols-[1fr_auto_auto_auto] gap-4 items-center px-4 py-3">
          <div className="min-w-0">
            <p className="text-sm font-medium truncate">{i.device_name || '(unnamed)'}</p>
            <p className="text-[11px] text-muted-foreground truncate">{i.username}</p>
          </div>
          <StatusPill kind={i.is_active ? 'ok' : 'idle'} label={i.is_active ? 'active' : 'revoked'} />
          <span className="text-xs text-muted-foreground">{i.last_seen ? `seen ${relTime(i.last_seen)}` : '—'}</span>
          {i.is_active && (
            <Button size="sm" variant="ghost"
              onClick={async () => { if (confirm('Revoke this device? It will be signed out immediately.')) { await api.revokeInstallation(i.id); api.listInstallations().then(d => setInstalls(d ?? [])) } }}
              className="text-destructive hover:text-destructive hover:bg-destructive/10">
              Revoke
            </Button>
          )}
        </div>
      ))}
    </div>
  )
}

function KV({ label, children }: { label: string; edit?: boolean; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[160px_1fr] gap-4 items-center px-4 py-2.5">
      <span className="text-xs text-muted-foreground">{label}</span>
      <div>{children}</div>
    </div>
  )
}

function Section({ title, hint, description, children }: { title: string; hint?: string; description?: string; children: React.ReactNode }) {
  return (
    <section>
      <div className="flex items-baseline justify-between mb-2">
        <h3 className="text-xs font-semibold text-muted-foreground uppercase tracking-wider">{title}</h3>
        {hint && <span className="text-[11px] text-muted-foreground">{hint}</span>}
      </div>
      {description && <p className="text-xs text-muted-foreground mb-3 max-w-prose">{description}</p>}
      {children}
    </section>
  )
}
