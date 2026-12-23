import { useEffect, useMemo, useState } from 'react'
import { api, type NotificationOverview, type MonitoredUser, type KeyCheck } from '../api/client'
import { Save, Send, PlugZap, Search } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { WarningCallout } from '@/components/WarningCallout'
import { StatusPill } from '@/components/StatusPill'
import { useAdminConfirm } from '@/components/AdminConfirm'

type Switches = { login: boolean; connect: boolean; disconnect: boolean }

const SWITCHES: { key: keyof Switches; label: string }[] = [
  { key: 'login', label: 'Sign-in' },
  { key: 'connect', label: 'Connect' },
  { key: 'disconnect', label: 'Disconnect' },
]

const isMonitored = (u: Switches) => u.login || u.connect || u.disconnect

export function NotificationsTab() {
  const [data, setData] = useState<NotificationOverview | null>(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  const load = () => api.getNotifications().then(setData).catch(e => setError(e.message))
  useEffect(() => { load() }, [])

  // Runs one change, then reloads what the server now holds.
  const run = async (what: () => Promise<unknown>, done: string) => {
    setError(''); setNotice('')
    try {
      await what()
      setNotice(done)
      await load()
      return true
    } catch (e: any) {
      setError(e.message ?? 'Failed')
      return false
    }
  }

  if (!data) return error ? <WarningCallout tone="error" title={error} /> : <p className="text-sm text-muted-foreground">Loading…</p>

  const unmonitoredAdmins = data.users.filter(u => u.is_admin && !isMonitored(u))
  const noRecipients = !data.admins.some(a => a.selected)

  return (
    <div className="space-y-6 max-w-3xl">
      {error && <WarningCallout tone="error" title={error} />}
      {notice && <WarningCallout tone="success" title={notice} />}
      {data.last_error && <WarningCallout tone="warn" title="Alerts are not getting through" description={data.last_error} />}
      {data.unknown && data.unknown.length > 0 && (
        <WarningCallout tone="warn" title="Some recipients are not in your ProIdentity organisation" description={data.unknown.join(', ')} />
      )}
      {data.enabled && noRecipients && <WarningCallout tone="warn" title="Alerts are on, but nobody is selected to receive them." />}
      {data.enabled && unmonitoredAdmins.length > 0 && (
        <WarningCallout
          tone="warn"
          title="Some full admins are not monitored"
          description={`About ${unmonitoredAdmins.map(u => u.username).join(', ')} you only hear when their 2FA or passkeys change, not about a denied sign-in approval, a lockout or a new address.`}
        />
      )}

      <Setup enabled={data.enabled} keyConfigured={data.key_configured} run={run} />
      <Recipients data={data} run={run} />
      <Monitoring users={data.users} run={run} />
      <Recent data={data} />
    </div>
  )
}

type Run = (what: () => Promise<unknown>, done: string) => Promise<boolean>

function Card({ title, hint, children }: { title: string; hint: string; children: React.ReactNode }) {
  return (
    <section className="rounded-xl border border-border bg-card p-4 space-y-3">
      <div>
        <h2 className="text-sm font-medium">{title}</h2>
        <p className="text-[11px] text-muted-foreground mt-0.5">{hint}</p>
      </div>
      {children}
    </section>
  )
}

function Setup({ enabled, keyConfigured, run }: { enabled: boolean; keyConfigured: boolean; run: Run }) {
  const [on, setOn] = useState(enabled)
  const [url, setUrl] = useState('')
  const [savedUrl, setSavedUrl] = useState('')
  const { confirm, confirmDialog } = useAdminConfirm()
  const [checks, setChecks] = useState<{ push: KeyCheck; notifications: KeyCheck } | null>(null)
  const [testing, setTesting] = useState(false)

  useEffect(() => { setOn(enabled) }, [enabled])
  useEffect(() => {
    api.getSettings().then(s => {
      const v = s.notifications_admin_url ?? ''
      setUrl(v); setSavedUrl(v)
    }).catch(() => {})
  }, [])

  const dirty = on !== enabled || url !== savedUrl

  const save = async (e: React.FormEvent) => {
    e.preventDefault()
    const payload: Record<string, string> = {}
    if (on !== enabled) payload.notifications_enabled = on ? 'true' : 'false'
    if (url !== savedUrl) payload.notifications_admin_url = url
    const proof = await confirm('security_settings', 'Save the alert setup.')
    if (!proof) return
    if (await run(() => api.updateSettings({ ...payload, ...proof } as Record<string, string>), 'Saved.')) setSavedUrl(url)
  }

  const test = async () => {
    setTesting(true)
    try { setChecks(await api.testProIdentity()) } catch (e: any) { setChecks({ push: { ok: false, message: e.message }, notifications: { ok: false, message: e.message } }) }
    finally { setTesting(false) }
  }

  return (
    <Card title="Setup" hint="Alerts arrive in the Inbox of the ProIdentity app. Names, email and IP addresses and device names are sent to ProIdentity.">
      <form onSubmit={save} className="space-y-3">
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={on} onChange={e => setOn(e.target.checked)} />
          Send alerts
        </label>
        <p className="text-[11px] text-muted-foreground">
          {keyConfigured
            ? 'Uses the ProIdentity API key saved under Settings, the same one as for push approval. The key needs the notifications capability.'
            : 'No ProIdentity API key is saved yet. Add it under Settings: it is the same one as for push approval.'}
        </p>
        <div className="space-y-1">
          <Label htmlFor="notify-url" className="text-xs">Address of this admin page, linked from alerts (optional)</Label>
          <Input id="notify-url" className="font-mono text-sm" value={url} onChange={e => setUrl(e.target.value)} placeholder="https://vpn.example.com" />
        </div>
        <div className="flex gap-2 justify-end">
          <Button type="button" variant="ghost" onClick={test} disabled={testing}><PlugZap className="w-4 h-4" /> {testing ? 'Testing…' : 'Test connection'}</Button>
          <Button type="submit" disabled={!dirty}><Save className="w-4 h-4" /> Save setup</Button>
        </div>
        {checks && (
          <div className="text-xs space-y-1">
            <p>Push approval: <StatusPill kind={checks.push.ok ? 'ok' : 'down'} label={checks.push.ok ? 'OK' : 'Problem'} /> {checks.push.message}</p>
            <p>Notifications: <StatusPill kind={checks.notifications.ok ? 'ok' : 'down'} label={checks.notifications.ok ? 'OK' : 'Problem'} /> {checks.notifications.message}</p>
          </div>
        )}
      </form>
      {confirmDialog}
    </Card>
  )
}

function Recipients({ data, run }: { data: NotificationOverview; run: Run }) {
  const saved = useMemo(() => data.admins.filter(a => a.selected).map(a => a.id).sort(), [data])
  const [chosen, setChosen] = useState<string[]>(saved)
  const { confirm, confirmDialog } = useAdminConfirm()
  useEffect(() => { setChosen(saved) }, [saved])
  const dirty = [...chosen].sort().join() !== saved.join()

  return (
    <Card title="Who is alerted" hint="One list for the whole server. Only full admins can be chosen. Each must be a member of your ProIdentity organisation with the same email address.">
      <div className="space-y-1.5">
        {data.admins.map(a => (
          <label key={a.id} className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={chosen.includes(a.id)} disabled={!a.email}
              onChange={e => setChosen(c => e.target.checked ? [...c, a.id] : c.filter(id => id !== a.id))} />
            <span>{a.username}</span>
            <span className="text-muted-foreground text-xs">{a.email || 'no email address'}</span>
          </label>
        ))}
      </div>
      <div className="flex gap-2 justify-end">
        <Button variant="ghost" disabled={dirty || saved.length === 0}
          onClick={() => run(() => api.testNotification(), 'Test alert sent. Check the ProIdentity app.')}>
          <Send className="w-4 h-4" /> Send test alert
        </Button>
        <Button disabled={!dirty} onClick={async () => {
          const proof = await confirm('alert_recipients', 'Change who receives alerts.')
          if (proof) run(() => api.setNotificationRecipients(chosen, proof), 'Recipients saved.')
        }}>
          <Save className="w-4 h-4" /> Save recipients
        </Button>
      </div>
      {confirmDialog}
    </Card>
  )
}

function Monitoring({ users, run }: { users: MonitoredUser[]; run: Run }) {
  const [filter, setFilter] = useState('')
  const { confirm, confirmDialog } = useAdminConfirm()
  const shown = users.filter(u => u.username.toLowerCase().includes(filter.toLowerCase()))
  const off: Switches = { login: false, connect: false, disconnect: false }

  // Ending monitoring also ends security alerts.
  const stop = async (ids: string[], names: string) => {
    const proof = await confirm('stop_monitoring', `Stop monitoring ${names}. Their security alerts end too, and the recipients are told.`)
    if (proof) run(() => api.setMonitoring(ids, off, proof), 'Monitoring stopped.')
  }

  // Turning anything off has to be confirmed, turning it on doesn't.
  const change = async (u: MonitoredUser, key: keyof Switches, value: boolean) => {
    const next = { login: u.login, connect: u.connect, disconnect: u.disconnect, [key]: value }
    if (!isMonitored(next)) return stop([u.id], u.username)
    const label = SWITCHES.find(s => s.key === key)?.label.toLowerCase()
    const proof = value ? {} : await confirm('stop_monitoring', `Turn off ${label} alerts for ${u.username}. The recipients are told.`)
    if (proof) run(() => api.setMonitoring([u.id], next, proof), `Saved for ${u.username}.`)
  }

  // Leaves disconnect alerts as they are, so that nothing is turned off by it.
  const monitorAll = async () => {
    for (const disconnect of [false, true]) {
      const ids = shown.filter(u => u.disconnect === disconnect).map(u => u.id)
      if (ids.length > 0) await api.setMonitoring(ids, { login: true, connect: true, disconnect })
    }
  }

  return (
    <Card title="Monitored users" hint="All off by default. Switch on what you want to hear about. A user with any switch on is monitored, and only monitored users cause security alerts: denied approvals, lockouts, repeated failures, roles, 2FA and password changes, new devices. A new full admin is always reported, and so are 2FA and passkey changes of full admins.">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[12rem]">
          <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-muted-foreground" />
          <Input className="pl-8" placeholder="Filter users" aria-label="Filter users" value={filter} onChange={e => setFilter(e.target.value)} />
        </div>
        <Button variant="ghost" size="sm" disabled={shown.length === 0}
          onClick={() => run(monitorAll, `Sign-in and connect alerts on for ${shown.length} users.`)}>
          Monitor all shown
        </Button>
        <Button variant="ghost" size="sm" disabled={!shown.some(isMonitored)}
          onClick={() => stop(shown.filter(isMonitored).map(u => u.id), `${shown.filter(isMonitored).length} users`)}>
          Stop all shown
        </Button>
      </div>

      {confirmDialog}

      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-[11px] text-muted-foreground">
              <th className="py-1.5 font-medium">User</th>
              {SWITCHES.map(s => <th key={s.key} className="py-1.5 px-2 font-medium text-center">{s.label}</th>)}
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {shown.map(u => (
              <tr key={u.id}>
                <td className="py-1.5">{u.username}{u.is_admin && <span className="ml-2 text-[11px] text-muted-foreground">full admin</span>}</td>
                {SWITCHES.map(s => (
                  <td key={s.key} className="py-1.5 px-2 text-center">
                    <input type="checkbox" aria-label={`${s.label} alerts for ${u.username}`} checked={u[s.key]} onChange={e => change(u, s.key, e.target.checked)} />
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
        {shown.length === 0 && <p className="text-sm text-muted-foreground py-3">No users match.</p>}
      </div>
    </Card>
  )
}

function Recent({ data }: { data: NotificationOverview }) {
  return (
    <Card title="Recent alerts" hint="The last 50. Repeats of the same event are gathered into one message every 10 minutes.">
      {data.recent.length === 0 ? <p className="text-sm text-muted-foreground">None yet.</p> : (
        <ul className="divide-y divide-border">
          {data.recent.map(r => (
            <li key={r.id} className="py-2 text-sm flex flex-wrap items-center gap-x-3 gap-y-1">
              <StatusPill kind={r.state === 'sent' ? 'ok' : r.state === 'failed' ? 'down' : 'idle'} label={r.state} />
              <span className="flex-1 min-w-[10rem]">{r.title}{r.extra_count > 0 && ` (+${r.extra_count})`}</span>
              <span className="text-[11px] text-muted-foreground">{new Date(r.created_at).toLocaleString()}</span>
              {r.error && <span className="basis-full text-[11px] text-muted-foreground">{r.error}</span>}
            </li>
          ))}
        </ul>
      )}
    </Card>
  )
}
