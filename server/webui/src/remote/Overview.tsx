import { useCallback, useEffect, useState } from 'react'
import { AlertTriangle, Check, X } from 'lucide-react'
import { PageHeader } from '@/components/PageHeader'
import { StatusPill } from '@/components/StatusPill'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { cn } from '@/lib/utils'
import { remoteApi, type Need, type Outside as OutsideState, type Switch } from './api'
import { Problem, SWITCHED, time, useFresh } from './parts'
import Scanner from './Scanner'

const NEEDS: Record<string, string> = {
  https: 'This page is open with https',
  admin: 'You sign in with a second factor',
  address: 'The computers find this server',
  port: 'The port is free',
  disk: 'There is room for recordings',
  containers: 'The containers run',
  filter: 'In the VPN, only people with rights reach it',
  agents: 'The programs for your computers came with this server',
}

/** Where a full admin switches remote management on and off. The server looks itself at everything that is needed. */
export default function Overview() {
  const [port, setPort] = useState('')
  const [asked, setAsked] = useState('') // the port that the server has looked at
  const load = useCallback(() => remoteApi.switch(asked), [asked])
  const [x, error, reload] = useFresh(load, true)
  const [chosen, setChosen] = useState<string[] | null>(null)
  const [wide, setWide] = useState<boolean | null>(null)
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState('')
  const [ending, setEnding] = useState(false)

  useEffect(() => {
    const timer = setTimeout(() => setAsked(port), 400)
    return () => clearTimeout(timer)
  }, [port])
  if (!x) return <div className="p-6 max-w-3xl mx-auto" data-page="proidentity-remote-pages"><Problem text={error} /></div>

  const off = x.state === 'off'
  const addresses = chosen ?? (x.addresses.filter(a => x.found.includes(a)).length ? x.addresses.filter(a => x.found.includes(a)) : x.found.slice(0, 1))
  const number = Number(port || x.port)
  const missing = x.needs.some(n => n.must && !n.ok)
  const local = x.found.length > 0 // otherwise it has only a public IP address
  const outside = !local || (wide ?? x.internet)
  const act = async (what: () => Promise<unknown>) => {
    setBusy(true)
    setProblem('')
    try {
      await what()
      window.dispatchEvent(new Event(SWITCHED))
      setEnding(false)
    } catch (e) {
      setProblem(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
      reload()
    }
  }

  return (
    <div className="p-6 max-w-3xl mx-auto" data-page="proidentity-remote-pages">
      <PageHeader title="Remote management"
        description="Your admins open screens, terminals and files of your computers in the Access app. They confirm every connection with a security key (YubiKey) or the code from the phone, and each one is recorded."
        actions={off ? <StatusPill kind="warn" label="Beta, switched off" /> : <><StatusPill kind="warn" label="Beta" /><Button variant="outline" onClick={() => setEnding(true)}>Switch off</Button></>} />
      <p className="mb-6 text-sm text-muted-foreground">
        This is a beta: no outside company has tested its security yet. {off && 'Nothing of it runs until you switch it on here. '}
        <a className="text-primary hover:underline" href="https://access.proidentity.cloud/wiki/" target="_blank" rel="noopener noreferrer">Guide</a>
      </p>
      <Problem text={error} />
      {!ending && <Problem text={problem} />}
      {off ? null : <State x={x} />}
      <section className="rounded-xl border border-border bg-card p-5">
        <h2 className="text-sm font-semibold">{off ? 'What it needs' : 'What it goes on needing'}</h2>
        <ul className="mt-3 divide-y divide-border">{x.needs.map(n => <Line key={n.what} need={n} on={!off} />)}</ul>
      </section>
      {x.state === 'on' && !x.paused && <Outside x={x.outside} reload={reload} />}
      {x.state === 'on' && !x.paused && <Scanner />}
      {off && local && !x.needs.some(n => n.what === 'containers') && (
        <section className="mt-6 rounded-xl border border-border bg-card p-5 space-y-4">
          <fieldset>
            <legend className="text-sm font-semibold">Where your computers reach this server</legend>
            <div className="mt-2 flex flex-wrap gap-x-6 gap-y-2 text-sm">
              {x.found.map(a => (
                <label key={a} className="flex items-center gap-2">
                  <input type="checkbox" checked={addresses.includes(a)} onChange={e => setChosen(e.target.checked ? [...addresses, a] : addresses.filter(o => o !== a))} />
                  {a}
                </label>
              ))}
            </div>
          </fieldset>
          <label className="flex items-center gap-3 text-sm">
            <span className="font-medium">Port</span>
            <Input className="w-28" inputMode="numeric" placeholder={String(x.port)} value={port} onChange={e => setPort(e.target.value.replace(/\D/g, '').slice(0, 5))} />
          </label>
        </section>
      )}
      {off && (
        <>
          {local && (
            <label className="mt-6 flex items-start gap-2 text-sm">
              <input type="checkbox" className="mt-1" checked={outside} onChange={e => setWide(e.target.checked)} />
              <span><span className="font-medium">You or your computers also connect over the internet</span><br />
                <span className="text-muted-foreground">For a server that has only a public IP address, home offices and branches. Not needed for whoever uses your VPN.</span></span>
            </label>
          )}
          {outside && x.outside.lacks && <p className="mt-3 text-sm font-medium">{x.outside.lacks}.</p>}
          <p className="mt-6 text-sm text-muted-foreground">
            {local && <>If this server has a firewall, open port {number} there, TCP, for your own network. It isn't for the internet. </>}
            {outside && <>{local ? 'For the internet open' : 'If this server or its provider has a firewall, open'} UDP port {x.outside.port}{local && ', also at your provider or in your router'}.</>}
          </p>
          <Button className="mt-4" disabled={busy || missing || outside && !!x.outside.lacks || local && addresses.length === 0} onClick={() => act(() => remoteApi.on(local ? addresses : [], number, outside))}>Switch on</Button>
          {missing && <p className="mt-2 text-xs text-muted-foreground">First put right what is marked above. This page looks again by itself.</p>}
        </>
      )}
      <Dialog open={ending} onOpenChange={open => { if (!busy) setEnding(open) }}>
        <DialogContent aria-describedby={undefined}>
          <DialogHeader><DialogTitle>Switch off remote management?</DialogTitle></DialogHeader>
          <p className="text-sm text-foreground/85">All connections end at once, and nobody reaches a computer until somebody switches it on again. People, computers and recordings stay. The VPN goes on.</p>
          <Problem text={problem} />
          <DialogFooter>
            <Button variant="ghost" disabled={busy} onClick={() => setEnding(false)}>Cancel</Button>
            <Button variant="destructive" disabled={busy} onClick={() => act(remoteApi.off)}>Switch off</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}

function State({ x }: { x: Switch }) {
  const next = {
    off: '',
    on: 'Everything about people and computers is done in the Access app.',
    setup: 'Now open Remote management in the ProIdentity Access app, with your security key (YubiKey) or your phone at hand. There you set it up once.',
    confirm: 'One step is left: the Access app of the person who has set it up shows a line. Run it on this server.',
  }[x.state]
  return (
    <section className={cn('mb-6 rounded-xl border p-5 text-sm', x.paused ? 'border-warning/30 bg-warning/10' : 'border-border bg-card')}>
      <div className="flex items-center gap-3">
        <StatusPill kind={x.paused ? 'warn' : 'ok'} label={x.paused ? 'Paused' : 'On'} />
        <span className="text-muted-foreground">{x.addresses.length ? `${x.addresses.join(', ')}, port ${x.port}` : 'Over the internet and your VPN'}</span>
      </div>
      <p className="mt-3">{x.paused ? <>It is switched on, but nothing works now: {x.paused}</> : next}</p>
    </section>
  )
}

/** Home offices, and branches without a VPN. They come through a port of their own. */
function Outside({ x, reload }: { x: OutsideState; reload: () => void }) {
  const [address, setAddress] = useState('')
  const [changing, setChanging] = useState(false)
  const [ending, setEnding] = useState(false)
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState('')
  const set = async (on: boolean) => {
    setBusy(true)
    setProblem('')
    try {
      await remoteApi.outside(on, address || x.address)
      setChanging(false)
      setEnding(false)
    } catch (e) {
      setProblem(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
      reload()
    }
  }
  return (
    <section className="mt-6 rounded-xl border border-border bg-card p-5 text-sm">
      <div className="flex items-center gap-3">
        <h2 className="font-semibold">{x.to ? 'Computers outside your network' : 'Over the internet'}</h2>
        <StatusPill kind={!x.on ? 'idle' : x.ready ? 'ok' : 'warn'} label={!x.on ? 'Off' : x.ready ? 'On' : 'Not reachable'} />
        {x.on && <Button variant="outline" size="sm" className="ml-auto" onClick={() => setEnding(true)}>Close the port</Button>}
      </div>
      {!x.on && <p className="mt-3 text-muted-foreground">{x.to
        ? 'For home offices, branches without your VPN, and admins on the way. They come through one port of their own, and reach nothing else in your network.'
        : 'This server has only a public IP address. Without this port computers and admins reach it only over your VPN.'}</p>}
      {!ending && <div className="mt-3 empty:hidden"><Problem text={problem} /></div>}
      {x.lacks && <p className="mt-3 font-medium">{x.lacks}.</p>}
      {x.on && x.ready && <p className="mt-3 font-medium">{x.to
        ? `In your router, forward UDP port ${x.port} to ${x.to}. If this server or its provider has a firewall, open the port there, too.`
        : `If this server or its provider has a firewall, open UDP port ${x.port} there.`}</p>}
      {x.on && x.ready && (
        <p className="mt-1 text-muted-foreground">
          {x.last ? `A computer has last come through ${time(x.last)}.` : 'No computer has come through yet.'}
        </p>
      )}
      {x.on && !changing && (
        <p className="mt-3">They find this server at <span className="font-medium">{x.address}</span>. <button className="underline underline-offset-2" onClick={() => { setAddress(x.address); setChanging(true) }}>Change</button></p>
      )}
      {(changing || !x.on && x.ready) && (
        <form className="mt-3 flex flex-wrap items-end gap-3" onSubmit={e => { e.preventDefault(); set(true) }}>
          <label className="min-w-64 flex-1">
            <span className="font-medium">Where they find this server</span>
            <Input className="mt-1.5" placeholder="vpn.example.com:51850" value={changing || address ? address : x.address} onChange={e => setAddress(e.target.value.trim())} />
          </label>
          {changing && <Button type="button" variant="ghost" disabled={busy} onClick={() => setChanging(false)}>Cancel</Button>}
          <Button type="submit" variant="outline" disabled={busy || !(address || x.address)}>{changing ? 'Save' : 'Open the port'}</Button>
        </form>
      )}
      {!x.on && x.ready && <p className="mt-2 text-xs text-muted-foreground">The first installer for them opens it, too.</p>}
      <Dialog open={ending} onOpenChange={open => { if (!busy) setEnding(open) }}>
        <DialogContent aria-describedby={undefined}>
          <DialogHeader><DialogTitle>Close the port for computers outside?</DialogTitle></DialogHeader>
          <p className="text-sm text-foreground/85">Their connections end at once. When you open it again, they come back by themselves.{!x.to && ' Until then computers and admins reach this server only over your VPN.'}</p>
          <Problem text={problem} />
          <DialogFooter>
            <Button variant="ghost" disabled={busy} onClick={() => setEnding(false)}>Cancel</Button>
            <Button variant="destructive" disabled={busy} onClick={() => set(false)}>Close the port</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </section>
  )
}

function Line({ need, on }: { need: Need; on: boolean }) {
  const Icon = need.ok ? Check : need.must ? X : AlertTriangle
  return (
    <li className="flex gap-3 py-2.5 text-sm">
      <Icon aria-label={need.ok ? 'Yes' : 'No'} className={cn('mt-0.5 w-4 h-4 shrink-0', need.ok ? 'text-success' : need.must ? 'text-destructive' : 'text-warning')} />
      <div className="min-w-0">
        <p>{on && need.what === 'port' ? 'The port is open' : NEEDS[need.what] ?? need.what}{need.ok && need.is && need.is !== 'yes' && <span className="text-muted-foreground">: {need.is}</span>}</p>
        {!need.ok && <p className="mt-0.5 text-muted-foreground break-words">Now: {need.is}.</p>}
        {need.do && <p className="mt-0.5 font-medium break-words">{need.do}.</p>}
      </div>
    </li>
  )
}
