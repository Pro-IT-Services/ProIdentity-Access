import { useEffect, useState } from 'react'
import { KeyRound, MonitorCog, Package, Power, RefreshCw, Server } from 'lucide-react'
import type { ApiKeyNote as noteOff, RemotePage, useRemotePages as off } from '../remote-off'
import { remoteApi, type PhoneState } from './api'
import Connections from './Connections'
import Devices from './Devices'
import Installers from './Installers'
import Overview from './Overview'
import People from './People'
import { ALERTS_SEEN, SWITCHED, useFresh } from './parts'
import Updates from './Updates'

// Somebody can switch remote management on or off, or change the rights, at any time.
const ASK_EVERY_MS = 60_000

const first: RemotePage = { path: 'remote', group: 'Remote management', label: 'On and off', icon: Power, element: <Overview /> }

const pages = (alerts: number): RemotePage[] => [
  first,
  { path: 'remote/devices', group: 'Remote management', label: 'Remote devices', icon: Server, element: <Devices /> },
  { path: 'remote/installers', group: 'Remote management', label: 'Installers', icon: Package, element: <Installers /> },
  { path: 'remote/updates', group: 'Remote management', label: 'Updates', icon: RefreshCw, element: <Updates /> },
  { path: 'remote/people', group: 'Remote management', label: 'People and rights', icon: KeyRound, element: <People /> },
  { path: 'remote/connections', group: 'Remote management', label: alerts ? `Connections (${alerts})` : 'Connections', icon: MonitorCog, element: <Connections /> },
]

/** The pages of remote management that this person may open. See ../remote-off.tsx. */
export const useRemotePages: typeof off = user => {
  const [may, setMay] = useState(false)
  const [on, setOn] = useState(false)
  const [alerts, setAlerts] = useState(0)
  useEffect(() => {
    setMay(false)
    setAlerts(0)
    if (!user) return
    const ask = async () => {
      const s = await remoteApi.status()
      setMay(s.permissions?.includes('remote.panel') ?? false)
      setOn(s.state === 'on')
      if (s.state === 'on' && s.permissions?.includes('remote.panel')) setAlerts((await remoteApi.alerts())?.length ?? 0)
    }
    const again = () => { ask().catch(() => {}) }
    again()
    const timer = setInterval(again, ASK_EVERY_MS)
    for (const e of [ALERTS_SEEN, SWITCHED]) window.addEventListener(e, again)
    return () => { clearInterval(timer); for (const e of [ALERTS_SEEN, SWITCHED]) window.removeEventListener(e, again) }
  }, [user])
  return !may ? [] : on ? pages(alerts) : [first]
}

const PHONES: Record<PhoneState, string> = {
  'no-key': 'enter a key first. It needs the rights "Signed approvals" and "Approval keys" in ProIdentity\'s panel, and the protection "Extra".',
  ready: 'ready.',
  rights: 'give this key the rights "Signed approvals" and "Approval keys" in ProIdentity\'s panel, and the protection "Extra".',
  refused: 'ProIdentity refuses this key or this server. See the protection of the key below.',
  away: 'ProIdentity doesn\'t answer now.',
}

/** Whether the key can also ask phones for remote management. Nothing while that isn't set up. */
export const ApiKeyNote: typeof noteOff = ({ saved }) => {
  const [state, , reload] = useFresh(remoteApi.phones, false)
  useEffect(() => { if (saved) reload() }, [saved, reload])
  if (!state) return null
  return (
    <p data-page="proidentity-remote-pages" className={`mt-1.5 text-[11px] ${state.state === 'ready' ? 'text-muted-foreground' : 'text-warning'}`}>
      Approving remote connections on the phone: {PHONES[state.state]}
    </p>
  )
}
