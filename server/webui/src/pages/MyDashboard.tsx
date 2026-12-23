import { useEffect, useState } from 'react'
import { Navigate } from 'react-router-dom'
import { api, type DashboardPayload } from '../api/client'
import { DashboardView } from '@/components/dashboard/DashboardView'
import { Alert, AlertDescription } from '@/components/ui/alert'

/** The dashboards assigned to the signed-in person. */
export default function MyDashboard() {
  const [payload, setPayload] = useState<DashboardPayload | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    let version = ''
    const load = () => api.myDashboards()
      .then(p => { if (p.version !== version) { version = p.version; setPayload(p) } })
      .catch(e => setError(e.message))
    load()
    const onFocus = () => load()
    window.addEventListener('focus', onFocus)
    const timer = setInterval(load, 5 * 60 * 1000)
    return () => { window.removeEventListener('focus', onFocus); clearInterval(timer) }
  }, [])

  if (payload && payload.dashboards.length === 0) return <Navigate to="/" replace />
  return (
    <div className="p-6 max-w-6xl mx-auto space-y-4">
      <h1 className="text-2xl font-semibold">Dashboard</h1>
      {error && <Alert variant="destructive"><AlertDescription>{error}</AlertDescription></Alert>}
      {payload && <DashboardView payload={payload} />}
    </div>
  )
}
