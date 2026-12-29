import { useEffect, lazy, Suspense } from 'react'
import { Routes, Route, Navigate, useNavigate } from 'react-router-dom'
import { useAuthStore, useHasPerm } from './stores/useAuthStore'
import { api } from './api/client'
import Layout from './components/Layout'
import Login from './pages/Login'
import Overview from './pages/Overview'
import Access from './pages/Access'
import ServersList from './pages/ServersList'
import OpenVPN from './pages/OpenVPN'
import WireGuardProfiles from './pages/WireGuardProfiles'
import ServerDetail from './pages/ServerDetail'
import System from './pages/System'
import Sessions from './pages/Sessions'
import ConnectionHistory from './pages/ConnectionHistory'
import Profile from './pages/Profile'
import StoredProfiles from './pages/StoredProfiles'
import AccountSetup from './pages/AccountSetup'
import Dashboards from './pages/Dashboards'
import MyDashboard from './pages/MyDashboard'
import { useRemotePages } from '@remote'

// Topology pulls in @xyflow/react + dagre — lazy-load so the main bundle stays slim.
const Topology = lazy(() => import('./pages/Topology'))

function RequireAuth({ children }: { children: React.ReactNode }) {
  const token = useAuthStore(s => s.token)
  const ready = useAuthStore(s => s.ready)
  if (!ready) return null
  if (!token) return <Navigate to="/login" replace />
  return <>{children}</>
}

function RequirePerm({ perm, children }: { perm: string; children: React.ReactNode }) {
  const ready = useAuthStore(s => s.ready)
  const allowed = useHasPerm(perm)
  if (!ready) return null
  if (!allowed) return <Navigate to="/" replace />
  return <>{children}</>
}

function RequireAdmin({ children }: { children: React.ReactNode }) {
  const user = useAuthStore(s => s.user)
  const ready = useAuthStore(s => s.ready)
  if (!ready) return null
  if (!user?.is_admin) return <Navigate to="/" replace />
  return <>{children}</>
}

export default function App() {
  const { token, user, setAuth, logout } = useAuthStore()
  const navigate = useNavigate()
  const remotePages = useRemotePages(user?.id ?? '')

  useEffect(() => {
    if (!token) return
    api.me().then(u => setAuth(token, u)).catch(() => { logout(); navigate('/login') })
    // Setup can become due while signed in: the admin turned on required 2FA
    // or reset this account's password or 2FA.
    api.setupStatus().then(s => { if (s.required) navigate('/setup', { replace: true }) }).catch(() => {})
  }, [token])

  useEffect(() => {
    const onSetup = () => { if (window.location.pathname !== '/setup') navigate('/setup', { replace: true }) }
    // Without this, every page would just look empty.
    const onSignedOut = () => { logout(); navigate('/login', { replace: true }) }
    window.addEventListener('setup-required', onSetup)
    window.addEventListener('signed-out', onSignedOut)
    return () => {
      window.removeEventListener('setup-required', onSetup)
      window.removeEventListener('signed-out', onSignedOut)
    }
  }, [navigate, logout])

  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/setup" element={<RequireAuth><AccountSetup /></RequireAuth>} />
      <Route path="/" element={<RequireAuth><Layout remotePages={remotePages} /></RequireAuth>}>
        <Route index element={<Overview />} />
        <Route path="profile" element={<Profile />} />
        <Route path="dashboard" element={<MyDashboard />} />
        <Route path="sessions" element={<Sessions />} />

        <Route path="access" element={<RequireAdmin><Access /></RequireAdmin>} />
        <Route path="servers" element={<RequireAdmin><ServersList /></RequireAdmin>} />
        <Route path="servers/:id" element={<RequireAdmin><ServerDetail /></RequireAdmin>} />
        <Route path="openvpn" element={<RequireAdmin><OpenVPN /></RequireAdmin>} />
        <Route path="wireguard-profiles" element={<RequireAdmin><WireGuardProfiles /></RequireAdmin>} />
        <Route path="stored-profiles" element={<RequireAdmin><StoredProfiles /></RequireAdmin>} />
        <Route path="topology" element={<RequireAdmin><Suspense fallback={<div className="p-6 text-sm text-muted-foreground">Loading topology…</div>}><Topology /></Suspense></RequireAdmin>} />
        <Route path="connection-history" element={<RequireAdmin><ConnectionHistory /></RequireAdmin>} />
        <Route path="system" element={<RequireAdmin><System /></RequireAdmin>} />
        <Route path="dashboards" element={<RequirePerm perm="dashboards.manage"><Dashboards /></RequirePerm>} />

        {remotePages.map(p => <Route key={p.path} path={p.path} element={p.element} />)}

        {/* Legacy redirects — preserve old deep links */}
        <Route path="users" element={<Navigate to="/access#people" replace />} />
        <Route path="groups" element={<Navigate to="/access#roles" replace />} />
        <Route path="resources" element={<Navigate to="/access#resources" replace />} />
        <Route path="resource-groups" element={<Navigate to="/access#resources" replace />} />
        <Route path="user-configs" element={<Navigate to="/servers" replace />} />
        <Route path="installations" element={<Navigate to="/servers" replace />} />
        <Route path="settings" element={<Navigate to="/system" replace />} />
      </Route>
    </Routes>
  )
}
