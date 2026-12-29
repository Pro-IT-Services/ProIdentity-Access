import { Outlet, NavLink, useNavigate, useLocation, Link } from 'react-router-dom'
import { useAuthStore } from '../stores/useAuthStore'
import { api } from '../api/client'
import {
  LayoutDashboard, Globe, Settings, LogOut,
  Activity, BookOpen, ExternalLink, User, Users, Network, History, FileKey, FileLock2, Boxes, Server, KeyRound, LayoutGrid, LayoutTemplate,
} from 'lucide-react'
import { useEffect, useState } from 'react'
import { cn } from '@/lib/utils'
import { ThemeToggle } from './ThemeToggle'
import type { RemotePage } from '@remote'

interface NavGroup {
  label?: string
  items: NavItemDef[]
}
interface NavItemDef {
  to: string
  label: string
  icon: React.ElementType
  exact?: boolean
  /** Show if the user holds ANY of these permissions (or is_admin). */
  anyPerm?: string[]
  /** Show only to people with a dashboard assigned. */
  needsDashboard?: boolean
  /** Sub-items shown indented under this one (e.g. the Access tabs). */
  children?: { to: string; label: string; icon: React.ElementType }[]
}

const NAV: NavGroup[] = [
  {
    items: [
      { to: '/', label: 'Overview', icon: LayoutDashboard, exact: true },
      { to: '/dashboard', label: 'Dashboard', icon: LayoutGrid, needsDashboard: true },
      { to: '/sessions', label: 'My Sessions', icon: Activity },
    ],
  },
  {
    label: 'Manage',
    items: [
      {
        to: '/access', label: 'Access', icon: Users, anyPerm: ['users.manage', 'resources.manage'],
        children: [
          { to: '/access#people', label: 'People', icon: Users },
          { to: '/access#resources', label: 'Resources', icon: Server },
          { to: '/access#bundles', label: 'Bundles', icon: Boxes },
        ],
      },
      { to: '/servers', label: 'VPN Servers', icon: Globe, anyPerm: ['servers.manage'] },
      { to: '/dashboards', label: 'Dashboards', icon: LayoutTemplate, anyPerm: ['dashboards.manage'] },
      { to: '/openvpn', label: 'Shared OpenVPN profiles', icon: FileKey, anyPerm: ['openvpn.manage'] },
      { to: '/wireguard-profiles', label: 'Assigned WireGuard profiles', icon: KeyRound, anyPerm: ['wgprofiles.manage'] },
      { to: '/stored-profiles', label: 'Stored WireGuard Profiles', icon: FileLock2, anyPerm: ['users.manage', 'servers.manage'] },
      { to: '/topology', label: 'Topology', icon: Network, anyPerm: ['topology.read'] },
      { to: '/connection-history', label: 'Connection History', icon: History, anyPerm: ['sessions.manage'] },
      { to: '/system', label: 'System', icon: Settings, anyPerm: ['system.settings', 'roles.manage', 'audit.read', 'denials.read', 'diagnostics.read', 'users.manage', 'sessions.manage'] },
    ],
  },
]

function visible(user: { is_admin: boolean; permissions?: string[] } | null, item: NavItemDef): boolean {
  if (!item.anyPerm) return true
  if (!user) return false
  if (user.is_admin) return true
  return item.anyPerm.some(p => user.permissions?.includes(p))
}

function NavItem({ to, label, icon: Icon, exact }: { to: string; label: string; icon: React.ElementType; exact?: boolean }) {
  return (
    <NavLink
      to={to}
      end={exact}
      className={({ isActive }) =>
        cn(
          'group flex items-center gap-3 px-3 py-2 rounded-md text-sm transition-colors duration-150 cursor-pointer',
          isActive
            ? 'bg-primary/15 text-primary font-medium'
            : 'text-muted-foreground hover:text-foreground hover:bg-secondary'
        )
      }
    >
      {({ isActive }) => (
        <>
          <Icon className={cn('w-4 h-4 shrink-0', isActive ? 'text-primary' : 'text-muted-foreground group-hover:text-foreground')} />
          <span className="flex-1">{label}</span>
        </>
      )}
    </NavLink>
  )
}

function SubNavItem({ to, label, icon: Icon }: { to: string; label: string; icon: React.ElementType }) {
  const location = useLocation()
  const [path, hash] = to.split('#')
  const current = location.hash.replace('#', '') || 'people'
  const isActive = location.pathname === path && current === hash
  return (
    <Link
      to={to}
      className={cn(
        'group flex items-center gap-2.5 pl-3 pr-3 py-1.5 rounded-md text-[13px] transition-colors duration-150 cursor-pointer',
        isActive
          ? 'text-primary font-medium bg-primary/10'
          : 'text-muted-foreground hover:text-foreground hover:bg-secondary',
      )}
    >
      <Icon className={cn('w-3.5 h-3.5 shrink-0', isActive ? 'text-primary' : 'text-muted-foreground group-hover:text-foreground')} />
      <span className="flex-1">{label}</span>
    </Link>
  )
}

export default function Layout({ remotePages }: { remotePages: RemotePage[] }) {
  const { user, logout } = useAuthStore()
  const navigate = useNavigate()
  const [hasDashboard, setHasDashboard] = useState(false)
  const nav: NavGroup[] = remotePages.length === 0 ? NAV
    : [...NAV, { label: remotePages[0].group, items: remotePages.map(p => ({ to: `/${p.path}`, label: p.label, icon: p.icon })) }]
  useEffect(() => {
    if (!user) return
    api.myDashboards().then(p => setHasDashboard(p.dashboards.length > 0)).catch(() => setHasDashboard(false))
  }, [user?.id])
  const handleLogout = () => {
    // End the token on the server too; signing out here must not wait for it.
    api.logout().catch(() => {}).finally(logout)
    navigate('/login')
  }

  return (
    <div className="flex h-screen overflow-hidden bg-background text-foreground">
      <aside className="w-60 flex-shrink-0 flex flex-col border-r border-border bg-card/40">
        <Link to="/" className="px-4 py-4 border-b border-border flex items-center gap-3 hover:bg-secondary/40 transition-colors">
          <div className="w-9 h-9 rounded-lg bg-primary/15 border border-primary/25 flex items-center justify-center text-primary">
            <svg width="18" height="18" viewBox="0 0 256 256" fill="none" stroke="currentColor" strokeLinecap="round" strokeLinejoin="round">
              <polygon points="178,128 153,171.3 103,171.3 78,128 103,84.7 153,84.7" strokeWidth="8"/>
              <line x1="178" y1="128" x2="192.2" y2="199.3" strokeWidth="6"/>
              <line x1="153" y1="171.3" x2="98.3" y2="219.3" strokeWidth="6"/>
              <line x1="103" y1="171.3" x2="34.1" y2="148" strokeWidth="6"/>
              <line x1="78" y1="128" x2="63.8" y2="56.7" strokeWidth="6"/>
              <line x1="103" y1="84.7" x2="157.7" y2="36.7" strokeWidth="6"/>
              <line x1="153" y1="84.7" x2="221.9" y2="108" strokeWidth="6"/>
              <circle cx="128" cy="128" r="11" fill="currentColor"/>
            </svg>
          </div>
          <div className="leading-tight">
            <p className="text-sm font-semibold">ProIdentity Access</p>
          </div>
        </Link>

        <nav className="flex-1 overflow-y-auto px-3 py-3 scrollbar-thin">
          {nav.map((group, gi) => {
            const items = group.items.filter(it => visible(user, it) && (!it.needsDashboard || hasDashboard))
            if (items.length === 0) return null
            return (
              <div key={gi} className={gi > 0 ? 'mt-4' : ''}>
                {group.label && (
                  <p className="px-3 mb-1 text-[10px] font-semibold uppercase tracking-widest text-muted-foreground/70">
                    {group.label}
                  </p>
                )}
                <div className="space-y-0.5">
                  {items.map(it => (
                    <div key={it.to}>
                      <NavItem {...it} />
                      {it.children && (
                        <div className="ml-5 mt-0.5 mb-1 pl-2 border-l border-border space-y-0.5">
                          {it.children.map(c => <SubNavItem key={c.to} {...c} />)}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )
          })}
        </nav>

        <div className="px-3 pb-2">
          <p className="px-3 mb-1 text-[10px] font-semibold uppercase tracking-widest text-muted-foreground/70">Account</p>
          <NavItem to="/profile" label="Profile & 2FA" icon={User} />
          <a href="https://access.proidentity.cloud/wiki/" target="_blank" rel="noopener noreferrer"
            className="group flex items-center gap-3 px-3 py-2 rounded-md text-sm text-muted-foreground hover:text-foreground hover:bg-secondary transition-colors duration-150">
            <BookOpen className="w-4 h-4 shrink-0" />
            <span className="flex-1">Guide</span>
            <ExternalLink className="w-3.5 h-3.5 shrink-0" />
          </a>
        </div>

        <div className="border-t border-border p-3">
          <div className="flex items-center gap-2 px-2 py-2 rounded-md">
            <Link
              to="/profile"
              title="Account settings"
              className="flex flex-1 min-w-0 items-center gap-2 rounded-md -mx-1 px-1 py-0.5 hover:bg-secondary transition-colors cursor-pointer"
            >
              <div className="w-8 h-8 rounded-full bg-primary/15 border border-primary/25 flex items-center justify-center shrink-0">
                <span className="text-xs font-bold text-primary">{user?.username?.[0]?.toUpperCase()}</span>
              </div>
              <div className="flex-1 min-w-0">
                <p className="text-xs font-semibold truncate">{user?.username}</p>
                <p className="text-[10px] text-muted-foreground">{user?.is_admin ? 'Administrator' : 'User'}</p>
              </div>
            </Link>
            <ThemeToggle />
            <button
              onClick={handleLogout}
              aria-label="Sign out"
              className="h-8 w-8 inline-flex items-center justify-center rounded-md text-muted-foreground hover:text-destructive hover:bg-destructive/10 transition-colors cursor-pointer"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </aside>

      <div className="flex-1 flex flex-col overflow-hidden">
        <main className="flex-1 overflow-y-auto scrollbar-thin">
          <Outlet />
        </main>
      </div>
    </div>
  )
}
