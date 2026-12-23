import {
  Globe, Link, Mail, Calendar, FileText, Folder, Database, Server, Monitor, Terminal,
  Shield, Lock, Key, Users, User, BarChart, Book, CircleHelp, Settings, Cloud, Phone,
  MessageSquare, Video, Printer, Wifi, House, Building, Briefcase, Clipboard, CreditCard,
  ShoppingCart, Wrench, Code, GitBranch, HardDrive, Camera, Map, Bell, Star, Headphones,
  type LucideIcon,
} from 'lucide-react'

/** The server's built-in icon names (lucide's), see docs/dashboards-api.md. */
const ICONS: Record<string, LucideIcon> = {
  globe: Globe, link: Link, mail: Mail, calendar: Calendar, 'file-text': FileText,
  folder: Folder, database: Database, server: Server, monitor: Monitor, terminal: Terminal,
  shield: Shield, lock: Lock, key: Key, users: Users, user: User, 'bar-chart': BarChart,
  book: Book, 'help-circle': CircleHelp, settings: Settings, cloud: Cloud, phone: Phone,
  'message-square': MessageSquare, video: Video, printer: Printer, wifi: Wifi, home: House,
  building: Building, briefcase: Briefcase, clipboard: Clipboard, 'credit-card': CreditCard,
  'shopping-cart': ShoppingCart, wrench: Wrench, code: Code, 'git-branch': GitBranch,
  'hard-drive': HardDrive, camera: Camera, map: Map, bell: Bell, star: Star, headphones: Headphones,
}

/** Icon for a tile: its named icon, else the default for its kind (unknown names too). */
export function tileIcon(name: string | undefined, kind: string): LucideIcon {
  return (name && ICONS[name]) || (kind === 'launch' ? Monitor : Link)
}

/**
 * Tile accent colors: mid shades readable on the dark and light themes.
 * Empty or unknown = the app's accent (primary).
 */
const COLORS: Record<string, string> = {
  blue: '#3b82f6',
  green: '#22a06b',
  amber: '#d97706',
  red: '#e5484d',
  violet: '#8b5cf6',
  slate: '#64748b',
  teal: '#0d9488',
  pink: '#db2777',
}

export function tileColor(name: string | undefined): string | null {
  return (name && COLORS[name]) || null
}
