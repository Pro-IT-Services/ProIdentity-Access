import {
  Globe, Link, Mail, Calendar, FileText, Folder, Database, Server, Monitor, Terminal, Shield, Lock,
  Key, Users, User, BarChart3, Book, HelpCircle, Settings, Cloud, Phone, MessageSquare, Video,
  Printer, Wifi, Home, Building, Briefcase, Clipboard, CreditCard, ShoppingCart, Wrench, Code,
  GitBranch, HardDrive, Camera, Map as MapIcon, Bell, Star, Headphones,
} from 'lucide-react'
import { cn } from '@/lib/utils'

/** The built-in icon set: the same names the server accepts and the apps draw. */
export const DASH_ICONS: Record<string, React.ElementType> = {
  'globe': Globe, 'link': Link, 'mail': Mail, 'calendar': Calendar, 'file-text': FileText,
  'folder': Folder, 'database': Database, 'server': Server, 'monitor': Monitor, 'terminal': Terminal,
  'shield': Shield, 'lock': Lock, 'key': Key, 'users': Users, 'user': User, 'bar-chart': BarChart3,
  'book': Book, 'help-circle': HelpCircle, 'settings': Settings, 'cloud': Cloud, 'phone': Phone,
  'message-square': MessageSquare, 'video': Video, 'printer': Printer, 'wifi': Wifi, 'home': Home,
  'building': Building, 'briefcase': Briefcase, 'clipboard': Clipboard, 'credit-card': CreditCard,
  'shopping-cart': ShoppingCart, 'wrench': Wrench, 'code': Code, 'git-branch': GitBranch,
  'hard-drive': HardDrive, 'camera': Camera, 'map': MapIcon, 'bell': Bell, 'star': Star,
  'headphones': Headphones,
}

/** Accent colors: icon and soft background, readable in light and dark themes. */
export const DASH_COLORS: Record<string, string> = {
  blue: 'text-blue-600 dark:text-blue-400 bg-blue-500/10',
  green: 'text-emerald-600 dark:text-emerald-400 bg-emerald-500/10',
  amber: 'text-amber-600 dark:text-amber-400 bg-amber-500/10',
  red: 'text-red-600 dark:text-red-400 bg-red-500/10',
  violet: 'text-violet-600 dark:text-violet-400 bg-violet-500/10',
  slate: 'text-slate-600 dark:text-slate-300 bg-slate-500/10',
  teal: 'text-teal-600 dark:text-teal-400 bg-teal-500/10',
  pink: 'text-pink-600 dark:text-pink-400 bg-pink-500/10',
}

/** A tile's picture: its image, else its icon in its color, else the default for its kind. */
export function DashIcon({ kind, icon, color, image, size = 'md' }: {
  kind: string
  icon?: string
  color?: string
  image?: string
  size?: 'sm' | 'md'
}) {
  const box = size === 'sm' ? 'w-8 h-8 rounded-md' : 'w-11 h-11 rounded-lg'
  if (image) {
    return <img src={image} alt="" className={cn(box, 'object-contain bg-white/90 border border-border shrink-0')} />
  }
  const Icon = (icon && DASH_ICONS[icon]) || (kind === 'launch' ? Monitor : Link)
  return (
    <span className={cn(box, 'inline-flex items-center justify-center shrink-0', DASH_COLORS[color ?? ''] ?? 'text-primary bg-primary/10')}>
      <Icon className={size === 'sm' ? 'w-4 h-4' : 'w-5 h-5'} />
    </span>
  )
}
