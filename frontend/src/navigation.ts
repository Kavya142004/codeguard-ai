import {
  Bell,
  BookCheck,
  Brain,
  FolderGit2,
  LayoutDashboard,
  Plug,
  ScrollText,
  Settings,
  Users,
  type LucideIcon,
} from 'lucide-react'

export const roles = ['user', 'admin']

type NavigationItem = {
  to: string
  label: string
  icon: LucideIcon
  roles?: string[]
}

export const navigation: NavigationItem[] = [
  { to: '/app', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/app/projects', label: 'Projects', icon: FolderGit2 },
  { to: '/app/rules', label: 'Rules', icon: BookCheck },
  { to: '/app/connect', label: 'Integrations', icon: Plug },
  { to: '/app/model', label: 'Test results', icon: Brain },
  { to: '/app/users', label: 'Users', icon: Users, roles: ['admin'] },
  { to: '/app/audit', label: 'Audit log', icon: ScrollText, roles: ['admin'] },
  { to: '/app/notifications', label: 'Notifications', icon: Bell },
  { to: '/app/settings', label: 'Settings', icon: Settings },
]
