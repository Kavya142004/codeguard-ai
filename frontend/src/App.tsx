import { Link, Route, Routes } from 'react-router-dom'
import { AppLayout, RequireRole } from './components/AppLayout'
import { buttonClass, EmptyState } from './components/ui'
import { AdminUsersPage, AuditPage } from './pages/AdminPages'
import { LoginPage, RegisterPage } from './pages/AuthPages'
import { RulesPage } from './pages/RulesPage'
import { ProjectPage } from './pages/ProjectPage'
import { ProjectsPage } from './pages/ProjectsPage'
import { DashboardPage } from './pages/DashboardPage'
import { FilePage } from './pages/FilePage'
import { LandingPage } from './pages/LandingPage'
import { ConnectPage } from './pages/ConnectPage'
import { ModelPage } from './pages/ModelPage'
import { NotificationsPage } from './pages/NotificationsPage'
import { ScanPage } from './pages/ScanPage'
import { SettingsPage } from './pages/SettingsPage'

export function App() {
  return (
    <Routes>
      <Route path="/" element={<LandingPage />} />
      <Route path="/login" element={<LoginPage />} />
      <Route path="/register" element={<RegisterPage />} />
      <Route path="/app" element={<AppLayout />}>
        <Route index element={<DashboardPage />} />
        <Route path="projects" element={<ProjectsPage />} />
        <Route path="projects/:id" element={<ProjectPage />} />
        <Route path="scans/:id" element={<ScanPage />} />
        <Route path="files/:id" element={<FilePage />} />
        <Route path="rules" element={<RulesPage />} />
        <Route path="connect" element={<ConnectPage />} />
        <Route path="model" element={<ModelPage />} />
        <Route path="notifications" element={<NotificationsPage />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route element={<RequireRole roles={['admin']} />}>
          <Route path="users" element={<AdminUsersPage />} />
          <Route path="audit" element={<AuditPage />} />
        </Route>
      </Route>
      <Route
        path="*"
        element={
          <EmptyState
            title="Page not found"
            action={
              <Link to="/" className={buttonClass()}>
                Go to the start page
              </Link>
            }
          >
            The address may be wrong or the page was moved.
          </EmptyState>
        }
      />
    </Routes>
  )
}
