import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { BarList, StackedBar } from '../components/charts'
import { FilePath, ScanStatus } from '../components/ScanParts'
import { buttonClass, Card, EmptyState, PageHeader, QueryState, Stat } from '../components/ui'
import { api } from '../lib/api'
import { useUser } from '../lib/auth'
import { formatNumber, label, timeAgo } from '../lib/format'
import { isActive, severities, severityColor, type Scan, type Severity } from '../lib/scans'

type Dashboard = {
  projects: number
  scanned_projects: number
  passing: number
  lines: number
  average_score: number | null
  severity: Record<Severity, number>
  top_rules: { name: string; count: number }[]
  risky_functions: {
    scan_id: string
    project: string
    name: string
    path: string
    percentile: number
  }[]
  recent_scans: (Scan & { project: string })[]
}

export function DashboardPage() {
  const user = useUser()
  const dashboard = useQuery({
    queryKey: ['dashboard'],
    queryFn: () => api.get<Dashboard>('/dashboard'),
    refetchInterval: (query) => (query.state.data?.recent_scans.some(isActive) ? 2000 : false),
  })
  return (
    <>
      <PageHeader
        title={`Hello, ${user.full_name.split(' ')[0]}`}
        subtitle="Results from the latest scan of each project."
      >
        <Link to="/app/projects" className={buttonClass()}>
          Open projects
        </Link>
      </PageHeader>
      <QueryState query={dashboard}>
        {(data) =>
          data.projects === 0 ? (
            <Card>
              <EmptyState
                title="No projects yet"
                action={
                  <Link to="/app/projects" className={buttonClass()}>
                    Create a project
                  </Link>
                }
              >
                A project holds the scans of one code base, so you can see how it changes.
              </EmptyState>
            </Card>
          ) : (
            <div className="space-y-5">
              <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
                <Stat label="Average score" value={data.average_score ?? '-'} note="out of 100" />
                <Stat
                  label="Quality gate"
                  value={`${data.passing} of ${data.scanned_projects}`}
                  note="projects pass"
                />
                <Stat label="Open critical findings" value={data.severity.critical} />
                <Stat label="Lines checked" value={formatNumber(data.lines)} />
              </div>
              <div className="grid gap-5 lg:grid-cols-[1.4fr_1fr]">
                <Card title="Recent scans">
                  <ul className="-my-3 divide-y divide-line">
                    {data.recent_scans.map((scan) => (
                      <li key={scan.id} className="flex flex-wrap items-center gap-x-4 gap-y-1 py-3">
                        <span className="w-12 text-right text-xl font-bold tabular-nums">
                          {scan.score === null ? '-' : Math.round(scan.score)}
                        </span>
                        <div className="min-w-40 flex-1">
                          <Link to={`/app/scans/${scan.id}`} className="font-semibold hover:underline">
                            {scan.project}
                          </Link>
                          <p className="truncate text-sm text-muted">
                            {scan.source_name.replace('https://', '')}, {timeAgo(scan.created_at)}
                          </p>
                        </div>
                        <ScanStatus scan={scan} />
                      </li>
                    ))}
                  </ul>
                </Card>
                <div className="space-y-5">
                  <Card title="Open findings">
                    <StackedBar
                      parts={severities.map((name) => ({
                        label: label(name),
                        value: data.severity[name],
                        color: severityColor[name],
                      }))}
                    />
                  </Card>
                  <Card title="Most common rules">
                    <BarList
                      data={data.top_rules.map((r) => ({
                        label: r.name,
                        value: r.count,
                      }))}
                    />
                  </Card>
                </div>
              </div>
              {data.risky_functions.length > 0 && (
                <Card
                  title="Functions to review first"
                  action={
                    <Link
                      to="/app/model"
                      className="text-sm font-semibold text-accent-ink hover:underline"
                    >
                      How is this predicted?
                    </Link>
                  }
                >
                  <ul className="-my-3 divide-y divide-line">
                    {data.risky_functions.map((f, i) => (
                      <li
                        key={i}
                        className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1 py-3"
                      >
                        <div className="min-w-0">
                          <Link
                            to={`/app/scans/${f.scan_id}?tab=functions`}
                            className="break-all font-mono text-sm font-semibold hover:underline"
                          >
                            {f.name}()
                          </Link>
                          <p>
                            <FilePath path={f.path} />
                          </p>
                        </div>
                        <p className="text-sm text-muted">
                          Riskier than <b className="text-ink">{f.percentile}%</b> of functions
                        </p>
                      </li>
                    ))}
                  </ul>
                </Card>
              )}
            </div>
          )
        }
      </QueryState>
    </>
  )
}
