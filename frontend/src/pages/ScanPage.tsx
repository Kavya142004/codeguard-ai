import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Download, Wrench } from 'lucide-react'
import { useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { StackedBar } from '../components/charts'
import { DataTable, SearchBox } from '../components/DataTable'
import { FilePath, ScanProgress, ScanStatus } from '../components/ScanParts'
import { useToast } from '../components/toast'
import {
  Badge,
  Button,
  Card,
  cx,
  ErrorState,
  Modal,
  PageHeader,
  QueryState,
  Select,
  Stat,
} from '../components/ui'
import { api, downloadFile, query, type Page } from '../lib/api'
import { formatDateTime, formatNumber, label } from '../lib/format'
import { useFilters } from '../lib/hooks'
import {
  featureNames,
  isActive,
  riskTone,
  severities,
  severityColor,
  severityTone,
  type Finding,
  type FunctionResult,
  type Scan,
} from '../lib/scans'

type ScanDetail = Scan & { project_name: string; minimum_score: number }
type FileRow = {
  id: string
  path: string
  lines: number
  findings: number
  parse_error: string | null
}

const tabs = ['findings', 'functions', 'files']

export function ScanPage() {
  const { id } = useParams()
  const toast = useToast()
  const { get, setFilter } = useFilters()
  const tab = get('tab') || 'findings'
  const scan = useQuery({
    queryKey: ['scan', id],
    queryFn: () => api.get<ScanDetail>(`/scans/${id}`),
    refetchInterval: (q) => (isActive(q.state.data) ? 5000 : false),
  })
  return (
    <QueryState query={scan}>
      {(data) => (
        <>
          <PageHeader
            title={
              <Link to={`/app/projects/${data.project_id}`} className="hover:underline">
                {data.project_name}
              </Link>
            }
            subtitle={`${data.source_name.replace('https://', '')}, ${formatDateTime(data.created_at)}`}
          >
            <ScanStatus scan={data} />
            {data.status === 'completed' &&
              ['csv', 'sarif'].map((type) => (
                <Button
                  key={type}
                  small
                  variant="secondary"
                  onClick={() =>
                    downloadFile(`/scans/${id}/report.${type}`, `codeguard.${type}`).catch(toast.error)
                  }
                >
                  <Download className="size-4" /> {type.toUpperCase()}
                </Button>
              ))}
            {data.status === 'completed' && (
              <Button
                small
                onClick={() =>
                  downloadFile(`/scans/${id}/fixes.patch`, 'codeguard.patch').catch(toast.error)
                }
              >
                <Wrench className="size-4" /> All automatic fixes
              </Button>
            )}
          </PageHeader>
          {isActive(data) && (
            <Card>
              <ScanProgress scan={data} onDone={scan.refetch} />
            </Card>
          )}
          {data.status === 'failed' && (
            <Card>
              <ErrorState error={new Error(data.error ?? 'The scan failed.')} />
            </Card>
          )}
          {data.status === 'completed' && (
            <>
              <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
                <Stat label="Score" value={data.score} note={`${data.minimum_score} needed`} />
                <Stat
                  label="Since the last scan"
                  value={`${data.new_findings} new`}
                  note={`${data.fixed_findings} fixed`}
                />
                <Stat
                  label="Code"
                  value={`${formatNumber(data.lines)} lines`}
                  note={`${data.files} files, ${formatNumber(data.functions)} functions`}
                />
                <Stat
                  label="High-risk functions"
                  value={data.has_history ? data.high_risk_functions : 'Not predicted'}
                  note={data.has_history ? 'predicted by the model' : 'needs Git history (GitHub scan)'}
                />
              </div>
              <Card className="mt-5">
                <StackedBar
                  parts={severities.map((name) => ({
                    label: label(name),
                    value: data[name],
                    color: severityColor[name],
                  }))}
                />
              </Card>
              <div role="tablist" className="mt-6 flex gap-1 border-b border-line">
                {tabs.map((name) => (
                  <button
                    key={name}
                    type="button"
                    role="tab"
                    aria-selected={tab === name}
                    onClick={() => setFilter('tab', name)}
                    className={cx(
                      '-mb-px cursor-pointer border-b-2 px-4 py-2.5 font-semibold',
                      tab === name
                        ? 'border-accent text-accent-ink'
                        : 'border-transparent text-muted hover:text-ink',
                    )}
                  >
                    {label(name)}
                  </button>
                ))}
              </div>
              <div className="rounded-b-card border border-t-0 border-line bg-surface">
                {tab === 'findings' && <Findings scanId={data.id} />}
                {tab === 'functions' && <Functions scan={data} />}
                {tab === 'files' && <Files scanId={data.id} />}
              </div>
            </>
          )}
        </>
      )}
    </QueryState>
  )
}

const options = (all: string, values: string[]) => [
  { value: '', label: all },
  ...values.map((value) => ({ value, label: label(value) })),
]

function Findings({ scanId }: { scanId: string }) {
  const { get, setFilter } = useFilters()
  const params = query({
    q: get('q'),
    severity: get('severity'),
    category: get('category'),
    show: get('show'),
    page: get('page'),
  })
  const findings = useQuery({
    queryKey: ['findings', scanId, params],
    queryFn: () => api.get<Page<Finding>>(`/scans/${scanId}/findings${params}`),
    placeholderData: keepPreviousData,
  })
  return (
    <>
      <div className="flex flex-wrap gap-3 border-b border-line p-4">
        <SearchBox
          value={get('q')}
          onChange={(value) => setFilter('q', value)}
          placeholder="Search message or file"
        />
        <Select
          label="Severity"
          hideLabel
          value={get('severity')}
          options={options('All severities', severities)}
          onChange={(e) => setFilter('severity', e.target.value)}
        />
        <Select
          label="Category"
          hideLabel
          value={get('category')}
          options={options('All categories', ['security', 'reliability', 'maintainability'])}
          onChange={(e) => setFilter('category', e.target.value)}
        />
        <Select
          label="Show"
          hideLabel
          value={get('show')}
          onChange={(e) => setFilter('show', e.target.value)}
          options={[
            { value: '', label: 'Open' },
            { value: 'new', label: 'New since last scan' },
            { value: 'decided', label: 'Accepted or false positive' },
            { value: 'all', label: 'All' },
          ]}
        />
      </div>
      <DataTable
        query={findings}
        rowKey={(f) => f.id}
        onPage={(page) => setFilter('page', String(page))}
        empty="No findings match"
        columns={[
          {
            header: 'Severity',
            className: 'align-top',
            cell: (f) => <Badge tone={severityTone[f.severity]}>{label(f.severity)}</Badge>,
          },
          {
            header: 'Finding',
            className: 'min-w-72',
            cell: (f) => (
              <>
                <Link
                  to={`/app/files/${f.file_id}?finding=${f.id}`}
                  className="font-semibold hover:underline"
                >
                  {f.rule_name}
                </Link>{' '}
                {f.can_fix && <Badge>Can be fixed</Badge>} {f.is_new && <Badge tone="accent">New</Badge>}{' '}
                {f.decision && <Badge tone="success">{label(f.decision)}</Badge>}
                <p className="text-sm text-muted">{f.message}</p>
              </>
            ),
          },
          {
            header: 'Where',
            className: 'min-w-48',
            cell: (f) => <FilePath path={f.path} line={f.line} />,
          },
        ]}
      />
    </>
  )
}

function Functions({ scan }: { scan: ScanDetail }) {
  const { get, setFilter } = useFilters()
  const [selected, setSelected] = useState<FunctionResult | null>(null)
  const params = query({
    q: get('q'),
    level: get('level'),
    sort: get('sort') || (scan.has_history ? 'risk' : 'complexity'),
    page: get('page'),
  })
  const functions = useQuery({
    queryKey: ['functions', scan.id, params],
    queryFn: () => api.get<Page<FunctionResult>>(`/scans/${scan.id}/functions${params}`),
    placeholderData: keepPreviousData,
  })
  return (
    <>
      <div className="flex flex-wrap gap-3 border-b border-line p-4">
        <SearchBox
          value={get('q')}
          onChange={(value) => setFilter('q', value)}
          placeholder="Search function or file"
        />
        {scan.has_history && (
          <Select
            label="Risk"
            hideLabel
            value={get('level')}
            options={options('All risk levels', ['high', 'medium', 'low'])}
            onChange={(e) => setFilter('level', e.target.value)}
          />
        )}
        <Select
          label="Sort by"
          hideLabel
          value={get('sort')}
          onChange={(e) => setFilter('sort', e.target.value)}
          options={[
            ...(scan.has_history ? [{ value: '', label: 'Highest risk first' }] : []),
            {
              value: scan.has_history ? 'complexity' : '',
              label: 'Most complex first',
            },
            { value: 'size', label: 'Longest first' },
          ]}
        />
      </div>
      {!scan.has_history && (
        <p className="border-b border-line bg-hover px-4 py-3 text-sm">
          No risk prediction for this scan. In our tests the model was not better than counting lines
          when it had no Git history, so we do not show a guess. Scan from GitHub to get one.
        </p>
      )}
      <DataTable
        query={functions}
        rowKey={(f) => f.id}
        onPage={(page) => setFilter('page', String(page))}
        empty="No functions match"
        columns={[
          {
            header: 'Function',
            className: 'min-w-64',
            cell: (f) => (
              <>
                <Link
                  to={`/app/files/${f.file_id}?line=${f.start_line}`}
                  className="break-all font-mono text-sm font-semibold hover:underline"
                >
                  {f.name}()
                </Link>
                <p>
                  <FilePath path={f.path} line={f.start_line} />
                </p>
              </>
            ),
          },
          { header: 'Complexity', align: 'right', cell: (f) => f.complexity },
          { header: 'Lines', align: 'right', cell: (f) => f.sloc },
          { header: 'Nesting', align: 'right', cell: (f) => f.max_nesting },
          ...(scan.has_history
            ? [
                {
                  header: 'Predicted risk',
                  cell: (f: FunctionResult) =>
                    f.risk_level ? (
                      <Button small variant="ghost" onClick={() => setSelected(f)}>
                        <Badge tone={riskTone[f.risk_level]}>{label(f.risk_level)}</Badge> Why?
                      </Button>
                    ) : (
                      <span className="text-sm text-muted">Test or docs</span>
                    ),
                },
              ]
            : []),
        ]}
      />
      {selected && (
        <Modal title="Why this risk?" onClose={() => setSelected(null)}>
          <p className="break-all font-mono text-sm font-semibold">{selected.name}()</p>
          <p className="mt-2">
            Riskier than <b>{selected.risk_percentile}%</b> of the functions in the 20 training projects.
          </p>
          <Reasons reasons={selected.reasons ?? []} />
          <p className="mt-4 text-sm text-muted">
            This is a hint where to review first, not proof of a bug.{' '}
            <Link to="/app/model" className="font-semibold text-accent-ink hover:underline">
              See how good the model is
            </Link>
          </p>
        </Modal>
      )}
    </>
  )
}

/** Bars to the right raise the risk, bars to the left lower it. */
function Reasons({ reasons }: { reasons: NonNullable<FunctionResult['reasons']> }) {
  const max = Math.max(...reasons.map((r) => Math.abs(r.effect)))
  return (
    <div className="mt-4">
      <div className="mb-2 grid grid-cols-[1fr_1fr] text-sm text-muted sm:grid-cols-[1.4fr_1fr]">
        <span />
        <span className="flex justify-between">
          <span>Lowers risk</span>
          <span>Raises risk</span>
        </span>
      </div>
      <ul className="space-y-2">
        {reasons.map((r) => {
          const width = `${(Math.abs(r.effect) / max) * 50}%`
          return (
            <li
              key={r.feature}
              className="grid grid-cols-[1fr_1fr] items-center gap-2 text-sm sm:grid-cols-[1.4fr_1fr]"
            >
              <span>
                {featureNames[r.feature] ?? r.feature}{' '}
                <span className="tabular-nums text-muted">({r.value})</span>
              </span>
              <span className="relative h-3 border-x border-line">
                <span className="absolute inset-y-[-4px] left-1/2 w-px bg-line-strong" />
                <span
                  className="absolute inset-y-0"
                  style={
                    r.effect > 0
                      ? { left: '50%', width, background: 'var(--serious)' }
                      : { right: '50%', width, background: 'var(--series-1)' }
                  }
                />
              </span>
            </li>
          )
        })}
      </ul>
    </div>
  )
}

function Files({ scanId }: { scanId: string }) {
  const { get, setFilter } = useFilters()
  const page = get('page') || '1'
  const files = useQuery({
    queryKey: ['files', scanId, page],
    queryFn: () => api.get<Page<FileRow>>(`/scans/${scanId}/files?page=${page}`),
    placeholderData: keepPreviousData,
  })
  return (
    <DataTable
      query={files}
      rowKey={(f) => f.id}
      onPage={(next) => setFilter('page', String(next))}
      empty="No files"
      columns={[
        {
          header: 'File',
          cell: (f) => (
            <>
              <Link to={`/app/files/${f.id}`} className="hover:underline">
                <FilePath path={f.path} />
              </Link>
              {f.parse_error && <p className="text-sm text-danger-ink">{f.parse_error}</p>}
            </>
          ),
        },
        { header: 'Lines', align: 'right', cell: (f) => formatNumber(f.lines) },
        { header: 'Findings', align: 'right', cell: (f) => f.findings },
      ]}
    />
  )
}
