import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { FileArchive, FileCode2, GitBranch, Pencil, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { LineChart } from '../components/charts'
import { DataTable } from '../components/DataTable'
import { ScanStatus } from '../components/ScanParts'
import { useToast } from '../components/toast'
import {
  Button,
  Card,
  cx,
  FormError,
  Input,
  Modal,
  PageHeader,
  QueryState,
  Textarea,
} from '../components/ui'
import { api, type Page } from '../lib/api'
import { formatDate, formatDateTime } from '../lib/format'
import { isActive, type Project, type Scan } from '../lib/scans'
import { ProjectForm } from './ProjectsPage'

export function ProjectPage() {
  const { id } = useParams()
  const navigate = useNavigate()
  const client = useQueryClient()
  const toast = useToast()
  const [dialog, setDialog] = useState<'edit' | 'delete' | null>(null)
  const [page, setPage] = useState(1)
  const project = useQuery({
    queryKey: ['project', id],
    queryFn: () => api.get<Project>(`/projects/${id}`),
  })
  const scans = useQuery({
    queryKey: ['project-scans', id, page],
    queryFn: () => api.get<Page<Scan>>(`/projects/${id}/scans?page=${page}`),
    placeholderData: keepPreviousData,
    refetchInterval: (q) => (q.state.data?.items.some(isActive) ? 1500 : false),
  })
  const remove = useMutation({
    mutationFn: () => api.delete(`/projects/${id}`),
    onSuccess: () => {
      client.invalidateQueries()
      navigate('/app/projects')
    },
    onError: toast.error,
  })
  const finished = (scans.data?.items ?? []).filter((s) => s.status === 'completed').reverse()

  return (
    <QueryState query={project}>
      {(data) => (
        <>
          <PageHeader title={data.name} subtitle={data.description}>
            <Button variant="secondary" onClick={() => setDialog('edit')}>
              <Pencil className="size-4" /> Edit
            </Button>
            <Button variant="secondary" onClick={() => setDialog('delete')}>
              <Trash2 className="size-4" /> Delete
            </Button>
          </PageHeader>
          <div className="grid gap-5 lg:grid-cols-2">
            <NewScan project={data} />
            <Card title="Score over time">
              {finished.length > 1 ? (
                <LineChart
                  labels={finished.map((s) => formatDate(s.created_at).slice(0, 6))}
                  max={100}
                  summary="Quality score of each scan"
                  series={[
                    {
                      name: 'Score',
                      color: 'var(--series-1)',
                      values: finished.map((s) => s.score),
                    },
                  ]}
                />
              ) : (
                <p className="text-muted">The chart appears after the second finished scan.</p>
              )}
              <p className="mt-2 text-sm text-muted">
                Needed for the quality gate: {data.minimum_score}
              </p>
            </Card>
          </div>
          <Card title="Scans" className="mt-5">
            <div className="-m-5">
              <DataTable
                query={scans}
                rowKey={(s) => s.id}
                onRowClick={(s) => navigate(`/app/scans/${s.id}`)}
                onPage={setPage}
                empty="No scans yet. Start one above."
                columns={[
                  {
                    header: 'Source',
                    className: 'min-w-52',
                    cell: (s) => (
                      <Link
                        to={`/app/scans/${s.id}`}
                        onClick={(e) => e.stopPropagation()}
                        className="font-semibold hover:underline"
                      >
                        {s.source_name.replace('https://github.com/', '')}
                      </Link>
                    ),
                  },
                  { header: 'Result', cell: (s) => <ScanStatus scan={s} /> },
                  {
                    header: 'Score',
                    align: 'right',
                    cell: (s) => <b>{s.score ?? '-'}</b>,
                  },
                  {
                    header: 'New',
                    align: 'right',
                    cell: (s) => s.new_findings,
                  },
                  {
                    header: 'Fixed',
                    align: 'right',
                    cell: (s) => s.fixed_findings,
                  },
                  {
                    header: 'Started',
                    className: 'whitespace-nowrap text-muted',
                    cell: (s) => formatDateTime(s.created_at),
                  },
                ]}
              />
            </div>
          </Card>
          {dialog === 'edit' && (
            <ProjectForm
              project={data}
              onClose={() => setDialog(null)}
              onSaved={() => setDialog(null)}
            />
          )}
          {dialog === 'delete' && (
            <Modal title="Delete project" onClose={() => setDialog(null)}>
              <p>
                This deletes <b>{data.name}</b> with all scans and saved code. It cannot be undone.
              </p>
              <div className="mt-5 flex justify-end gap-2">
                <Button variant="secondary" onClick={() => setDialog(null)}>
                  Cancel
                </Button>
                <Button variant="danger" loading={remove.isPending} onClick={() => remove.mutate()}>
                  Delete project
                </Button>
              </div>
            </Modal>
          )}
        </>
      )}
    </QueryState>
  )
}

const sources = [
  { key: 'snippet', label: 'Paste code', icon: FileCode2 },
  { key: 'zip', label: 'Zip file', icon: FileArchive },
  { key: 'github', label: 'GitHub', icon: GitBranch },
] as const

function NewScan({ project }: { project: Project }) {
  const navigate = useNavigate()
  const [source, setSource] = useState<(typeof sources)[number]['key']>(
    project.repo_url ? 'github' : 'snippet',
  )
  const [filename, setFilename] = useState('app.py')
  const [code, setCode] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const start = useMutation({
    mutationFn: () => {
      const path = `/projects/${project.id}/scans/${source}`
      if (source === 'github') return api.post<Scan>(path)
      if (source === 'snippet') return api.post<Scan>(path, { filename, code })
      const form = new FormData()
      form.append('file', file as File)
      return api.post<Scan>(path, form)
    },
    onSuccess: (scan) => navigate(`/app/scans/${scan.id}`),
  })
  const ready = {
    snippet: code.trim() !== '',
    zip: file !== null,
    github: !!project.repo_url,
  }

  return (
    <Card title="New scan">
      <div role="tablist" className="mb-4 flex flex-wrap gap-1">
        {sources.map(({ key, label, icon: Icon }) => (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={source === key}
            onClick={() => {
              setSource(key)
              start.reset()
            }}
            className={cx(
              'flex cursor-pointer items-center gap-2 rounded-control px-3 py-2 text-sm font-semibold',
              source === key ? 'bg-accent-soft text-accent-ink' : 'text-muted hover:bg-hover',
            )}
          >
            <Icon className="size-4" /> {label}
          </button>
        ))}
      </div>
      <div className="space-y-4">
        {source === 'snippet' && (
          <>
            <Input
              label="File name"
              hint="The ending decides the language: .py, .js, .jsx, .ts, .tsx or requirements.txt"
              value={filename}
              onChange={(e) => setFilename(e.target.value)}
            />
            <Textarea
              label="Code"
              spellCheck={false}
              className="min-h-40 font-mono text-[13px]"
              placeholder="def hello(): ..."
              value={code}
              onChange={(e) => setCode(e.target.value)}
            />
          </>
        )}
        {source === 'zip' && (
          <Input
            label="Zip file with Python, JavaScript or TypeScript code"
            type="file"
            accept=".zip"
            className="py-1.5"
            hint="Up to 10 MB. The code is only read, never executed."
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          />
        )}
        {source === 'github' &&
          (project.repo_url ? (
            <p className="text-muted">
              Reads the newest version of{' '}
              <b className="break-all text-ink">{project.repo_url.replace('https://', '')}</b> and one
              year of its Git history, so functions also get a risk prediction.
            </p>
          ) : (
            <p className="text-muted">This project has no GitHub address. Add one with Edit.</p>
          ))}
        <FormError>{start.error?.message}</FormError>
        <Button loading={start.isPending} disabled={!ready[source]} onClick={() => start.mutate()}>
          Start scan
        </Button>
      </div>
    </Card>
  )
}
