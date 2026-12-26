import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { DataTable, SearchBox } from '../components/DataTable'
import { ScanStatus } from '../components/ScanParts'
import {
  Button,
  Card,
  EmptyState,
  FormError,
  Input,
  Modal,
  PageHeader,
  Textarea,
} from '../components/ui'
import { api, ApiError, query, type Page } from '../lib/api'
import { timeAgo } from '../lib/format'
import { useFilters } from '../lib/hooks'
import { isActive, type Project } from '../lib/scans'

export function ProjectsPage() {
  const navigate = useNavigate()
  const { get, setFilter } = useFilters()
  const [creating, setCreating] = useState(false)
  const params = query({ q: get('q'), page: get('page') })
  const projects = useQuery({
    queryKey: ['projects', params],
    queryFn: () => api.get<Page<Project>>(`/projects${params}`),
    placeholderData: keepPreviousData,
    refetchInterval: (q) => (q.state.data?.items.some((p) => isActive(p.latest_scan)) ? 2000 : false),
  })
  return (
    <>
      <PageHeader title="Projects">
        <Button onClick={() => setCreating(true)}>
          <Plus className="size-4" /> New project
        </Button>
      </PageHeader>
      <Card>
        <div className="mb-4 flex">
          <SearchBox
            value={get('q')}
            onChange={(value) => setFilter('q', value)}
            placeholder="Search projects"
          />
        </div>
        <div className="-mx-5 -mb-5 border-t border-line">
          <DataTable
            query={projects}
            rowKey={(p) => p.id}
            onRowClick={(p) => navigate(`/app/projects/${p.id}`)}
            onPage={(page) => setFilter('page', String(page))}
            empty={
              <EmptyState
                title={get('q') ? 'No project matches' : 'No projects yet'}
                action={!get('q') && <Button onClick={() => setCreating(true)}>Create a project</Button>}
              />
            }
            columns={[
              {
                header: 'Project',
                className: 'min-w-60',
                cell: (p) => (
                  <>
                    <Link
                      to={`/app/projects/${p.id}`}
                      onClick={(e) => e.stopPropagation()}
                      className="font-semibold hover:underline"
                    >
                      {p.name}
                    </Link>
                    <p className="text-sm text-muted">{p.description}</p>
                  </>
                ),
              },
              {
                header: 'Score',
                align: 'right',
                cell: (p) => <b>{p.latest_scan?.score ?? '-'}</b>,
              },
              {
                header: 'Latest scan',
                cell: (p) => (p.latest_scan ? <ScanStatus scan={p.latest_scan} /> : 'Not scanned yet'),
              },
              {
                header: 'Critical',
                align: 'right',
                cell: (p) => p.latest_scan?.critical ?? '-',
              },
              {
                header: 'When',
                className: 'whitespace-nowrap text-muted',
                cell: (p) => (p.latest_scan ? timeAgo(p.latest_scan.created_at) : '-'),
              },
            ]}
          />
        </div>
      </Card>
      {creating && (
        <ProjectForm
          onClose={() => setCreating(false)}
          onSaved={(project) => navigate(`/app/projects/${project.id}`)}
        />
      )}
    </>
  )
}

export function ProjectForm({
  project,
  onClose,
  onSaved,
}: {
  project?: Project
  onClose: () => void
  onSaved: (project: Project) => void
}) {
  const client = useQueryClient()
  const [form, setForm] = useState({
    name: project?.name ?? '',
    description: project?.description ?? '',
    repo_url: project?.repo_url ?? '',
    minimum_score: String(project?.minimum_score ?? 70),
  })
  const save = useMutation({
    mutationFn: () => {
      const body = { ...form, minimum_score: Number(form.minimum_score) }
      return project
        ? api.put<Project>(`/projects/${project.id}`, body)
        : api.post<Project>('/projects', body)
    },
    onSuccess: (saved) => {
      client.invalidateQueries()
      onSaved(saved)
    },
  })
  const fields = save.error instanceof ApiError ? save.error.fields : {}
  const change = (name: string) => (e: { target: { value: string } }) =>
    setForm({ ...form, [name]: e.target.value })

  function submit(event: FormEvent) {
    event.preventDefault()
    save.mutate()
  }
  return (
    <Modal title={project ? 'Edit project' : 'New project'} onClose={onClose}>
      <form onSubmit={submit} className="space-y-4">
        <Input
          label="Name"
          required
          minLength={2}
          maxLength={80}
          autoFocus
          value={form.name}
          onChange={change('name')}
          error={fields.name}
        />
        <Textarea
          label="Description (optional)"
          maxLength={300}
          className="min-h-20"
          value={form.description}
          onChange={change('description')}
          error={fields.description}
        />
        <Input
          label="GitHub address (optional)"
          placeholder="https://github.com/owner/name"
          value={form.repo_url}
          onChange={change('repo_url')}
          error={fields.repo_url}
          hint="Public repositories only. Needed for risk predictions, because they use the Git history."
        />
        <Input
          label="Minimum score"
          type="number"
          min={0}
          max={100}
          required
          value={form.minimum_score}
          onChange={change('minimum_score')}
          error={fields.minimum_score}
          hint="A scan passes the quality gate with this score and no critical finding."
        />
        {Object.keys(fields).length === 0 && <FormError>{save.error?.message}</FormError>}
        <div className="flex justify-end gap-2">
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" loading={save.isPending}>
            {project ? 'Save changes' : 'Create project'}
          </Button>
        </div>
      </form>
    </Modal>
  )
}
