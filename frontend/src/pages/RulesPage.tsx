import { useQuery } from '@tanstack/react-query'
import { Badge, Card, PageHeader, QueryState } from '../components/ui'
import { api } from '../lib/api'
import { label } from '../lib/format'
import { severityTone, type Severity } from '../lib/scans'

type Rule = {
  id: string
  name: string
  category: string
  severity: Severity
  description: string
  suggestion: string
  cwe: string | null
}

export function RulesPage() {
  const rules = useQuery({
    queryKey: ['rules'],
    queryFn: () => api.get<Rule[]>('/rules'),
  })
  return (
    <>
      <PageHeader
        title="Rules"
        subtitle="Every finding comes from one of these checks. They read the syntax tree of the code, so text in comments never matches."
      />
      <QueryState query={rules}>
        {(data) => (
          <div className="space-y-5">
            {['security', 'reliability', 'maintainability'].map((category) => (
              <Card key={category} title={label(category)}>
                <ul className="-my-4 divide-y divide-line">
                  {data
                    .filter((rule) => rule.category === category)
                    .map((rule) => (
                      <li key={rule.id} className="grid gap-x-6 gap-y-1 py-4 md:grid-cols-[260px_1fr]">
                        <div>
                          <p className="font-semibold">{rule.name}</p>
                          <p className="mt-1 flex items-center gap-2 text-sm text-muted">
                            <Badge tone={severityTone[rule.severity]}>{label(rule.severity)}</Badge>
                            {rule.id}
                            {rule.cwe && ` / ${rule.cwe}`}
                          </p>
                        </div>
                        <div>
                          <p>{rule.description}</p>
                          <p className="mt-1 text-muted">{rule.suggestion}</p>
                        </div>
                      </li>
                    ))}
                </ul>
              </Card>
            ))}
            <p className="text-muted">
              To skip one line, add{' '}
              <code className="font-mono text-ink"># codeguard: ignore[CG101]</code> to it.
            </p>
          </div>
        )}
      </QueryState>
    </>
  )
}
