import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowLeft, Copy } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import { FilePath, Patch } from '../components/ScanParts'
import { useToast } from '../components/toast'
import { Badge, Button, Card, cx, FormError, Input, QueryState, Spinner } from '../components/ui'
import { api } from '../lib/api'
import { label } from '../lib/format'
import { severityColor, severityTone, type Finding } from '../lib/scans'

type SourceFile = {
  id: string
  scan_id: string
  path: string
  content: string
  parse_error: string | null
  findings: Finding[]
}

export function FilePage() {
  const { id } = useParams()
  const [params, setParams] = useSearchParams()
  const file = useQuery({
    queryKey: ['file', id],
    queryFn: () => api.get<SourceFile>(`/files/${id}`),
  })
  const selected = file.data?.findings.find((f) => f.id === params.get('finding'))
  const line = Number(params.get('line')) || selected?.line || null

  const codeBox = useRef<HTMLDivElement>(null)

  useEffect(() => {
    // Scroll only the code, not the whole page.
    const row = document.getElementById(`line-${line}`)
    if (row && codeBox.current) {
      codeBox.current.scrollTop = row.offsetTop - codeBox.current.clientHeight / 2
    }
  }, [line, file.data?.id])

  return (
    <QueryState query={file}>
      {(data) => {
        const steps = new Set(selected?.way.map(([number]) => number))
        const byLine = new Map<number, Finding>()
        // Findings are sorted by line. Keep the first one of each line for the marker.
        for (const f of data.findings) if (!byLine.has(f.line)) byLine.set(f.line, f)
        return (
          <>
            <Link
              to={`/app/scans/${data.scan_id}`}
              className="mb-3 inline-flex items-center gap-1.5 text-sm font-semibold text-accent-ink hover:underline"
            >
              <ArrowLeft className="size-4" /> Back to the scan
            </Link>
            <h1 className="mb-5 text-lg font-semibold">
              <FilePath path={data.path} />
            </h1>
            <FormError>{data.parse_error}</FormError>
            <div className="grid items-start gap-5 xl:grid-cols-[1fr_360px]">
              <div
                ref={codeBox}
                className="relative max-h-[75vh] overflow-auto rounded-card border border-line bg-surface py-2 font-mono text-[13px] leading-6 max-xl:order-2"
              >
                <div className="w-max min-w-full">
                  {data.content.split('\n').map((text, i) => {
                    const finding = byLine.get(i + 1)
                    return (
                      <div
                        key={i}
                        id={`line-${i + 1}`}
                        className={cx(
                          'flex',
                          line === i + 1
                            ? 'bg-accent-soft'
                            : steps.has(i + 1)
                              ? 'bg-danger-soft'
                              : finding && 'bg-hover',
                        )}
                      >
                        <span
                          className="w-1 shrink-0"
                          style={{
                            background: finding && severityColor[finding.severity],
                          }}
                        />
                        <span className="w-13 shrink-0 select-none pr-4 text-right text-muted">
                          {i + 1}
                        </span>
                        <code className="whitespace-pre pr-6">{text || ' '}</code>
                      </div>
                    )
                  })}
                </div>
              </div>
              <div className="space-y-5">
                {selected && (
                  <FindingDetails
                    key={selected.id}
                    finding={selected}
                    onLine={(step) =>
                      setParams({ finding: selected.id, line: String(step) }, { replace: true })
                    }
                  />
                )}
                <Card title={`Findings in this file (${data.findings.length})`}>
                  {data.findings.length === 0 && <p className="text-muted">Nothing found here.</p>}
                  <ul className="-mx-2 space-y-1">
                    {data.findings.map((f) => (
                      <li key={f.id}>
                        <button
                          type="button"
                          onClick={() => setParams({ finding: f.id }, { replace: true })}
                          className={cx(
                            'flex w-full cursor-pointer items-center gap-3 rounded-control px-2 py-1.5 text-left hover:bg-hover',
                            f.id === selected?.id && 'bg-hover',
                          )}
                        >
                          <span
                            className="size-2.5 shrink-0 rounded-sm"
                            style={{ background: severityColor[f.severity] }}
                          />
                          <span className={cx('flex-1', f.decision && 'text-muted line-through')}>
                            {f.rule_name}
                          </span>
                          <span className="font-mono text-sm text-muted">{f.line}</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                </Card>
              </div>
            </div>
          </>
        )
      }}
    </QueryState>
  )
}

/** The server repairs the line and checks the file again before it offers the fix. */
function AutomaticFix({ finding }: { finding: Finding }) {
  const toast = useToast()
  const fix = useQuery({
    queryKey: ['fix', finding.id],
    queryFn: () => api.get<{ patch: string }>(`/findings/${finding.id}/fix`),
    retry: false,
  })
  if (fix.isError) return null // no safe fix for this place
  if (!fix.data) return <Spinner label="Looking for a fix" />
  return (
    <div className="space-y-2">
      <p className="text-sm font-semibold">Automatic fix</p>
      <Patch text={fix.data.patch} />
      <p className="text-sm text-muted">
        Checked: the finding is gone and there is no new one. Read it before you use it, because it can
        change what the code does.
      </p>
      <Button
        small
        variant="secondary"
        onClick={() =>
          navigator.clipboard
            .writeText(fix.data.patch)
            .then(() => toast.success('Copied. Use it with "git apply".'))
            .catch(toast.error)
        }
      >
        <Copy className="size-4" /> Copy patch
      </Button>
    </div>
  )
}

function FindingDetails({ finding, onLine }: { finding: Finding; onLine: (line: number) => void }) {
  const client = useQueryClient()
  const toast = useToast()
  const [note, setNote] = useState(finding.note)
  const decide = useMutation({
    mutationFn: (status: string) => api.put(`/findings/${finding.id}/decision`, { status, note }),
    onSuccess: () => {
      client.invalidateQueries()
      toast.success('Decision saved')
    },
    onError: toast.error,
  })
  return (
    <Card title={finding.rule_name}>
      <div className="space-y-3">
        <p className="flex flex-wrap gap-2">
          <Badge tone={severityTone[finding.severity]}>{label(finding.severity)}</Badge>
          <Badge>{label(finding.category)}</Badge>
          <Badge>{finding.rule_id}</Badge>
          {finding.cwe && <Badge>{finding.cwe}</Badge>}
        </p>
        <p>{finding.message}</p>
        {finding.way.length > 0 && (
          <div>
            <p className="mb-1 text-sm font-semibold">The way of the input</p>
            <ol className="border-l-2 border-line-strong">
              {finding.way.map(([line, text], i) => (
                <li key={i} className="relative py-1 pl-4">
                  <span className="absolute -left-[5px] top-3 size-2 rounded-full bg-danger" />
                  <button
                    type="button"
                    className="cursor-pointer text-left hover:underline"
                    onClick={() => onLine(line)}
                  >
                    <span className="font-mono text-sm text-muted">Line {line}</span> {text}
                  </button>
                </li>
              ))}
            </ol>
          </div>
        )}
        <div>
          <p className="text-sm font-semibold">How to fix it</p>
          <p className="text-muted">{finding.suggestion}</p>
        </div>
        {finding.can_fix && <AutomaticFix finding={finding} />}
        <div className="space-y-3 border-t border-line pt-4">
          {finding.decision ? (
            <>
              <p>
                <Badge tone="success">{label(finding.decision)}</Badge>{' '}
                <span className="text-muted">{finding.note}</span>
              </p>
              <Button small variant="secondary" onClick={() => decide.mutate('open')}>
                Open again
              </Button>
            </>
          ) : (
            <>
              <Input
                label="Note (optional)"
                maxLength={300}
                value={note}
                onChange={(e) => setNote(e.target.value)}
                hint="The decision also counts for later scans of this project."
              />
              <div className="flex flex-wrap gap-2">
                <Button small variant="secondary" onClick={() => decide.mutate('accepted')}>
                  Accept the risk
                </Button>
                <Button small variant="secondary" onClick={() => decide.mutate('false_positive')}>
                  False positive
                </Button>
              </div>
            </>
          )}
        </div>
      </div>
    </Card>
  )
}
