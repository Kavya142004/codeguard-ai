import { CheckCircle2, Clock, Loader2, XCircle } from 'lucide-react'
import type { Scan } from '../lib/scans'
import { useEffect, useState } from 'react'
import { api } from '../lib/api'
import { Badge, cx } from './ui'

type Progress = Pick<Scan, 'status' | 'step' | 'progress'>

/** Follows a running scan live and calls onDone when it is finished. */
export function ScanProgress({ scan, onDone }: { scan: Scan; onDone: () => void }) {
  const [now, setNow] = useState<Progress>(scan)
  useEffect(() => {
    const stop = new AbortController()
    api
      .stream<Progress>(`/scans/${scan.id}/events`, setNow, stop.signal)
      .then(onDone)
      .catch(() => {}) // the page also asks for the status every few seconds
    return () => stop.abort()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scan.id])
  return (
    <div role="status">
      <p className="mb-2 flex justify-between font-semibold">
        <span>{now.status === 'queued' ? 'Waiting for the worker' : now.step}</span>
        <span className="tabular-nums text-muted">{now.progress}%</span>
      </p>
      <div className="h-2 overflow-hidden rounded-full bg-hover">
        <div
          className="h-full rounded-full bg-accent transition-[width] duration-500"
          style={{ width: `${now.progress}%` }}
        />
      </div>
    </div>
  )
}

/** A patch: removed lines are red, new lines are green. */
export function Patch({ text }: { text: string }) {
  const lines = text
    .split('\n')
    .slice(4)
    .filter((line) => line && !line.startsWith('\\'))
  return (
    <pre className="overflow-x-auto rounded-control border border-line bg-page py-2 font-mono text-[13px] leading-6">
      {lines.map((line, i) => (
        <div
          key={i}
          className={cx(
            'w-max min-w-full px-3',
            line[0] === '+' && 'bg-success-soft text-success-ink',
            line[0] === '-' && 'bg-danger-soft text-danger-ink',
            line[0] === '@' && 'text-muted',
          )}
        >
          {line}
        </div>
      ))}
    </pre>
  )
}

/** Shows if the scan is waiting, failed, or passed the quality gate. */
export function ScanStatus({ scan }: { scan: Scan }) {
  if (scan.status === 'queued')
    return (
      <Badge>
        <Clock className="size-3.5" /> Waiting
      </Badge>
    )
  if (scan.status === 'running')
    return (
      <Badge tone="accent">
        <Loader2 className="size-3.5 animate-spin" /> Running
      </Badge>
    )
  if (scan.status === 'failed')
    return (
      <Badge tone="danger">
        <XCircle className="size-3.5" /> Scan failed
      </Badge>
    )
  return scan.passed ? (
    <Badge tone="success">
      <CheckCircle2 className="size-3.5" /> Gate passed
    </Badge>
  ) : (
    <Badge tone="danger">
      <XCircle className="size-3.5" /> Gate not passed
    </Badge>
  )
}

/** Last part of a path is what people look for, so it gets the strong color. */
export function FilePath({ path, line }: { path: string; line?: number }) {
  const cut = path.lastIndexOf('/') + 1
  return (
    <span className="break-all font-mono text-[13px]">
      <span className="text-muted">{path.slice(0, cut)}</span>
      {path.slice(cut)}
      {line !== undefined && <span className="text-muted">:{line}</span>}
    </span>
  )
}
