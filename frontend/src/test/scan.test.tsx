import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, expect, test, vi } from 'vitest'
import { ToastProvider } from '../components/toast'
import { Patch, ScanProgress, ScanStatus } from '../components/ScanParts'
import type { Scan } from '../lib/scans'
import { ScanPage } from '../pages/ScanPage'

const scan: Scan = {
  id: 's1',
  project_id: 'p1',
  status: 'completed',
  step: 'Finished',
  progress: 100,
  source: 'snippet',
  source_name: 'app.py',
  error: null,
  created_at: '2026-01-01T10:00:00Z',
  finished_at: '2026-01-01T10:00:01Z',
  score: 55,
  passed: false,
  has_history: false,
  files: 1,
  lines: 10,
  functions: 1,
  critical: 1,
  high: 0,
  medium: 0,
  low: 0,
  new_findings: 0,
  fixed_findings: 0,
  high_risk_functions: 0,
}
const page = (items: unknown[]) => ({
  items,
  total: items.length,
  page: 1,
  page_size: 20,
})

afterEach(() => vi.unstubAllGlobals())

test('status shows the result of the quality gate', () => {
  const { rerender } = render(<ScanStatus scan={scan} />)
  expect(screen.getByText('Gate not passed')).toBeInTheDocument()
  rerender(<ScanStatus scan={{ ...scan, passed: true }} />)
  expect(screen.getByText('Gate passed')).toBeInTheDocument()
  rerender(<ScanStatus scan={{ ...scan, status: 'queued', passed: null }} />)
  expect(screen.getByText('Waiting')).toBeInTheDocument()
})

test('progress of a scan arrives live', async () => {
  const lines = [
    'data: {"status":"running","step":"Checking 9 files","progress":40}\n\n',
    'data: {"status":"completed","step":"Finished","progress":100}\n\n',
  ]
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => new Response(lines.join(''))),
  )
  const done = vi.fn()
  render(<ScanProgress scan={{ ...scan, status: 'queued', progress: 0 }} onDone={done} />)
  expect(await screen.findByText('Finished')).toBeInTheDocument()
  expect(screen.getByText('100%')).toBeInTheDocument()
  await waitFor(() => expect(done).toHaveBeenCalledOnce())
})

test('a patch shows only the changes', () => {
  render(<Patch text={'diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1 +1 @@\n-old\n+new\n'} />)
  expect(screen.getByText('-old')).toBeInTheDocument()
  expect(screen.getByText('+new')).toBeInTheDocument()
  expect(screen.queryByText('--- a/a')).not.toBeInTheDocument()
})

test('scan without Git history shows no risk prediction', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string) => {
      const body = url.includes('/functions')
        ? page([
            {
              id: 'f',
              file_id: 'x',
              path: 'app.py',
              name: 'run',
              start_line: 1,
              end_line: 2,
              complexity: 3,
              sloc: 2,
              max_nesting: 0,
              risk_level: null,
              reasons: null,
            },
          ])
        : url.includes('/findings')
          ? page([])
          : { ...scan, project_name: 'Shop', minimum_score: 70 }
      return new Response(JSON.stringify(body))
    }),
  )
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter initialEntries={['/scans/s1']}>
        <ToastProvider>
          <Routes>
            <Route path="/scans/:id" element={<ScanPage />} />
          </Routes>
        </ToastProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  )
  expect(await screen.findByText('No findings match')).toBeInTheDocument()
  fireEvent.click(screen.getByRole('tab', { name: 'Functions' }))
  expect(await screen.findByText('run()')).toBeInTheDocument()
  expect(screen.getByText(/No risk prediction for this scan/)).toBeInTheDocument()
  expect(screen.queryByText('Predicted risk')).not.toBeInTheDocument()
})
