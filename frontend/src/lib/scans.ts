import type { Tone } from '../components/ui'

export type Severity = 'critical' | 'high' | 'medium' | 'low'

export type Scan = {
  id: string
  project_id: string
  status: 'queued' | 'running' | 'completed' | 'failed'
  step: string
  progress: number
  source: 'snippet' | 'zip' | 'github'
  source_name: string
  error: string | null
  created_at: string
  finished_at: string | null
  score: number | null
  passed: boolean | null
  has_history: boolean
  files: number
  lines: number
  functions: number
  critical: number
  high: number
  medium: number
  low: number
  new_findings: number
  fixed_findings: number
  high_risk_functions: number
}

export type Project = {
  id: string
  name: string
  description: string
  repo_url: string | null
  minimum_score: number
  created_at: string
  latest_scan: Scan | null
}

export type Finding = {
  id: string
  file_id: string
  path: string
  line: number
  rule_id: string
  rule_name: string
  category: string
  severity: Severity
  message: string
  code: string
  way: [number, string][]
  can_fix: boolean
  suggestion: string
  cwe: string | null
  is_new: boolean
  decision: 'accepted' | 'false_positive' | null
  note: string
}

export type Reason = { feature: string; value: number; effect: number }

export type FunctionResult = {
  id: string
  file_id: string
  path: string
  name: string
  start_line: number
  end_line: number
  complexity: number
  sloc: number
  max_nesting: number
  risk_probability: number | null
  risk_percentile: number | null
  risk_level: 'high' | 'medium' | 'low' | null
  reasons: Reason[] | null
}

export const severities: Severity[] = ['critical', 'high', 'medium', 'low']
export const severityTone: Record<Severity, Tone> = {
  critical: 'danger',
  high: 'serious',
  medium: 'warning',
  low: 'neutral',
}
export const severityColor: Record<Severity, string> = {
  critical: 'var(--danger)',
  high: 'var(--serious)',
  medium: 'var(--warning)',
  low: 'var(--line-strong)',
}
export const riskTone = {
  high: 'serious',
  medium: 'warning',
  low: 'neutral',
} as const

export const isActive = (scan: Scan | null | undefined) =>
  scan?.status === 'queued' || scan?.status === 'running'

/** Names for the model features, used in explanations. */
export const featureNames: Record<string, string> = {
  loc: 'Lines with comments',
  sloc: 'Lines in the function',
  cyclomatic: 'Complexity',
  cognitive: 'How hard it is to read',
  n_defaults: 'Default values',
  n_returns: 'Return statements',
  n_raises: 'Raise statements',
  n_try: 'Try blocks',
  n_loops: 'Loops',
  n_bool_ops: 'And / or operators',
  n_compares: 'Comparisons',
  n_calls: 'Calls',
  n_unique_calls: 'Different functions called',
  n_assigns: 'Assignments',
  n_attributes: 'Attribute accesses',
  n_nested_functions: 'Functions inside of it',
  n_decorators: 'Decorators',
  n_self_writes: 'Changes to self',
  halstead_volume: 'Amount of code (Halstead volume)',
  halstead_difficulty: 'Difficulty (Halstead)',
  is_method: 'Is a method',
  is_async: 'Is async',
  file_imports: 'Imports in the file',
  max_nesting: 'Nesting depth',
  n_params: 'Parameters',
  n_literals: 'Fixed values in the code',
  comment_ratio: 'Share of comments',
  has_docstring: 'Has a docstring',
  file_loc: 'Lines in the file',
  file_functions: 'Functions in the file',
  h_recent_commits: 'Recent changes to the file',
  h_recent_fixes: 'Recent bug fixes in the file',
  h_commits: 'Changes to the file in a year',
  h_fixes: 'Bug fixes in the file in a year',
  h_authors: 'Authors of the file',
  h_days_since_change: 'Days since the file changed',
  h_commit_share: 'Share of all changes in the project',
  h_fix_ratio: 'Share of changes that were bug fixes',
  f_commits: 'Changes to the function in a year',
  f_fixes: 'Bug fixes in the function in a year',
  f_authors: 'Authors of the function',
  f_days_since_change: 'Days since the function changed',
  f_recent_commits: 'Recent changes to the function',
  f_recent_fixes: 'Recent bug fixes in the function',
}
