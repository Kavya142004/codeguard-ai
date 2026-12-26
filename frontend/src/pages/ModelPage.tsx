import { useQuery } from '@tanstack/react-query'
import { BarList, LineChart } from '../components/charts'
import { Card, PageHeader, QueryState } from '../components/ui'
import { api } from '../lib/api'
import { formatNumber } from '../lib/format'
import { featureNames } from '../lib/scans'

type Scores = {
  roc_auc: number
  average_precision: number
  found_in_20_percent_of_code: number
  lift_in_top_10_percent: number
}
type ModelCard = {
  model: string
  rows: number
  buggy: number
  repositories: string[]
  test_repositories: string[]
  test_rows: number
  cross_validation: Record<string, Scores>
  test: Scores
  test_size_only: Scores
  calibration: { predicted: number; actual: number }[]
  importance: Record<string, number>
}

const percent = (value: number) => `${(value * 100).toFixed(1)}%`
const decimal = (value: number) => value.toFixed(3)

const measures: {
  key: keyof Scores
  name: string
  meaning: string
  format: typeof percent
}[] = [
  {
    key: 'found_in_20_percent_of_code',
    name: 'Bugs found in 20% of the code',
    meaning: 'If you review the riskiest functions until you have read 20% of the lines',
    format: percent,
  },
  {
    key: 'roc_auc',
    name: 'ROC AUC',
    meaning: 'Chance that a buggy function is ranked above a clean one (0.5 is guessing)',
    format: decimal,
  },
  {
    key: 'average_precision',
    name: 'Average precision',
    meaning: 'Quality of the ranking when bugs are rare',
    format: decimal,
  },
  {
    key: 'lift_in_top_10_percent',
    name: 'Lift in the top 10%',
    meaning: 'How many times more bugs than in a random 10% of functions',
    format: (value) => `${value.toFixed(1)}x`,
  },
]

type Benchmark = {
  test: {
    pages: number
    found: number
    false_alarms: number
    categories: {
      name: string
      real: number
      found: number
      harmless: number
      false_alarms: number
    }[]
  }
}

function SecurityRules() {
  const benchmark = useQuery({
    queryKey: ['benchmark'],
    queryFn: () => api.get<Benchmark>('/benchmark'),
  })
  return (
    <QueryState query={benchmark}>
      {({ test }) => (
        <Card title="Security rules, tested with the OWASP Benchmark">
          <p className="max-w-prose">
            {test.pages} small web pages from the OWASP project, not used while the rules were written.
            CodeGuard finds <b>{percent(test.found)}</b> of the real problems and reports{' '}
            <b>{percent(test.false_alarms)}</b> of the harmless pages by mistake.
          </p>
          <div className="-mx-5 mt-4 overflow-x-auto">
            <table className="w-full text-left">
              <thead>
                <tr className="border-b border-line text-sm text-muted">
                  <th className="px-5 pb-2 font-semibold">Problem</th>
                  <th className="px-5 pb-2 text-right font-semibold">Found</th>
                  <th className="px-5 pb-2 text-right font-semibold">False alarms</th>
                </tr>
              </thead>
              <tbody>
                {test.categories.map((c) => (
                  <tr key={c.name} className="border-b border-line last:border-0">
                    <td className="px-5 py-2">{c.name}</td>
                    <td className="px-5 text-right tabular-nums">
                      {c.found} of {c.real}
                    </td>
                    <td className="px-5 text-right tabular-nums">
                      {c.false_alarms} of {c.harmless}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </QueryState>
  )
}

export function ModelPage() {
  const card = useQuery({
    queryKey: ['model-card'],
    queryFn: () => api.get<ModelCard>('/model-card'),
  })
  return (
    <>
      <PageHeader
        title="How good is it?"
        subtitle="Both parts of CodeGuard, tested with code they were not made with."
      />
      <QueryState query={card}>
        {(data) => (
          <div className="space-y-5">
            <Card
              title={`Risk model: result on ${data.test_repositories.length} projects the model never saw`}
            >
              <div className="-mx-5 overflow-x-auto">
                <table className="w-full text-left">
                  <thead>
                    <tr className="border-b border-line text-sm text-muted">
                      <th className="px-5 pb-2 font-semibold">Measure</th>
                      <th className="px-5 pb-2 text-right font-semibold">This model</th>
                      <th className="px-5 pb-2 text-right font-semibold">Longest function first</th>
                    </tr>
                  </thead>
                  <tbody>
                    {measures.map((m) => {
                      const better = data.test[m.key] > data.test_size_only[m.key]
                      return (
                        <tr key={m.key} className="border-b border-line last:border-0">
                          <td className="min-w-64 px-5 py-3">
                            <p className="font-semibold">{m.name}</p>
                            <p className="text-sm text-muted">{m.meaning}</p>
                          </td>
                          <td
                            className={`px-5 text-right text-lg tabular-nums ${better ? 'font-bold' : ''}`}
                          >
                            {m.format(data.test[m.key])}
                          </td>
                          <td
                            className={`px-5 text-right text-lg tabular-nums ${better ? '' : 'font-bold'}`}
                          >
                            {m.format(data.test_size_only[m.key])}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
              <p className="mt-4 max-w-prose">
                <b>What this means:</b> the model finds more bugs for the same amount of reading. Over
                the whole list (ROC AUC) it is not better than sorting by length, because long functions
                have more bugs simply because they are long. Use the prediction to choose where to look
                first, not as proof.
              </p>
            </Card>
            <div className="grid gap-5 *:min-w-0 lg:grid-cols-2">
              <Card title="Is the predicted risk realistic?">
                <LineChart
                  labels={data.calibration.map((_, i) => `${i * 10 + 10}%`)}
                  format={(value) => `${(value * 100).toFixed(0)}%`}
                  summary="Predicted and real share of buggy functions, from low to high risk"
                  series={[
                    {
                      name: 'Predicted',
                      color: 'var(--series-1)',
                      values: data.calibration.map((c) => c.predicted),
                    },
                    {
                      name: 'Real',
                      color: 'var(--series-2)',
                      values: data.calibration.map((c) => c.actual),
                    },
                  ]}
                />
                <p className="mt-2 text-sm text-muted">
                  Test functions in ten equal groups, from the lowest to the highest predicted risk.
                </p>
              </Card>
              <Card title="Other models we tried">
                <BarList
                  data={Object.entries(data.cross_validation)
                    .map(([label, s]) => ({
                      label,
                      value: s.average_precision,
                    }))
                    .sort((a, b) => b.value - a.value)}
                  format={decimal}
                />
                <p className="mt-3 text-sm text-muted">
                  Average precision in cross-validation, always on projects that were left out. The best
                  one was chosen: {data.model}.
                </p>
              </Card>
              <Card title="What matters most">
                <ul className="space-y-1.5">
                  {Object.entries(data.importance).map(([name, effect]) => (
                    <li key={name} className="flex justify-between gap-4">
                      <span>{featureNames[name] ?? name}</span>
                      <span className="tabular-nums text-muted">{effect.toFixed(2)}</span>
                    </li>
                  ))}
                </ul>
              </Card>
              <Card title="Training data">
                <p>
                  {formatNumber(data.rows)} functions from {data.repositories.length} Python projects,{' '}
                  {formatNumber(data.buggy)} of them were changed by a bug fix in the following months.
                </p>
                <p className="mt-3 text-sm text-muted">{data.repositories.join(', ')}</p>
                <p className="mt-3 text-sm text-muted">
                  A commit counts as a bug fix when its message says so. Some fixes are missed and some
                  are counted wrongly, so the labels are not perfect.
                </p>
              </Card>
            </div>
            <SecurityRules />
          </div>
        )}
      </QueryState>
    </>
  )
}
