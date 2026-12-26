import { ArrowRight } from 'lucide-react'
import { Link } from 'react-router-dom'
import { Brand } from '../components/Brand'
import { buttonClass, cx } from '../components/ui'
import { useAuth } from '../lib/auth'

const code = [
  { text: 'def find_orders(customer, status):' },
  { text: '    db = connect()' },
  {
    text: '    query = f"SELECT * FROM orders WHERE customer = \'{customer}\'"',
  },
  {
    text: '    return db.execute(query).fetchall()',
    finding: 'SQL built from strings',
    fix: 'Use placeholders and pass values as query parameters.',
  },
  { text: '' },
  { text: 'def load_basket(data):' },
  {
    text: '    return pickle.loads(data)',
    finding: 'Unsafe deserialization',
    fix: 'Use json, or yaml.safe_load() for YAML.',
  },
]

const features = [
  {
    title: 'Follows the input of the user',
    text: 'From the request through your functions to the dangerous line. 88.6% of the real problems found in the OWASP Benchmark, 11.4% false alarms.',
  },
  {
    title: 'Repairs, not only reports',
    text: 'Many findings come with a patch that was checked. Packages with known vulnerabilities get the version that is safe.',
  },
  {
    title: 'Where to review first',
    text: 'For GitHub projects a model learned from 20 open source projects ranks functions by bug risk and shows the reasons.',
  },
  {
    title: 'A clear pass or fail',
    text: 'Set a minimum score per project. Use it in every pull request, on the command line or from an AI assistant.',
  },
]

export function LandingPage() {
  const { user } = useAuth()
  return (
    <div>
      <header className="mx-auto flex max-w-6xl items-center justify-between px-4 py-5 sm:px-6">
        <Brand />
        <nav className="flex items-center gap-2">
          {user ? (
            <Link to="/app" className={buttonClass()}>
              Open dashboard
            </Link>
          ) : (
            <>
              <Link to="/login" className={buttonClass('ghost')}>
                Sign in
              </Link>
              <Link to="/register" className={cx(buttonClass(), 'max-sm:hidden')}>
                Create account
              </Link>
            </>
          )}
        </nav>
      </header>
      <main className="mx-auto max-w-6xl px-4 sm:px-6">
        <section className="grid items-end gap-8 pb-10 pt-12 md:grid-cols-[1.5fr_1fr]">
          <h1 className="text-4xl font-bold leading-[1.1] tracking-tight sm:text-5xl">
            Find the bug before your users do.
          </h1>
          <div>
            <p className="text-lg text-muted">
              CodeGuard reads your Python, JavaScript and TypeScript code, explains what is wrong and
              repairs it.
            </p>
            <Link to={user ? '/app/projects' : '/register'} className={cx(buttonClass(), 'mt-5')}>
              Scan your code <ArrowRight className="size-4" />
            </Link>
          </div>
        </section>
        <figure className="overflow-hidden rounded-card border border-[#1f3d46] bg-[#12252b] text-[#e5eef0]">
          <figcaption className="border-b border-[#1f3d46] px-5 py-2.5 font-mono text-[13px] text-[#9ab0b7]">
            shop/orders.py
          </figcaption>
          <div className="overflow-x-auto py-4 font-mono text-[14px] leading-7">
            {code.map((line, i) => (
              <div key={i}>
                <div className={cx('flex whitespace-pre', line.finding && 'bg-[#3a2326]')}>
                  <span className={cx('w-1 shrink-0', line.finding && 'bg-[#ef6a5b]')} />
                  <span className="w-12 shrink-0 pr-4 text-right text-[#6f8890]">{i + 14}</span>
                  {line.text || ' '}
                </div>
                {line.finding && (
                  <p className="border-y border-[#1f3d46] bg-[#1a3139] py-2.5 pl-13 pr-5 font-sans text-[15px]">
                    <b className="text-[#ffb3a8]">{line.finding}.</b> {line.fix}
                  </p>
                )}
              </div>
            ))}
          </div>
        </figure>
        <section className="grid gap-x-10 gap-y-8 py-16 sm:grid-cols-2 lg:grid-cols-4">
          {features.map((feature) => (
            <div key={feature.title} className="border-t-2 border-accent pt-4">
              <h2 className="font-bold">{feature.title}</h2>
              <p className="mt-2 text-muted">{feature.text}</p>
            </div>
          ))}
        </section>
      </main>
      <footer className="mx-auto max-w-6xl px-4 pb-8 text-sm text-muted sm:px-6">
        Student project. Your code is only read, never executed.
      </footer>
    </div>
  )
}
