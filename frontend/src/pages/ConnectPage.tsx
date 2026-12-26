import { Copy } from 'lucide-react'
import { useToast } from '../components/toast'
import { Button, Card, PageHeader } from '../components/ui'

const commandLine = `cd codeguard/backend
pip install -r requirements-check.txt
python -m app.check ../../my-project
python -m app.check ../../my-project --fix`

const githubAction = `name: CodeGuard
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: YOUR-NAME/codeguard-ai@main
        with:
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: codeguard.sarif`

const mcpServer = `{
  "mcpServers": {
    "codeguard": {
      "command": "python",
      "args": ["-m", "app.mcp_server"],
      "cwd": "/path/to/codeguard/backend"
    }
  }
}`

function Example({ text }: { text: string }) {
  const toast = useToast()
  const copy = () =>
    navigator.clipboard
      .writeText(text)
      .then(() => toast.success('Copied'))
      .catch(toast.error)
  return (
    <div className="mt-3">
      <pre className="overflow-x-auto rounded-control border border-line bg-page p-3 font-mono text-[13px] leading-6">
        {text}
      </pre>
      <Button small variant="secondary" className="mt-2" onClick={copy}>
        <Copy className="size-4" /> Copy
      </Button>
    </div>
  )
}

export function ConnectPage() {
  return (
    <>
      <PageHeader title="Use it elsewhere" subtitle="The same rules, without opening this website." />
      <div className="grid items-start gap-5 *:min-w-0 xl:grid-cols-2">
        <Card title="In every pull request">
          <p>
            The GitHub Action checks new code before it is merged. The findings appear next to the
            changed lines, and the build stops when a serious one is found.
          </p>
          <Example text={githubAction} />
        </Card>
        <div className="space-y-5">
          <Card title="On the command line">
            <p>
              Checks a folder in a few seconds. It needs no account, and your code stays on your
              computer. With --fix it repairs what has one clear solution.
            </p>
            <Example text={commandLine} />
          </Card>
          <Card title="In an AI assistant">
            <p>
              The MCP server gives AI assistants three tools: check code, fix code and explain a
              rule. So the code an assistant writes is checked at once.
            </p>
            <Example text={mcpServer} />
          </Card>
        </div>
      </div>
    </>
  )
}
