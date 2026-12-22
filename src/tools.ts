import { spawn, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, renameSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'

/**
 * A command-line tool that building, testing or linting needs and a service
 * never does: opa, or Regal. Taken from its variable, or the PATH, or else
 * fetched: a pinned release, checked against its checksum before it is ever
 * run, and kept for next time. So a policy can be built and checked on a
 * host that has never heard of either.
 */
export interface Tool {
  /** What it is called on the PATH. */
  name: string
  /** The variable that can name it instead. */
  variable: string
  version: string
  /** Each platform's release, as `${process.platform}-${process.arch}`. */
  releases: Record<string, { file: string; sha256: string }>
  /** Where a release is published. */
  url: (file: string) => string
  /** Where to read how to install it, for a platform with no release. */
  install: string
}

const works = (command: string) => spawnSync(command, ['version'], { stdio: 'ignore' }).status === 0

/** Beside the nearest node_modules, so a build cache keeps it; else the temp directory. */
const cacheDir = () => {
  for (let dir = process.cwd(); ; dir = path.dirname(dir)) {
    if (existsSync(path.join(dir, 'node_modules'))) return path.join(dir, 'node_modules', '.cache', 'fg-policy')
    if (path.dirname(dir) === dir) return path.join(tmpdir(), 'fg-policy')
  }
}

const found = new Map<string, Promise<string>>()

export const findTool = (tool: Tool): Promise<string> => {
  const known = found.get(tool.name)
  if (known) return known
  const finding = (async () => {
    const named = process.env[tool.variable]
    if (named) return named
    if (works(tool.name)) return tool.name

    const platform = `${process.platform}-${process.arch}`
    const release = tool.releases[platform]
    if (!release) {
      throw new Error(
        `There is no ${tool.name} CLI, and no ${tool.name} release to fetch for ${platform}. Install it ` +
          `(${tool.install}), or set ${tool.variable} to its path.`
      )
    }
    const file = path.join(cacheDir(), `${tool.name}-${tool.version}${process.platform === 'win32' ? '.exe' : ''}`)
    if (existsSync(file)) return file

    const url = tool.url(release.file)
    console.error(`Fetching ${tool.name} ${tool.version} for ${platform}…`)
    const response = await fetch(url)
    if (!response.ok) throw new Error(`Fetching ${url} failed: ${response.status}`)
    const bytes = Buffer.from(await response.arrayBuffer())
    const sha256 = createHash('sha256').update(bytes).digest('hex')
    if (sha256 !== release.sha256) {
      throw new Error(`${url} is not the ${tool.name} ${tool.version} release: its SHA-256 is ${sha256}.`)
    }
    mkdirSync(path.dirname(file), { recursive: true })
    const partial = `${file}.${process.pid}`
    writeFileSync(partial, bytes)
    chmodSync(partial, 0o755)
    renameSync(partial, file)
    return file
  })()
  found.set(tool.name, finding)
  return finding
}

/** A tool has already said what went wrong; only its exit status is left to pass on. */
export class ToolFailed extends Error {
  readonly status: number

  constructor(name: string, status: number) {
    super(`${name} exited with ${status}`)
    this.name = 'ToolFailed'
    this.status = status
  }
}

/** Run a tool, its output going to this process's. */
export const runTool = async (tool: Tool, args: string[], cwd?: string) => {
  const running = spawn(await findTool(tool), args, { stdio: 'inherit', cwd })
  const status = await new Promise<number>((resolve, reject) => {
    running.on('error', reject)
    running.on('close', (code) => resolve(code ?? 1))
  })
  if (status !== 0) throw new ToolFailed(tool.name, status)
}

/** As much of what a tool said as says what went wrong. */
const SAID = 4_000

/** Run a tool at `command` where nobody is watching, as in a service: what it says when it fails is in the error. */
export const runQuietly = async (command: string, args: string[], cwd?: string) => {
  const running = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'], cwd })
  let said = ''
  // opa says what is wrong with a policy on one, and what is wrong with how it was run on the other.
  for (const stream of [running.stdout, running.stderr]) stream.setEncoding('utf8').on('data', (text: string) => (said = (said + text).slice(0, SAID)))
  const status = await new Promise<number>((resolve, reject) => {
    running.on('error', reject)
    running.on('close', (code) => resolve(code ?? 1))
  })
  if (status !== 0) throw new Error(said.trim() || `${path.basename(command)} exited with ${status}`)
}

/** Run a tool and keep what it says, whatever its exit status, for the caller to read. */
export const askTool = async (tool: Tool, args: string[], cwd?: string) => {
  const result = spawnSync(await findTool(tool), args, { cwd, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 })
  if (result.error) throw result.error
  return { status: result.status ?? 1, stdout: result.stdout, stderr: result.stderr }
}
