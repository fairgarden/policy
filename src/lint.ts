import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { main as markdownlint } from 'markdownlint-cli2'
import { assemble, type Layer } from './layers.ts'
import { OPA } from './opa.ts'
import { REGAL } from './regal.ts'
import { LinkError } from './standards.ts'
import { askTool } from './tools.ts'

/**
 * Linting an organization's policy: that it compiles with the layers beneath
 * it, strictly, what Regal finds in it, and what markdownlint finds in the
 * words beside it. Only the organization's own files are judged. The layers
 * beneath it are read, so that what it refers to in them is found, but
 * whatever they have to answer for is their modules' to fix, in their own
 * repositories, where `fg-policy lint` runs on them alone.
 *
 * Regal reads the repository's own configuration, `.regal/config.yaml`, and
 * its own rules beside it in `.regal/rules/`, found from the organization's
 * folder up, as an editor's Regal finds them; and markdownlint its own, as
 * markdownlint-cli2 and the editor's extension find it. What the editor marks
 * is what this fails on. fg-policy has no configuration of its own for either.
 */

/** Where Regal's configuration files can be, in a folder. */
const CONFIGS = ['.regal/config.yaml', '.regal.yaml']

/**
 * The Regal configuration a policy is linted with: the nearest above its
 * folder, as Regal finds it, if there is one.
 */
export const regalConfigFor = (dir: string): string | undefined => {
  for (let at = path.resolve(dir); ; at = path.dirname(at)) {
    for (const name of CONFIGS) {
      if (existsSync(path.join(at, name))) return path.join(at, name)
    }
    if (path.dirname(at) === at) return undefined
  }
}

/** Where markdownlint's configuration can be, in a folder, as markdownlint-cli2 and the editor's extension read it. */
const MARKDOWN_CONFIGS = [
  '.markdownlint-cli2.jsonc',
  '.markdownlint-cli2.yaml',
  '.markdownlint-cli2.cjs',
  '.markdownlint-cli2.mjs',
  '.markdownlint.jsonc',
  '.markdownlint.json',
  '.markdownlint.yaml',
  '.markdownlint.yml',
  '.markdownlint.cjs',
  '.markdownlint.mjs',
]

/**
 * The folder markdownlint is run from, which its configuration is read from
 * down to each file: the nearest above the organization's that has one, or
 * else its repository's root, as an editor opened on the repository has it.
 */
export const markdownRootFor = (dir: string): { root: string; config?: string } => {
  let repository: string | undefined
  for (let at = path.resolve(dir); ; at = path.dirname(at)) {
    const config = MARKDOWN_CONFIGS.find((name) => existsSync(path.join(at, name)))
    if (config) return { root: at, config: path.join(at, config) }
    repository ??= existsSync(path.join(at, '.git')) ? at : undefined
    if (path.dirname(at) === at) return { root: repository ?? path.resolve(dir) }
  }
}

export interface Problem {
  /** Where, relative to where it was linted from. */
  file: string
  row?: number
  col?: number
  /** What says so: `opa` for the compiler, or Regal's category and rule. */
  rule: string
  message: string
  level: 'error' | 'warning'
  /** Where to read more. */
  documentation?: string
}

interface OpaError {
  message: string
  code: string
  location?: { file: string; row: number; col: number }
}

interface RegalViolation {
  title: string
  description: string
  category: string
  level: 'error' | 'warning'
  related_resources?: Array<{ description: string; ref: string }>
  location: { file: string; row: number; col: number }
}

const shown = (file: string, cwd: string) => {
  const relative = path.relative(cwd, file).split(path.sep).join('/')
  return relative.startsWith('..') ? file : relative
}

/** What opa said, in the files it was said about: each laid out under its layer's path, read back to where it is kept. */
const opaProblems = (stdout: string, assembled: string, layers: Array<Layer & { dir: string }>, cwd: string) => {
  let errors: OpaError[]
  try {
    ;({ errors = [] } = JSON.parse(stdout) as { errors?: OpaError[] })
  } catch {
    throw new Error(`opa check said what it could not say as JSON:\n${stdout}`)
  }
  return errors.map((error): Problem & { layer?: Layer } => {
    const at = error.location ? path.relative(assembled, path.resolve(assembled, error.location.file)).split(path.sep).join('/') : ''
    const layer = [...layers].sort((a, b) => b.path.length - a.path.length).find((candidate) => at.startsWith(`${candidate.path}/`))
    const file = layer ? shown(path.join(layer.dir, at.slice(layer.path.length + 1)), cwd) : at
    return {
      file,
      row: error.location?.row,
      col: error.location?.col,
      rule: `opa/${error.code}`,
      message: error.message,
      level: 'error',
      layer,
    }
  })
}

/**
 * Lint the last of `layers`, the organization's, on top of those beneath it.
 * Returns what was found, errors first; any error fails it.
 */
export const lintLayers = async (
  layers: Array<Layer & { dir: string }>,
  { cwd = process.cwd() }: { cwd?: string } = {}
): Promise<{ problems: Problem[]; config: string | undefined; markdown: string | undefined }> => {
  const own = layers.at(-1)!
  const used = regalConfigFor(own.dir)
  const markdown = markdownRootFor(own.dir).config
  const scratch = mkdtempSync(path.join(tmpdir(), 'fg-policy-lint-'))
  try {
    // Laid out as it is built, with the organization's tests, which are linted too.
    let linked: string | undefined
    try {
      ;({ linked } = assemble(layers, scratch, { tests: true }))
    } catch (error) {
      // How the layers fit together: nothing can be built from them until they do.
      if (!(error instanceof LinkError)) throw error
      return { problems: [{ file: shown(own.dir, cwd), rule: 'fg-policy/layers', message: error.message, level: 'error' }], config: used, markdown }
    }
    const check = async (strict: boolean) => {
      const { status, stdout, stderr } = await askTool(
        OPA,
        ['check', ...(strict ? ['--strict'] : []), '--max-errors', '-1', '--format', 'json', '.'],
        scratch
      )
      // Its errors, as JSON, are on stderr.
      return status === 0 ? [] : opaProblems(stderr.trim() || stdout, scratch, layers, cwd)
    }
    // Whatever does not compile, in any layer, stops it: nothing can be built from it.
    const broken = await check(false)
    if (broken.length > 0) return { problems: broken.map(({ layer: _layer, ...problem }) => problem), config: used, markdown }
    // What only the strict compiler finds is the organization's to answer for in its own files.
    const strict = (await check(true)).filter((problem) => problem.layer === own).map(({ layer: _layer, ...problem }) => problem)
    return { problems: [...strict, ...(await regalProblems(layers, cwd, linked)), ...(await markdownProblems(own.dir, cwd))], config: used, markdown }
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}

/**
 * What Regal finds in the organization's files, reading the layers beneath,
 * and the standards' packages the build wrote, for what they refer to.
 */
const regalProblems = async (layers: Array<Layer & { dir: string }>, cwd: string, linked?: string): Promise<Problem[]> => {
  const own = layers.at(-1)!
  // Regal takes its configuration from the first folder it is given: the organization's, so its repository's rules apply.
  const { status, stdout, stderr } = await askTool(
    REGAL,
    ['lint', '--format', 'json', own.dir, ...layers.slice(0, -1).map((layer) => layer.dir), ...(linked ? [linked] : [])],
    cwd
  )
  // 0: nothing, 2: only warnings, 3: errors. Anything else is Regal failing.
  if (![0, 2, 3].includes(status)) throw new Error(`regal lint failed (${status}):\n${stderr || stdout}`)
  const { violations = [] } = JSON.parse(stdout) as { violations?: RegalViolation[] }
  const mine = path.resolve(own.dir)
  return violations
    .filter((violation) => {
      const file = path.resolve(cwd, violation.location.file)
      return file === mine || file.startsWith(`${mine}${path.sep}`)
    })
    .map((violation) => ({
      file: shown(path.resolve(cwd, violation.location.file), cwd),
      row: violation.location.row,
      col: violation.location.col,
      rule: `${violation.category}/${violation.title}`,
      message: violation.description,
      level: violation.level,
      documentation: violation.related_resources?.find((resource) => resource.description === 'documentation')?.ref,
    }))
}

interface MarkdownResult {
  fileName: string
  lineNumber: number
  ruleNames: string[]
  ruleDescription: string
  ruleInformation?: string
  errorDetail?: string | null
  errorRange?: [number, number] | null
  severity?: 'error' | 'warning'
}

/** What markdownlint finds in the organization's Markdown, its pages and comments, by its repository's configuration. */
export const markdownProblems = async (dir: string, cwd = process.cwd()): Promise<Problem[]> => {
  const { root } = markdownRootFor(dir)
  const within = path.relative(root, path.resolve(dir)).split(path.sep).join('/')
  const results: MarkdownResult[] = []
  await markdownlint({
    directory: root,
    argv: [`${within ? `${within}/` : ''}**/*.md`, '#**/node_modules'],
    optionsOverride: { outputFormatters: [[({ results: found }: { results: MarkdownResult[] }) => void results.push(...found)]] },
    logMessage: () => {},
    logError: () => {},
  })
  return results.map((result) => ({
    file: shown(path.resolve(root, result.fileName), cwd),
    row: result.lineNumber,
    ...(result.errorRange ? { col: result.errorRange[0] } : {}),
    rule: `markdownlint/${result.ruleNames.join('/')}`,
    message: result.errorDetail ? `${result.ruleDescription}: ${result.errorDetail}` : result.ruleDescription,
    level: result.severity === 'warning' ? 'warning' : 'error',
    ...(result.ruleInformation ? { documentation: result.ruleInformation } : {}),
  }))
}

/** The problems, by file and line, and a sentence on how many: for a terminal. */
export const describeProblems = (problems: Problem[]): string => {
  const sorted = [...problems].sort(
    (a, b) => a.file.localeCompare(b.file) || (a.row ?? 0) - (b.row ?? 0) || (a.col ?? 0) - (b.col ?? 0)
  )
  const lines = sorted.map(
    (problem) =>
      `${problem.file}${problem.row ? `:${problem.row}${problem.col ? `:${problem.col}` : ''}` : ''}  ${problem.level === 'error' ? 'error' : 'warning'}  ${problem.message}  ${problem.rule}`
  )
  const read = new Map(sorted.flatMap((problem) => (problem.documentation ? [[problem.rule, problem.documentation]] : [])))
  if (read.size > 0) lines.push('', ...[...read].sort(([a], [b]) => a.localeCompare(b)).map(([rule, ref]) => `${rule}: ${ref}`))
  const errors = problems.filter((problem) => problem.level === 'error').length
  const warnings = problems.length - errors
  const files = new Set(problems.map((problem) => problem.file)).size
  const count = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`
  lines.push(
    ...(lines.length > 0 ? [''] : []),
    problems.length === 0
      ? 'Nothing to fix.'
      : `${[errors && count(errors, 'error'), warnings && count(warnings, 'warning')].filter(Boolean).join(' and ')} in ${count(files, 'file')}.`
  )
  return lines.join('\n')
}
