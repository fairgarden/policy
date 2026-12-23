import { copyFileSync, existsSync, globSync, mkdirSync, readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import type { Manifest } from './bundle.ts'
import { PAGE, pagePath, sourcePath } from './bundle.ts'
import { annotationsIn, linkedRego, LinkError, tenancyIn, type RegoText } from './standards.ts'
import { MINIFIED_KEY } from './minify.ts'
import { pathOf, segmentsOf } from './packages.ts'

/**
 * An organization's policy is built in layers, so that upgrading a service
 * brings its rules along and the organization's own choices survive it:
 *
 * - **Base layers** come with the services, as each one's `policies/`: the
 *   decisions it asks, the rules it ships, and the extension points those
 *   rules read — partial rules such as `withheld[scope]`, and settings in
 *   `data.json`. They move when the service is upgraded.
 * - **A parent layer** is the organization's policy of a distribution this
 *   one extends, as it was published: its choices, which this one builds on.
 * - **The organization's layer** is the distribution's own `policies/`: its
 *   `.manifest`, and whatever it adds to those extension points, overrides
 *   in settings, or writes anew. An upgrade does not touch it.
 *
 * Rego from every layer is compiled together, so the organization's files
 * add to a service's rules in the same package. Settings are merged, the
 * organization's winning. A package a parent writes, beyond the services',
 * is the parent's: the organization adds rules of its own beside it, never
 * into it. Each standard a policy says it answers is written by the build,
 * from every layer's answers: see `standards.ts`.
 */
export interface Layer {
  /** Where it was, relative to where the bundle was built: `apps/id/policies`. */
  path: string
  role: 'base' | 'parent' | 'organization'
  /** The package it came with, and at which version. */
  package?: string
  version?: string
  /**
   * Whether anybody can read it where it is kept, as the build found it: a
   * public repository. Not said is no.
   */
  public?: boolean
}

/**
 * The manifest's `metadata` keys a build writes: the layers, the commit
 * built, which files are not as any repository has them, and how it is
 * minified (`MINIFIED_KEY`). The rest of `metadata` is the organization's.
 */
export const LAYERS_KEY = 'layers'
export const COMMIT_KEY = 'commit'
export const ADOPTED_KEY = 'adopted'

const packageNear = (from: string): { package?: string; version?: string } => {
  for (let dir = from; ; dir = path.dirname(dir)) {
    const file = path.join(dir, 'package.json')
    if (existsSync(file)) {
      const { name, version } = JSON.parse(readFileSync(file, 'utf8')) as { name?: string; version?: string }
      return { package: name, version }
    }
    if (path.dirname(dir) === dir) return {}
  }
}

/** Where a layer was, relative to the build; outside it, by its package. */
const layerPath = (dir: string, cwd: string) => {
  const relative = path.relative(cwd, dir).split(path.sep).join('/')
  if (relative && !relative.startsWith('..')) return relative
  const { package: name } = packageNear(dir)
  return name ? `${name}/${path.basename(dir)}` : path.basename(dir)
}

/**
 * Each layer's Rego is laid out under its path, so no two may share one: a
 * later duplicate gets a suffix, and the organization's is never the one
 * renamed.
 */
const uniquePaths = <L extends Layer>(layers: L[]): L[] => {
  const used = new Set<string>()
  const named = [...layers].reverse().map((layer) => {
    let candidate = layer.path
    for (let n = 2; used.has(candidate); n += 1) candidate = `${layer.path}-${n}`
    used.add(candidate)
    return { ...layer, path: candidate }
  })
  return named.reverse()
}

/**
 * The layers, bases first: each base is a directory or a glob of them
 * (`apps/*\/policies`); then any parents, directories; then `organization`,
 * the organization's own.
 */
export const findLayers = (
  organization: string,
  bases: string[],
  cwd = process.cwd(),
  parents: string[] = []
): Array<Layer & { dir: string }> => {
  const own = path.resolve(cwd, organization)
  if (!existsSync(/* turbopackIgnore: true */ own)) throw new Error(`There is no ${organization} directory.`)
  const dirs = new Set<string>()
  for (const pattern of bases) {
    const matches = /[*?[{]/.test(pattern) ? globSync(pattern, { cwd }).sort() : [pattern]
    for (const match of matches) {
      const dir = path.resolve(cwd, match)
      if (!existsSync(/* turbopackIgnore: true */ dir) || !statSync(/* turbopackIgnore: true */ dir).isDirectory()) throw new Error(`There is no ${match} directory.`)
      if (dir !== own) dirs.add(dir)
    }
  }
  return uniquePaths([
    ...[...dirs].map((dir) => ({ dir, path: layerPath(dir, cwd), role: 'base' as const, ...packageNear(dir) })),
    ...parents.map((dir) => ({
      dir: path.resolve(cwd, dir),
      path: layerPath(path.resolve(cwd, dir), cwd),
      role: 'parent' as const,
      ...packageNear(path.resolve(cwd, dir)),
    })),
    { dir: own, path: layerPath(own, cwd), role: 'organization' as const, ...packageNear(own) },
  ])
}

/**
 * Every file in a layer, relative and with forward slashes; nothing installed
 * or hidden but `.manifest`. The walk never enters `node_modules` or a hidden
 * folder, and lists each real folder once, however many links lead to it: a
 * layer beside a workspace's packages has links to them, and one of those
 * that links back (a docs site and the design system it documents) would
 * otherwise be walked until memory ran out.
 */
const filesIn = (dir: string) => {
  const files: string[] = []
  const seen = new Set<string>()
  const walk = (relative: string): void => {
    const here = path.join(dir, relative)
    const real = realpathSync(here)
    if (seen.has(real)) return
    seen.add(real)
    for (const entry of readdirSync(here, { withFileTypes: true })) {
      const file = relative ? `${relative}/${entry.name}` : entry.name
      if (file !== '.manifest' && (entry.name === 'node_modules' || entry.name.startsWith('.'))) continue
      const stat = entry.isSymbolicLink() ? statSync(path.join(here, entry.name), { throwIfNoEntry: false }) : entry
      if (stat?.isDirectory()) walk(file)
      else if (stat?.isFile()) files.push(file)
    }
  }
  walk('')
  return files.sort()
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  Boolean(value) && typeof value === 'object' && !Array.isArray(value)

/** Settings are data, never prototypes. */
const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype'])

/** `over` on top of `under`: objects merge, anything else is replaced. */
const merge = (under: unknown, over: unknown): unknown =>
  isObject(under) && isObject(over)
    ? Object.fromEntries(
        [...new Set([...Object.keys(under), ...Object.keys(over)])].filter((key) => !UNSAFE_KEYS.has(key)).map((key) => [
          key,
          key in over ? merge(under[key], over[key]) : under[key],
        ])
      )
    : over

/** Where the build writes each standard's package, among the layers. */
const LINKED = 'standards'

const asPath = pathOf

/**
 * Whether a file in `pkg`, defining rules named `heads`, writes into `owned`:
 * a package at it or under it, or one above it with a rule that reaches into
 * it, as `budget.allow := true` in `handbook.trust.policies` reaches into
 * `handbook.trust.policies.budget`. Names are compared as Rego reads them.
 */
const writesInto = (pkg: string, heads: readonly string[], owned: string): boolean => {
  const [mine, theirs] = [segmentsOf(pkg), segmentsOf(owned)]
  if (theirs.every((segment, at) => mine[at] === segment)) return true
  return mine.length < theirs.length && mine.every((segment, at) => theirs[at] === segment) && heads.includes(theirs[mine.length])
}

/**
 * The packages each layer writes, and where: each package a parent writes,
 * beyond those a service does, is the parent's, and no layer after it may
 * write into it, by any name or any rule.
 */
const checkOwnership = (layers: ReadonlyArray<Layer & { dir: string }>, texts: readonly RegoText[]) => {
  const services = new Set<string>()
  const owner = new Map<string, { layer: number; file: string }>()
  const read = texts.flatMap(({ layer, file, text }) => {
    const { pkg, heads } = annotationsIn(text)
    return pkg ? [{ layer, file, pkg, heads }] : []
  })
  for (const { layer, pkg } of read) if (layers[layer].role === 'base') services.add(pkg)
  for (const { layer, file, pkg, heads } of read) {
    if (layers[layer].role === 'base' || services.has(pkg)) continue
    for (const [owned, first] of owner) {
      if (first.layer !== layer && layers[first.layer].role === 'parent' && writesInto(pkg, heads, owned)) {
        throw new LinkError(
          `${file} writes into ${owned}, which ${layers[first.layer].path} wrote first (${first.file}). What a policy follows is as it was written: write rules of your own, in a package of your own, beside it.`
        )
      }
    }
    if (!owner.has(pkg)) owner.set(pkg, { layer, file })
  }
  return { written: new Set([...services, ...owner.keys()]), services, read }
}

/** What the services' own packages are under, each by its name: `fairgarden.members`. */
const SERVICES = 'fairgarden'

/**
 * Nobody writes rules that decide nothing. An organization adds to a
 * service's rules in the service's package, and where no service here ships
 * that one, as when it has come to ask the documents instead, what was added
 * would be left out of every decision, and what it forbade allowed. Unless
 * something does ask it: a decision of its own, or another package.
 */
const checkAsked = (layers: ReadonlyArray<Layer>, texts: readonly RegoText[], services: ReadonlySet<string>) => {
  const files = texts.map((file) => ({ ...file, ...annotationsIn(file.text) }))
  const related = (one: string, other: string) => one === other || one.startsWith(`${other}.`) || other.startsWith(`${one}.`)
  for (const { layer, file, pkg } of files) {
    if (!pkg?.startsWith(`${SERVICES}.`) || layers[layer].role === 'base' || [...services].some((shipped) => related(pkg, shipped))) continue
    const asked = files.some((other) =>
      other.pkg !== undefined && related(other.pkg, pkg) ? other.annotated.some(({ annotation }) => annotation.entrypoint === true) : other.text.includes(`data.${pkg}`)
    )
    if (!asked) {
      throw new LinkError(
        `${file} adds to ${pkg}, and no service here has rules there to add to: nothing asks it, so it would decide nothing. Where the service asks the organization's documents now, write a policy that answers the standard it asks, with custom.standard.`
      )
    }
  }
}

/**
 * Lay the layers out in `into`, ready for `opa build` or `opa test`: each
 * layer's Rego under its own path, settings merged at theirs, each standard's
 * package as the layers answer it, and the organization's `.manifest` naming
 * the layers, with the roots of every one it follows. Tests come only from one
 * layer, and only when asked for: the last, by default. The layers beneath it
 * are what its tests were written against; `testsOf` runs a parent's again,
 * on top of what follows it, to show that nothing there changed what it says.
 * Where the bundle serves several tenants, `asking` runs them as one of
 * those: a question that names no tenant is asked as it.
 *
 * Returns where each layer's Rego is to be kept as written, the standards'
 * packages as the build wrote them among it, and each page the rules are read
 * from; and the folder in `into` those
 * are in, if it wrote any.
 */
export const assemble = (
  layers: Array<Layer & { dir: string }>,
  into: string,
  { tests = false, testsOf = layers.length - 1, commit, adopted = [], asking }: { tests?: boolean; testsOf?: number; commit?: string; adopted?: readonly string[]; asking?: string } = {}
): { sources: Array<{ name: string; from: string }>; linked?: string } => {
  const data = new Map<string, unknown>()
  const sources: Array<{ name: string; from: string }> = []
  const texts: RegoText[] = []
  let manifest: Manifest = {}
  const followedRoots: string[] = []
  // Whichever layer is on top is the organization here, as a parent is when its own tests run on what it follows: what it says for itself counts.
  const roleOf = (index: number) => (index === layers.length - 1 && layers[index].role !== 'base' ? 'organization' : layers[index].role)

  for (const [index, layer] of layers.entries()) {
    const role = roleOf(index)
    for (const file of filesIn(layer.dir)) {
      const from = path.join(layer.dir, file)
      const base = path.posix.basename(file)
      if (file === '.manifest') {
        const read = JSON.parse(readFileSync(from, 'utf8')) as Manifest
        if (role === 'organization') manifest = read
        else if (role === 'parent' && Array.isArray(read.roots)) followedRoots.push(...read.roots)
      } else if (base === 'data.json') {
        data.set(file, merge(data.get(file), JSON.parse(readFileSync(from, 'utf8'))))
      } else if (base === 'data.yaml' || base === 'data.yml') {
        throw new Error(`${layer.path}/${file}: write settings as data.json, so layers can be merged.`)
      } else if (file.endsWith('.rego')) {
        const isTest = file.endsWith('_test.rego')
        if (isTest && !(tests && index === testsOf)) continue
        const to = path.join(into, layer.path, file)
        mkdirSync(path.dirname(to), { recursive: true })
        copyFileSync(from, to)
        if (!isTest) {
          sources.push({ name: sourcePath(`${layer.path}/${file}`), from })
          texts.push({ layer: index, role, file: `${layer.path}/${file}`, text: readFileSync(from, 'utf8') })
        }
      } else if (base === PAGE) {
        // What the rules are read from: opa makes nothing of it, and people do.
        const to = path.join(into, layer.path, file)
        mkdirSync(path.dirname(to), { recursive: true })
        copyFileSync(from, to)
        sources.push({ name: pagePath(`${layer.path}/${file}`), from })
      }
    }
  }

  // Each standard's package, from what every layer says it answers; never one a layer writes itself.
  const { written, services, read } = checkOwnership(layers, texts)
  checkAsked(layers, texts, services)
  // Where the bundle serves several tenants, each with documents of its own, the organization's manifest says whose each root is.
  const tenancy = tenancyIn(manifest.metadata?.tenants)
  const linked = linkedRego(texts, tenancy, asking)
  let linkedDir = LINKED
  for (let n = 2; layers.some((layer) => layer.path === linkedDir || layer.path.startsWith(`${linkedDir}/`)); n += 1) linkedDir = `${LINKED}-${n}`
  for (const { pkg, text } of linked) {
    const reaching = read.some((file) => !services.has(file.pkg) && writesInto(file.pkg, file.heads, pkg))
    if (written.has(pkg) || reaching) {
      throw new LinkError(`${pkg} is written by a layer, and is a standard the build writes from what answers it. Say custom.standard on the policy that answers it instead.`)
    }
    const file = `${linkedDir}/${asPath(pkg)}.rego`
    mkdirSync(path.dirname(path.join(into, file)), { recursive: true })
    writeFileSync(path.join(into, file), text)
    sources.push({ name: sourcePath(file), from: path.join(into, file) })
  }

  // The organization's roots, with those of each it follows, and of what else is in the bundle: each service's packages, and each standard the build wrote.
  if (Array.isArray(manifest.roots)) {
    const roots = [...new Set([...manifest.roots, ...followedRoots])]
    const covered = (pkg: string) => roots.some((root) => root === '' || asPath(pkg) === root || asPath(pkg).startsWith(`${root}/`))
    for (const pkg of [...services, ...linked.map((file) => file.pkg)].sort((a, b) => a.length - b.length || (a < b ? -1 : 1))) if (!covered(pkg)) roots.push(asPath(pkg))
    manifest = { ...manifest, roots }
  }

  for (const [file, value] of data) {
    const to = path.join(into, file)
    mkdirSync(path.dirname(to), { recursive: true })
    writeFileSync(to, JSON.stringify(value))
  }
  // Only the build says a bundle is minified: said of a whole one, it would be asked for less than it has.
  const { [MINIFIED_KEY]: _minified, [ADOPTED_KEY]: _adopted, ...said } = manifest.metadata ?? {}
  writeFileSync(
    path.join(into, '.manifest'),
    JSON.stringify({
      ...manifest,
      metadata: {
        ...said,
        [LAYERS_KEY]: layers.map(({ dir: _dir, ...layer }) => layer),
        ...(commit ? { [COMMIT_KEY]: commit } : {}),
        ...(adopted.length > 0 ? { [ADOPTED_KEY]: adopted } : {}),
      },
    })
  )
  return { sources, ...(linked.length > 0 ? { linked: path.join(/* turbopackIgnore: true */ into, linkedDir) } : {}) }
}
