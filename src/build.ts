import { spawnSync } from 'node:child_process'
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { availableParallelism, tmpdir } from 'node:os'
import path from 'node:path'
import type { JWK } from 'jose'
import { isSourcePath, readBundle, regoPath, signFiles, type Bundle } from './bundle.ts'
import { openPolicy } from './engines.ts'
import { ADOPTED_KEY, assemble, COMMIT_KEY, LAYERS_KEY, type Layer } from './layers.ts'
import { minify, minifiedIn, isUnder } from './minify.ts'
import { opa } from './opa.ts'
import { isPublic } from './public.ts'
import { layOutOnly, namespacesIn, type LaidOut, type Namespace } from './split.ts'
import { tenancyIn } from './standards.ts'
import { tar, tarBrotli, untar } from './tar.ts'

/**
 * Building an organization's policy: its layers compiled into one bundle,
 * named by what is in it, and signed when there is a key. `fg-policy build`
 * and `fg-dist policy build` both come here.
 */

export interface BuildOptions {
  /** Bases first, the organization's last; from `findLayers`. */
  layers: Array<Layer & { dir: string }>
  /** Where to write the bundle. */
  out: string
  /**
   * The release it belongs to, such as the distribution's version. The
   * revision is this and a digest of the rules and settings, so each change
   * to either is a revision of its own. Defaults to the version in the
   * nearest package.json.
   */
  version?: string
  /** The whole revision, instead. */
  revision?: string
  /** A PEM private key (or PEM in base64): sign it, so it can be checked wherever it goes. */
  signingKey?: string
  keyId?: string
  /**
   * Write it minified too, beside the whole one: the same answers, without
   * what is only for people to read, and in Brotli, for the services here to
   * run. `policies.tar.gz` is then beside `policies.min.tar.br`, and is still
   * what anybody else reads, with an opa of their own.
   */
  minify?: boolean
  /**
   * Write each namespace's decisions as a minified bundle of their own too,
   * in a folder beside the whole one: `policies.split/membership.fairgarden.org.tar.br`.
   */
  split?: boolean
}

/** A bundle written: where, and what is in it. */
export interface Built {
  out: string
  bundle: Bundle
  archive: Uint8Array
}

export interface BuiltPolicy extends Built {
  /** The whole policy, minified, where that was asked for. */
  minified?: Built
  /** Each namespace's bundle, by its name, where the policy was split. */
  parts?: Array<Built & Namespace>
}

/** The version in the nearest package.json: a distribution's is its date. */
export const versionNear = (from: string): string | undefined => {
  for (let dir = from; ; dir = path.dirname(dir)) {
    const file = path.join(dir, 'package.json')
    if (existsSync(file)) {
      const { version } = JSON.parse(readFileSync(file, 'utf8')) as { version?: string }
      if (version) return version
    }
    if (path.dirname(dir) === dir) return undefined
  }
}

/** The commit being built, where one can be found: CI says, or git does. */
const commitOf = (dir: string): string | undefined => {
  const given = process.env.VERCEL_GIT_COMMIT_SHA || process.env.GITHUB_SHA
  if (given) return given
  const git = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' })
  return git.status === 0 ? git.stdout.trim() : undefined
}

/**
 * What the policy says, as a digest: every rule and setting by where it is,
 * and what the organization says about it. Not the versions of what it was
 * built from, nor the commit, nor who can read it where it is kept: the same
 * policy is the same revision.
 */
export const digestOf = (assembled: string) => {
  const hash = createHash('sha256')
  const files = readdirSync(assembled, { recursive: true, encoding: 'utf8' })
    .map((file) => file.split(path.sep).join('/'))
    .filter((file) => statSync(path.join(assembled, file)).isFile())
    .sort()
  for (const file of files) {
    const bytes = readFileSync(path.join(assembled, file))
    if (file === '.manifest') {
      const { metadata = {}, ...manifest } = JSON.parse(bytes.toString('utf8')) as { metadata?: Record<string, unknown> }
      const { [LAYERS_KEY]: _layers, [COMMIT_KEY]: _commit, [ADOPTED_KEY]: _adopted, ...said } = metadata
      hash.update(`${file}\0${JSON.stringify({ ...manifest, metadata: said })}\0`)
    } else {
      hash.update(`${file}\0`).update(bytes).update('\0')
    }
  }
  return hash.digest('hex').slice(0, 12)
}

/** PEM, or PEM in base64 — what fits in a secret. */
const pem = (text: string) => (text.trim().startsWith('-----BEGIN') ? text : Buffer.from(text, 'base64').toString('utf8'))

const ARCHIVE = '.tar.gz'
/** A minified bundle's, which opa does not read. */
const MINIFIED_ARCHIVE = '.tar.br'
const besides = (out: string) => (out.endsWith(ARCHIVE) ? out.slice(0, -ARCHIVE.length) : out)

/** Where a policy's minified bundle is written, and the folder its namespaces' are: beside the whole one, at `out`. */
export const minifiedPath = (out: string) => `${besides(out)}.min${MINIFIED_ARCHIVE}`
export const splitPath = (out: string) => `${besides(out)}.split`

/** As many of opa's compiles at once as leave room: each uses more than one core by itself. */
const COMPILES = Math.max(1, Math.min(4, Math.floor(availableParallelism() / 2)))

/** `run` for each item, a few at a time, in their order. Where one fails, no more are started, and those running end first: they are still using their files. */
const eachOf = async <T, R>(items: readonly T[], run: (item: T, index: number) => Promise<R>): Promise<R[]> => {
  const results: R[] = []
  let next = 0
  const worker = async () => {
    while (next < items.length) {
      const at = next++
      try {
        results[at] = await run(items[at], at)
      } catch (error) {
        next = items.length
        throw error
      }
    }
  }
  const ended = await Promise.allSettled(Array.from({ length: COMPILES }, worker))
  const failed = ended.find((one) => one.status === 'rejected')
  if (failed) throw failed.reason
  return results
}

/** Runs opa in a folder: `opa`, saying what it says as it goes, unless a service has its own way. */
export type RunOpa = (args: string[], cwd: string) => Promise<void>

/** What is laid out in `dir`, compiled: every file of the bundle opa builds. */
export const compile = async (dir: string, to: string, revision: string, run: RunOpa = opa): Promise<Map<string, Uint8Array>> => {
  await run(['build', '--bundle', '-t', 'wasm', '-o', to, '--revision', revision, '.'], dir)
  return new Map(untar(readFileSync(to)))
}

/**
 * A few packages' decisions, compiled alone: those of a namespace, or all
 * that one service asks. That it has each of them, and
 * no other, is held to what opa compiled: a decision marked in some way this
 * does not see would otherwise be answered in one bundle and refused in
 * the service that asks it.
 */
export const compileOnly = async (
  assembled: string,
  laidOut: readonly LaidOut[],
  { name, roots }: { name: string; roots: readonly string[] },
  scratch: string,
  revision: string,
  compiled: ReadonlyMap<string, Uint8Array> | Promise<ReadonlyMap<string, Uint8Array>>,
  run: RunOpa = opa
) => {
  const dir = path.join(scratch, 'only')
  layOutOnly(assembled, laidOut, roots, dir)
  const files = await compile(dir, path.join(scratch, 'only.tar.gz'), revision, run)
  const whole = await compiled
  const isOurs = (decision: string) => roots.some((root) => isUnder(decision, root))
  const decisions = (from: ReadonlyMap<string, Uint8Array>) =>
    ((JSON.parse(Buffer.from(from.get('.manifest')!).toString('utf8')) as Bundle['manifest']).wasm ?? [])
      .filter(({ annotations }) => annotations?.some((annotation) => annotation.entrypoint === true))
      .map(({ entrypoint }) => entrypoint)
  const has = decisions(files)
  const elsewhere = has.filter((decision) => !isOurs(decision))
  const lacks = decisions(whole).filter((decision) => isOurs(decision) && !has.includes(decision))
  if (elsewhere.length > 0 || lacks.length > 0) {
    throw new Error(
      `The policy could not be split: ${name}'s bundle ${lacks.length > 0 ? `is without ${lacks.join(', ')}` : `has ${elsewhere.join(', ')}`}. Write \`# entrypoint: true\` on a line of its own in each decision's METADATA.`
    )
  }
  return minify(files, [...roots])
}

/** Each file of Rego that `assemble` laid out, and whether it is one asked by name whoever's policy it is. */
export const laidOutIn = (layers: readonly Layer[], assembled: string, { sources, linked }: ReturnType<typeof assemble>): LaidOut[] => {
  const services = layers.filter((layer) => layer.role === 'base').map((layer) => layer.path)
  const standards = linked && path.relative(assembled, linked).split(path.sep).join('/')
  return sources.filter(({ name }) => isSourcePath(name)).map(({ name }) => {
    const file = regoPath(name)
    return { file, shared: [...services, ...(standards ? [standards] : [])].some((dir) => isUnder(file, dir)) }
  })
}

/** Where a layer says it is kept, in its `.manifest`. */
const sourceIn = (dir: string): string | undefined => {
  const file = path.join(dir, '.manifest')
  if (!existsSync(file)) return undefined
  const { source } = (JSON.parse(readFileSync(file, 'utf8')) as Bundle['manifest']).metadata ?? {}
  return typeof source === 'string' ? source : undefined
}

export const buildBundle = async (options: BuildOptions): Promise<BuiltPolicy> => {
  const organization = options.layers.at(-1)!
  const privateKey = options.signingKey ? createPrivateKey(pem(options.signingKey)) : undefined
  const publicKey = privateKey && (createPublicKey(privateKey).export({ format: 'jwk' }) as JWK)

  const finish = async (compiled: Map<string, Uint8Array>, out: string): Promise<Built> => {
    const files = privateKey ? await signFiles(compiled, privateKey, options.keyId) : compiled
    const archive = out.endsWith(MINIFIED_ARCHIVE) ? await tarBrotli(files) : tar(files)
    const bundle = await readBundle(archive, publicKey ? { publicKey } : { allowUnsigned: true })
    // Opened as a service will: one it could not run fails here, and is never written.
    await openPolicy(bundle).catch((cause: unknown) => {
      throw new Error(`The bundle was built, and no service could load it: ${cause instanceof Error ? cause.message : String(cause)}`, { cause })
    })
    return { out, bundle, archive }
  }

  const scratch = mkdtempSync(path.join(tmpdir(), 'fg-policy-'))
  try {
    const assembled = path.join(scratch, 'policies')
    const layers = await Promise.all(options.layers.map(async (layer) => ({ ...layer, ...((await isPublic(layer.dir, sourceIn(layer.dir))) ? { public: true } : {}) })))
    const { sources, linked } = assemble(layers, assembled, { commit: commitOf(organization.dir) })
    const version = options.version ?? versionNear(organization.dir)
    const revision = options.revision ?? `${version ? `${version}+` : ''}${digestOf(assembled)}`

    const compiled = await compile(assembled, path.join(scratch, 'bundle.tar.gz'), revision)
    const whole = new Map(compiled)
    for (const { name, from } of sources) whole.set(name, readFileSync(from))
    const built: BuiltPolicy = await finish(whole, options.out)
    if (options.minify) built.minified = await finish(minify(compiled), minifiedPath(options.out))
    if (options.split) {
      const laidOut = laidOutIn(options.layers, assembled, { sources, linked })
      built.parts = await eachOf(namespacesIn(assembled, laidOut), async (namespace, index) => {
        const mine = path.join(scratch, `part-${index}`)
        mkdirSync(mine)
        const files = await compileOnly(assembled, laidOut, { name: namespace.name, roots: [namespace.root] }, mine, revision, compiled)
        return { ...namespace, ...(await finish(files, path.join(splitPath(options.out), `${namespace.name}${MINIFIED_ARCHIVE}`))) }
      })
    }

    // Written once every one of them is made, so that what is beside each other is one policy's.
    if (built.parts) clearParts(splitPath(options.out), built.parts)
    for (const { out, archive } of [built, ...(built.minified ? [built.minified] : []), ...(built.parts ?? [])]) write(out, archive)
    return built
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}

/** Write a bundle whole or not at all: a service copying it meanwhile never gets half. */
const write = (out: string, archive: Uint8Array) => {
  mkdirSync(path.dirname(out), { recursive: true })
  const partial = `${out}.${process.pid}.partial`
  writeFileSync(partial, archive)
  renameSync(partial, out)
}

/**
 * The bundles an earlier build left for namespaces the policy has no more,
 * taken away: a service given one would go on with rules nobody has. Only
 * what says it is one namespace's bundle; whatever else is there stays.
 */
const clearParts = (dir: string, parts: readonly Built[]) => {
  if (!existsSync(dir)) return
  const now = new Set(parts.map(({ out }) => path.basename(out)))
  for (const file of readdirSync(dir)) {
    if (!file.endsWith(MINIFIED_ARCHIVE) || now.has(file)) continue
    const from = path.join(dir, file)
    try {
      const manifest = untar(readFileSync(from)).get('.manifest')
      if (manifest && minifiedIn(JSON.parse(manifest.toString('utf8')) as Bundle['manifest'])?.only) rmSync(from)
    } catch {
      // No bundle: not a build's to remove.
    }
  }
}

/**
 * Each base's tests on its own rules; each parent's on the layers beneath it;
 * then the organization's on all of them. Then each parent's again, on top of
 * everything: what it expects still holds with what follows it in place, so
 * an organization can add to what it follows, and its tests show it took
 * nothing away. Where the organization's documents are several tenants',
 * each parent's run again as each tenant too, so every tenant's documents
 * are held to it, not only what the tenants share.
 */
export const testLayers = async (layers: Array<Layer & { dir: string }>, log: (line: string) => void = console.log) => {
  for (const layer of layers.filter((candidate) => candidate.role === 'base')) {
    log(`\n${layer.path}, on its own:`)
    await opa(['test', layer.dir, '-v'])
  }
  const bases = layers.filter((layer) => layer.role === 'base')
  const run = async (stack: Array<Layer & { dir: string }>, testsOf: number, said: string, asking?: string) => {
    const scratch = mkdtempSync(path.join(tmpdir(), 'fg-policy-'))
    try {
      assemble(stack, scratch, { tests: true, testsOf, asking })
      if (said) log(said)
      await opa(['test', scratch, '-v'])
    } finally {
      rmSync(scratch, { recursive: true, force: true })
    }
  }
  for (const [index, layer] of layers.entries()) {
    if (layer.role === 'base') continue
    const beneath = layers.slice(0, index + 1)
    await run(beneath, index, beneath.length > 1 ? `\n${layer.path}, on top of ${beneath.length - 1 === bases.length ? 'them' : 'the layers beneath it'}:` : '')
  }
  const own = layers.at(-1)!
  const tenants = tenantsIn(own.dir)
  for (const [index, layer] of layers.entries()) {
    if (layer.role !== 'parent') continue
    await run(layers, index, `\n${layer.path} again, with ${own.path} on top: what it expects still holds.`)
    for (const tenant of tenants) await run(layers, index, `\n${layer.path} again, with ${own.path} on top, asked as ${tenant}: what it expects still holds for ${tenant}.`, tenant)
  }
}

/** Every tenant the documents in `dir` are for, as its `.manifest` says; none, where they are one organization's. */
const tenantsIn = (dir: string): string[] => {
  const file = path.join(dir, '.manifest')
  if (!existsSync(file)) return []
  const tenancy = (JSON.parse(readFileSync(file, 'utf8')) as { metadata?: { tenants?: unknown } }).metadata?.tenants
  const read = tenancyIn(tenancy)
  return read ? [...new Set(Object.values(read).flat())].sort() : []
}

export { findLayers, type Layer } from './layers.ts'
export { findOpa, OPA_VERSION, OpaFailed } from './opa.ts'
export { answersIn, linkedRego, LinkError, standardPackage, STANDARD_NAME } from './standards.ts'
export { REGAL_VERSION } from './regal.ts'
export { isPublic } from './public.ts'
export { rebuild, type Rebuilt, type RebuildOptions, type Sources } from './rebuild.ts'
export { sourcesOf } from './sources.ts'
