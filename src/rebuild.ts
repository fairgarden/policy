import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { compile, compileOnly, digestOf, laidOutIn, type RunOpa } from './build.ts'
import { isPagePath, isSourcePath, PAGE, pageAt, readBundle, regoPath, type Manifest } from './bundle.ts'
import { openPolicy } from './engines.ts'
import { ADOPTED_KEY, assemble, COMMIT_KEY, LAYERS_KEY, type Layer } from './layers.ts'
import { MINIFIED_KEY, minifiedIn, minify } from './minify.ts'
import { findOpa } from './opa.ts'
import { decidesUnder } from './split.ts'
import { tar, tarBrotli, untar } from './tar.ts'
import { runQuietly } from './tools.ts'

/**
 * Building a policy again without the repository it came from, by a service
 * that keeps some of it: an organization adopts a rule in its dashboard, and
 * the policy its services run is to have it as if it had been committed.
 *
 * A whole bundle has every file of Rego it was built of, as it was written,
 * with the pages those are read from, and says which layer each is from. So it is laid out again as it was, with
 * whatever is different now in place; and then linked, compiled and named
 * exactly as a build does it, and what is different is marked as in no
 * repository. Where nothing is different, it says so, and compiles nothing.
 */

/** Every file of Rego a policy is built of, and every `page.md` beside them, by its layer's path and its own: `policies/bylaws/voting/rules.rego`. */
export type Sources = ReadonlyMap<string, string>

export interface RebuildOptions {
  /** The bundle a build wrote, whole; or what `sourcesOf` keeps of it. */
  from: Uint8Array
  /**
   * What it is to be built of now. Whatever it returns is all there is: it
   * starts from what there was. With layers too where there is another one,
   * such as an organization's that this one follows since; the last is always
   * the organization's own.
   */
  change: (sources: Sources, layers: readonly Layer[]) => Sources | { sources: Sources; layers: readonly Layer[] }
  /** What the organization says of itself: its roots, say, where there are new ones. */
  manifest?: (manifest: Manifest) => Manifest
  /** Where the opa CLI is. Found, or fetched, unless this says. */
  opa?: string
}

export interface Rebuilt {
  /** The revision it started from. */
  from: string
  /** What it is now: the same one, where nothing in it is different. */
  revision: string
  /** The whole bundle, as `fg-policy build` writes one, for any opa to read. */
  whole(): Promise<Uint8Array>
  /**
   * What decides, minified: all of it, or only the decisions under these
   * packages, as paths, for a service that asks no others:
   * `org/fairgarden/membership/policies`.
   */
  minified(only?: readonly string[]): Promise<Uint8Array>
  /** Take away what it was laid out in. */
  close(): void
}

const inFolder = (file: string, dir: string) => file.startsWith(`${dir}/`)

/** A path that stays where it is put. What is laid out may have been sent by somebody. */
const isPlain = (file: string) => !path.isAbsolute(file) && !file.includes('\\') && !file.includes('\0') && file.split('/').every((part) => part !== '' && part !== '.' && part !== '..')

const isLayer = (value: unknown): value is Layer => {
  const { path: at, role } = (value ?? {}) as Partial<Layer>
  return typeof at === 'string' && isPlain(at) && (role === 'base' || role === 'parent' || role === 'organization')
}

const adoptedIn = (value: unknown): string[] => (Array.isArray(value) ? value.filter((file) => typeof file === 'string') : [])

const read = (archive: Uint8Array) => {
  const files = untar(archive)
  const manifest = JSON.parse(files.get('.manifest')?.toString('utf8') ?? '{}') as Manifest
  if (minifiedIn(manifest)) throw new Error('The policy to build again is minified: its Rego is only in the whole one.')
  const { [LAYERS_KEY]: layers, [COMMIT_KEY]: commit, [ADOPTED_KEY]: adopted, [MINIFIED_KEY]: _minified, ...metadata } = manifest.metadata ?? {}
  if (!Array.isArray(layers) || layers.length === 0 || !layers.every(isLayer) || layers.at(-1)?.role !== 'organization') {
    throw new Error('The policy to build again does not say which layers it was built of.')
  }
  if (!manifest.revision) throw new Error('The policy to build again has no revision.')
  // The standards are not a layer's: the build writes them, and will again.
  const sources = new Map<string, string>()
  for (const [name, bytes] of files) {
    const file = isSourcePath(name) ? regoPath(name) : isPagePath(name) ? pageAt(name) : undefined
    if (file === undefined) continue
    if (layers.some((layer: Layer) => inFolder(file, layer.path))) sources.set(file, bytes.toString('utf8'))
  }
  if (![...sources.keys()].some((file) => file.endsWith('.rego'))) throw new Error('The policy to build again has none of the Rego it was built of.')
  const data = [...files].filter(([name]) => name === 'data.json' || name.endsWith('/data.json'))
  // What opa, or this, wrote there is not the organization's to say again.
  const { revision, wasm: _wasm, metadata: _metadata, ...said } = manifest
  return { revision, layers: layers as Layer[], commit: typeof commit === 'string' ? commit : undefined, adopted: new Set(adoptedIn(adopted)), manifest: { ...said, metadata } as Manifest, sources, data }
}

export const rebuild = async ({ from, change, manifest: revise = (manifest) => manifest, opa }: RebuildOptions): Promise<Rebuilt> => {
  const built = read(from)
  const scratch = mkdtempSync(path.join(tmpdir(), 'fg-policy-'))
  const close = () => rmSync(scratch, { recursive: true, force: true })

  /** Laid out as layers, for `assemble` to put together as a build does. */
  const layOut = (name: string, { sources, layers: of }: { sources: Sources; layers: readonly Layer[] }, manifest: Manifest) => {
    if (!of.every(isLayer) || of.at(-1)?.role !== 'organization') throw new Error('The last layer of a policy is the organization’s own.')
    const layers = of.map((layer, index) => ({ ...layer, dir: path.join(scratch, name, 'layers', String(index)) }))
    for (const { dir } of layers) mkdirSync(dir, { recursive: true })
    const put = (dir: string, file: string, contents: string | Uint8Array) => {
      if (!isPlain(file)) throw new Error(`${file} is not a place in a policy.`)
      const at = path.join(dir, file)
      mkdirSync(path.dirname(at), { recursive: true })
      writeFileSync(at, contents)
    }
    for (const [file, text] of sources) {
      // The longest path it is under: one layer can be in another's folder.
      const layer = layers.filter((candidate) => inFolder(file, candidate.path)).sort((a, b) => b.path.length - a.path.length)[0]
      if (!layer || !(file.endsWith('.rego') || path.posix.basename(file) === PAGE)) throw new Error(`${file} is in none of the policy's layers.`)
      put(layer.dir, file.slice(layer.path.length + 1), text)
    }
    // Every layer's settings, merged when they were built: the first is as good a place as any.
    for (const [file, bytes] of built.data) put(layers[0].dir, file, bytes)
    put(layers.at(-1)!.dir, '.manifest', JSON.stringify(manifest))
    const assembled = path.join(scratch, name, 'policies')
    mkdirSync(assembled)
    // What is not as it was built is nowhere but where it was adopted, whoever can read the rest where that is kept.
    const adopted = [...sources].filter(([file, text]) => built.adopted.has(file) || built.sources.get(file) !== text).map(([file]) => file)
    return { layers, assembled, ...assemble(layers, assembled, { commit: built.commit, adopted }) }
  }

  try {
    const changed = change(built.sources, built.layers)
    const { assembled, layers, sources, linked } = layOut('now', 'layers' in changed ? changed : { sources: changed, layers: built.layers }, revise(built.manifest))
    const digest = digestOf(assembled)
    const version = built.revision.includes('+') ? built.revision.slice(0, built.revision.lastIndexOf('+') + 1) : ''
    const same = () => {
      if (built.revision === `${version}${digest}`) return true
      // Named by hand, or as an earlier release named it: compared with itself, laid out in the same way.
      const { assembled: before } = layOut('before', built, built.manifest)
      return digestOf(before) === digest
    }
    const revision = same() ? built.revision : `${version}${digest}`

    let command: Promise<string> | undefined
    const run: RunOpa = async (args, cwd) => runQuietly(await (command ??= opa ? Promise.resolve(opa) : findOpa()), args, cwd)
    let compiling: Promise<Map<string, Uint8Array>> | undefined
    const compiled = () => (compiling ??= compile(assembled, path.join(scratch, 'bundle.tar.gz'), revision, run))
    /** Opened as a service will: one it could not run is never given to it. */
    const opened = async (archive: Uint8Array) => {
      await openPolicy(await readBundle(archive, { allowUnsigned: true }))
      return archive
    }
    let parts = 0

    return {
      from: built.revision,
      revision,
      async whole() {
        const files = new Map(await compiled())
        for (const { name, from: at } of sources) files.set(name, readFileSync(at))
        return opened(tar(files))
      },
      async minified(only) {
        if (!only) return opened(await tarBrotli(minify(await compiled())))
        const laidOut = laidOutIn(layers, assembled, { sources, linked })
        // Nothing to compile alone where nobody says anything there: it is still told that there is no answer.
        if (!decidesUnder(assembled, laidOut, only)) return opened(await tarBrotli(minify(await compiled(), [...only])))
        const mine = path.join(scratch, `only-${(parts += 1)}`)
        mkdirSync(mine)
        return opened(await tarBrotli(await compileOnly(assembled, laidOut, { name: only.join(' and '), roots: only }, mine, revision, compiled(), run)))
      },
      close,
    }
  } catch (error) {
    close()
    throw error
  }
}
