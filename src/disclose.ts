import { parse } from 'yaml'
import { dataOf, isSourcePath, regoPath, type Annotations, type Bundle, type Manifest } from './bundle.ts'
import { ADOPTED_KEY, COMMIT_KEY, LAYERS_KEY, type Layer } from './layers.ts'
import { isUnder, MINIFIED_KEY, minifiedIn, type Minified } from './minify.ts'
import { PACKAGE_LINE, segmentsOf } from './packages.ts'
import { tar, untar } from './tar.ts'

/**
 * A policy, as the people it governs should be able to read it: who signed
 * it and which revision it is, what each decision is for in plain words, and
 * the rules themselves.
 *
 * The plain words are the organization's own, from `# METADATA` annotations in
 * the Rego — a `title` and `description` on each package and each decision.
 */
export interface Disclosure {
  revision: string
  /** Who signed it; absent for an unsigned bundle. */
  signature?: { keyId: string; algorithm: string }
  /** The manifest's `metadata`: the organization's name, where the policy is kept. */
  organization: Record<string, unknown>
  /** What it was built from: the services' rules, and the organization's on top. */
  layers: Layer[]
  /** The commit it was built from, where the build knew it. */
  commit?: string
  /** How it is minified, where it is: its rules, and what each decision is for, are then in the whole bundle alone. */
  minified?: Minified
  packages: DisclosedPackage[]
  /** The settings the rules read. */
  data: unknown
  /** How many files, of rules or settings, were left out of this, for whoever it is shown to: see `forAnyone`. */
  withheld?: number
}

/** Where to read more: the article of the bylaws a rule enforces, say. */
export interface RelatedResource {
  ref: string
  description?: string
}

export interface DisclosedPackage {
  /** It says something for its organization to know, and not for whoever comes by: see `forAnyone`. */
  withheld?: true
  /** Dotted, as in Rego: `fairgarden.id`. */
  name: string
  title?: string
  description?: string
  related: RelatedResource[]
  decisions: Array<{
    /** The rule's name: `authz`. */
    name: string
    /** As asked: `fairgarden/id/authz`. */
    path: string
    title?: string
    description?: string
    related: RelatedResource[]
  }>
  sources: Array<{
    /** Where it was when built: `apps/id/policies/id.rego`. */
    path: string
    /** The layer it is from, by its path; absent for a bundle built without layers. */
    layer?: string
    /** Whether anybody can read it where it is kept: a public repository. */
    public?: true
    text: string
  }>
}

interface Annotated {
  annotations: Annotations
  target: string
}

const WITHHELD = 'withheld'

/**
 * Whether a package's METADATA says it is withheld: `custom.withheld: true`,
 * on what names somebody, or was agreed with them, and that nobody outside the
 * organization is owed.
 */
const saysWithheld = (annotations: Annotations) => (annotations.custom as Record<string, unknown> | null | undefined)?.[WITHHELD] === true

/** Every `# METADATA` block in a Rego file, and the line it annotates. */
export const metadataBlocks = (text: string): Annotated[] => {
  const lines = text.split('\n')
  const blocks: Annotated[] = []
  for (let index = 0; index < lines.length; index++) {
    if (!/^\s*#\s*METADATA\s*$/.test(lines[index])) continue
    const yaml: string[] = []
    let next = index + 1
    while (next < lines.length && /^\s*#/.test(lines[next])) {
      yaml.push(lines[next].replace(/^\s*# ?/, ''))
      next += 1
    }
    while (next < lines.length && lines[next].trim() === '') next += 1
    try {
      blocks.push({ annotations: (parse(yaml.join('\n')) ?? {}) as Annotations, target: lines[next]?.trim() ?? '' })
    } catch {
      // Not ours to judge: opa check reports malformed metadata.
    }
    index = next - 1
  }
  return blocks
}

/** What METADATA says of a package, in some of its files. */
const saidOfPackage = (blocks: readonly Annotated[]): Pick<DisclosedPackage, 'title' | 'description' | 'related' | 'withheld'> => {
  const said = blocks.filter(({ target }) => target.startsWith('package ')).map(({ annotations }) => annotations)
  const first = (key: 'title' | 'description') => said.map((annotations) => text(annotations[key])).find((found) => found !== undefined)
  const [title, description] = [first('title'), first('description')]
  return {
    ...(title !== undefined ? { title } : {}),
    ...(description !== undefined ? { description } : {}),
    related: said.flatMap((annotations) => related(annotations.related_resources)),
    ...(said.some(saysWithheld) ? { withheld: true as const } : {}),
  }
}

const text = (value: unknown) => (typeof value === 'string' ? value.trim() : undefined)

/** OPA's `related_resources`: each a `{ref, description?}`, or just the ref. */
const related = (value: unknown): RelatedResource[] =>
  (Array.isArray(value) ? value : []).flatMap((resource: unknown) => {
    if (typeof resource === 'string') return [{ ref: resource }]
    const { ref, description } = (resource ?? {}) as Record<string, unknown>
    return typeof ref === 'string' ? [{ ref, ...(text(description) ? { description: text(description) } : {}) }] : []
  })

export const disclose = (bundle: Pick<Bundle, 'revision' | 'manifest' | 'files' | 'data' | 'signature'>): Disclosure => {
  const packages = new Map<string, DisclosedPackage>()
  const packageOf = (name: string) => {
    if (!packages.has(name)) packages.set(name, { name, related: [], decisions: [], sources: [] })
    return packages.get(name)!
  }

  const { [LAYERS_KEY]: listed, [COMMIT_KEY]: commit, [ADOPTED_KEY]: adopted, [MINIFIED_KEY]: _minified, ...organization } = bundle.manifest.metadata ?? {}
  const minified = minifiedIn(bundle.manifest)
  const layers = Array.isArray(listed) ? (listed as Layer[]) : []
  // Longest first, so a layer inside another is matched before it.
  const longest = [...layers].sort((a, b) => b.path.length - a.path.length)
  const layerOf = (path: string) => longest.find((layer) => path.startsWith(`${layer.path}/`))
  const since = new Set(Array.isArray(adopted) ? (adopted as unknown[]) : [])
  // What the build wrote is of every layer.
  const allPublic = layers.length > 0 && since.size === 0 && layers.every((layer) => layer.public === true)

  // The Rego as written, when the bundle keeps it; compiled rules are missing from the rest.
  const files = [...bundle.files].sort(([a], [b]) => a.localeCompare(b))
  const written = files.some(([name]) => isSourcePath(name))
  for (const [file, bytes] of files) {
    if (written ? !isSourcePath(file) : !file.endsWith('.rego')) continue
    const path = written ? regoPath(file) : file
    const source = Buffer.from(bytes).toString('utf8')
    const declared = PACKAGE_LINE.exec(source)?.[1]
    if (!declared) continue
    // As a path's parts are named, so that it is the package its decisions' entrypoints are in.
    const name = segmentsOf(declared).join('.')
    // Tests show how the rules behave, but they are not the rules.
    if (name.endsWith('_test')) continue
    const disclosed = packageOf(name)
    const layer = layerOf(path)
    const open = layer ? layer.public === true && !since.has(path) : allPublic
    disclosed.sources.push({ path, ...(layer ? { layer: layer.path } : {}), ...(open ? { public: true as const } : {}), text: source })
  }
  for (const disclosed of packages.values()) Object.assign(disclosed, saidOfPackage(disclosed.sources.flatMap((source) => metadataBlocks(source.text))))

  for (const { entrypoint, annotations = [] } of bundle.manifest.wasm ?? []) {
    const parts = entrypoint.split('/')
    const name = parts.pop()!
    const described = annotations.find((annotation) => annotation.title || annotation.description) ?? {}
    packageOf(parts.join('.')).decisions.push({
      name,
      path: entrypoint,
      title: text(described.title),
      description: text(described.description),
      related: annotations.flatMap((annotation) => related(annotation.related_resources)),
    })
  }

  return {
    revision: bundle.revision,
    ...(bundle.signature ? { signature: bundle.signature } : {}),
    organization,
    layers,
    ...(typeof commit === 'string' ? { commit } : {}),
    ...(minified ? { minified } : {}),
    packages: [...packages.values()].sort((a, b) => a.name.localeCompare(b.name)),
    data: bundle.data,
  }
}

/** Every part of the data a file of Rego reads, as a path: `data.handbook.club.policies` is `handbook/club/policies`, and `data` alone is all of it. */
const readsIn = (source: string): string[] =>
  [...source.matchAll(/"(?:[^"\\\n]|\\.)*"|`[^`]*`|#[^\n]*|(?<![\w.])data\b((?:\.[A-Za-z_]\w*|\["(?:[^"\\\n]|\\.)*"\])*)/g)].flatMap(([, at]) => (at === undefined ? [] : [segmentsOf(at.replace(/^\./, '')).join('/')]))

const meets = (one: string, other: string) => one === '' || isUnder(one, other) || isUnder(other, one)

/** What the decisions under these roots go by: their packages, whatever those read, and so on; and which parts of the data that is. */
const goneByIn = (packages: readonly DisclosedPackage[], roots: readonly string[]) => {
  const at = new Map(packages.map((one) => [one, segmentsOf(one.name).join('/')]))
  const found = new Set(packages.filter((one) => roots.some((root) => isUnder(at.get(one)!, root))))
  const reads = new Set(roots)
  for (const one of found) {
    for (const read of one.sources.flatMap((source) => readsIn(source.text))) {
      if (reads.has(read)) continue
      reads.add(read)
      for (const other of packages) if (meets(read, at.get(other)!)) found.add(other)
    }
  }
  return { packages: packages.filter((one) => found.has(one)), reads }
}

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value)

/** Only the settings at these paths, where there are any. */
const settingsAt = (data: unknown, reads: ReadonlySet<string>, at = ''): unknown => {
  if (reads.has(at) || (at !== '' && [...reads].some((read) => isUnder(at, read)))) return data
  if (!isObject(data)) return undefined
  const kept = Object.entries(data).flatMap(([key, value]) => {
    const next = at ? `${at}/${key}` : key
    const found = [...reads].some((read) => meets(read, next)) ? settingsAt(value, reads, next) : undefined
    return found === undefined ? [] : [[key, found] as const]
  })
  return kept.length > 0 ? Object.fromEntries(kept) : undefined
}

/**
 * A policy as whoever comes by a service may read it: what the service's own
 * decisions go by, those under `only`, as `fairgarden/id`; and of that, what
 * anybody can read where it is kept. The rest of an organization's policy is
 * not the service's to show. What is in a private repository, was adopted in
 * a dashboard, or says that it is withheld, is left out and counted, and is no
 * less in force for it, or kept from an audit.
 */
export const forAnyone = (disclosure: Disclosure, only: readonly string[]): Disclosure => {
  const { packages: all, reads } = goneByIn(disclosure.packages, only)
  let withheld = 0
  const packages = all.flatMap((one): DisclosedPackage[] => {
    const sources = one.withheld ? [] : one.sources.filter((source) => source.public)
    withheld += one.sources.length - sources.length
    if (sources.length === 0) return []
    if (sources.length === one.sources.length) return [one]
    // What a file that is left out says of the package, or of a decision, is left out with it.
    const blocks = sources.flatMap((source) => metadataBlocks(source.text))
    const decisions = one.decisions.flatMap((decision) => {
      const said = blocks.find(({ target }) => new RegExp(`^(?:default\\s+)?${decision.name}\\b`).test(target))?.annotations
      return said ? [{ name: decision.name, path: decision.path, title: text(said.title), description: text(said.description), related: related(said.related_resources) }] : []
    })
    return [{ name: one.name, ...saidOfPackage(blocks), decisions, sources }]
  })
  const isShown = ({ path }: Layer) => packages.some(({ sources }) => sources.some(({ layer }) => layer === path))
  // Settings are merged from every layer: whose each is, nobody can say any more.
  const settings = settingsAt(disclosure.data, reads)
  const open = disclosure.layers.length > 0 && disclosure.layers.every((layer) => layer.public)
  if (settings !== undefined && !open) withheld += 1
  const { source, tenants: _tenants, ...organization } = disclosure.organization
  const { commit: _commit, minified: _minified, ...rest } = disclosure
  const own = disclosure.layers.at(-1)?.public === true
  return {
    ...rest,
    organization: { ...organization, ...(own && source !== undefined ? { source } : {}) },
    ...(own && disclosure.commit ? { commit: disclosure.commit } : {}),
    layers: disclosure.layers.filter(isShown),
    packages,
    data: open && settings !== undefined ? settings : {},
    ...(withheld > 0 ? { withheld } : {}),
  }
}

/**
 * The same, as a bundle that any opa reads and answers from: the Rego as it
 * was written, and no compiled module, which has every rule in it, so opa
 * compiles it as it reads it. Where a policy is all the service's and all
 * public, it is the bundle that was built, as it was signed.
 */
export const bundleForAnyone = (archive: Uint8Array, only: readonly string[]): Uint8Array => {
  const files = untar(archive)
  const manifest = JSON.parse(files.get('.manifest')?.toString('utf8') ?? '{}') as Manifest
  const whole = disclose({ revision: manifest.revision ?? '', manifest, files, data: dataOf(files) })
  const shown = forAnyone(whole, only)
  const kept = shown.packages.flatMap(({ sources }) => sources)
  if (!shown.withheld && kept.length === [...files.keys()].filter(isSourcePath).length && JSON.stringify(shown.data) === JSON.stringify(whole.data)) return archive
  return tar(
    new Map<string, Uint8Array>([
      ['.manifest', Buffer.from(JSON.stringify({ revision: whole.revision, metadata: { ...shown.organization, [LAYERS_KEY]: shown.layers, ...(shown.commit ? { [COMMIT_KEY]: shown.commit } : {}), ...(shown.withheld ? { [WITHHELD]: shown.withheld } : {}) } }))],
      ...(Object.keys(shown.data as object).length > 0 ? [['data.json', Buffer.from(JSON.stringify(shown.data))] as const] : []),
      ...kept.map(({ path, text: source }) => [path, Buffer.from(source)] as const),
    ])
  )
}
