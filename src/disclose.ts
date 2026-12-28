import { parse } from 'yaml'
import path from 'node:path'
import { dataOf, isPagePath, isSourcePath, PAGE, pageAt, pagePath, regoPath, type Annotations, type Bundle, type Manifest } from './bundle.ts'
import { ADOPTED_KEY, COMMIT_KEY, LAYERS_KEY, type Layer } from './layers.ts'
import { isUnder, MINIFIED_KEY, minifiedIn, type Minified } from './minify.ts'
import { atOf, packageNamed, PACKAGE_LINE, segmentsOf } from './packages.ts'
import { isTenancy, tenantsOf } from './standards.ts'
import { readPage, relink, unnamed } from './page.ts'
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
  /** The services it says whoever comes by may read it at, by their packages: `custom.shown_by`. */
  shownBy?: string[]
  /** It is one of the organization's policies a service is about, rather than what the service decides itself: see `ForWhom`. */
  about?: true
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
  /**
   * The words it is read from, as they were adopted, where its METADATA links
   * to the page they are on: `file://./page.md`. They are what is binding, and
   * the Rego is how a program reads them. `readPage` tells them from the rest.
   */
  page?: {
    path: string
    public?: true
    /** The title of the chapter it is in, of the policies and procedures. */
    chapter?: string
    text: string
  }
}

interface Annotated {
  annotations: Annotations
  target: string
}

const WITHHELD = 'withheld'
const SHOWN_BY = 'shown_by'

/**
 * Whether a package's METADATA says it is withheld: `custom.withheld: true`,
 * on what names somebody, or was agreed with them, and that nobody outside the
 * organization is owed.
 */
const saysWithheld = (annotations: Annotations) => customOf(annotations)[WITHHELD] === true

export const customOf = (annotations: Annotations): Record<string, unknown> => (isObject(annotations.custom) ? annotations.custom : {})

/** The names in a list of METADATA's, or the one that is there. */
const namesOf = (value: unknown): string[] => (Array.isArray(value) ? value : [value]).filter((name) => typeof name === 'string')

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
const saidOfPackage = (blocks: readonly Annotated[]): Pick<DisclosedPackage, 'title' | 'description' | 'related' | 'withheld' | 'shownBy'> => {
  const said = blocks.filter(({ target }) => target.startsWith('package ')).map(({ annotations }) => annotations)
  const first = (key: 'title' | 'description') => said.map((annotations) => text(annotations[key])).find((found) => found !== undefined)
  const [title, description] = [first('title'), first('description')]
  const shownBy = [...new Set(said.flatMap((annotations) => namesOf(customOf(annotations)[SHOWN_BY])))]
  return {
    ...(title !== undefined ? { title } : {}),
    ...(description !== undefined ? { description } : {}),
    related: said.flatMap((annotations) => related(annotations.related_resources)),
    ...(said.some(saysWithheld) ? { withheld: true as const } : {}),
    ...(shownBy.length > 0 ? { shownBy } : {}),
  }
}

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value)

const text = (value: unknown) => (typeof value === 'string' ? value.trim() : undefined)

/** OPA's `related_resources`: each a `{ref, description?}`, or just the ref. */
const related = (value: unknown): RelatedResource[] =>
  (Array.isArray(value) ? value : []).flatMap((resource: unknown) => {
    if (typeof resource === 'string') return [{ ref: resource }]
    const { ref, description } = (resource ?? {}) as Record<string, unknown>
    return typeof ref === 'string' ? [{ ref, ...(text(description) ? { description: text(description) } : {}) }] : []
  })

/** The page a file of Rego links to, in its folder or one above: `file://../page.md#who-may-join`. */
const pageLinked = (file: string, blocks: readonly Annotated[]): string | undefined => {
  for (const { annotations, target } of blocks) {
    if (!target.startsWith('package ')) continue
    for (const { ref } of related(annotations.related_resources)) {
      const [, relative] = /^file:\/\/(\.{1,2}\/[^#?]*)/.exec(ref) ?? []
      if (relative && path.posix.basename(relative) === PAGE) return path.posix.join(path.posix.dirname(file), relative)
    }
  }
  return undefined
}

/** The title of the chapter a page is in, or is, from the page above it that has it as its heading. */
const chapterOf = (page: string, textOf: (page: string) => string | undefined): string | undefined => {
  for (let folder = path.posix.dirname(page); folder !== '.' && folder !== '/'; folder = path.posix.dirname(folder)) {
    const { title = '' } = readPage(textOf(path.posix.join(folder, PAGE)) ?? '')
    const [, chapter] = /^Chapter \d+: *(.+)$/.exec(title) ?? []
    if (chapter) return chapter
  }
  return undefined
}

/** Whose each file of a bundle is, and whether anybody can read it where that is kept: in a public repository, as the build had it. */
const placesIn = ({ metadata }: Manifest) => {
  const { [LAYERS_KEY]: listed, [ADOPTED_KEY]: adopted } = metadata ?? {}
  const layers = Array.isArray(listed) ? (listed as Layer[]) : []
  // Longest first, so a layer inside another is matched before it.
  const longest = [...layers].sort((a, b) => b.path.length - a.path.length)
  const since = new Set(Array.isArray(adopted) ? (adopted as unknown[]) : [])
  // What the build wrote is of every layer.
  const allPublic = layers.length > 0 && since.size === 0 && layers.every((layer) => layer.public === true)
  const layerOf = (file: string) => longest.find((layer) => file.startsWith(`${layer.path}/`))
  return {
    layers,
    layerOf,
    isPublic: (file: string) => {
      const layer = layerOf(file)
      return layer ? layer.public === true && !since.has(file) : allPublic
    },
  }
}

export const disclose = (bundle: Pick<Bundle, 'revision' | 'manifest' | 'files' | 'data' | 'signature'>): Disclosure => {
  const packages = new Map<string, DisclosedPackage>()
  const packageOf = (name: string) => {
    if (!packages.has(name)) packages.set(name, { name, related: [], decisions: [], sources: [] })
    return packages.get(name)!
  }

  const { [LAYERS_KEY]: _layers, [COMMIT_KEY]: commit, [ADOPTED_KEY]: _adopted, [MINIFIED_KEY]: _minified, ...organization } = bundle.manifest.metadata ?? {}
  const minified = minifiedIn(bundle.manifest)
  const { layers, layerOf, isPublic } = placesIn(bundle.manifest)

  const pageText = (page: string) => {
    const words = bundle.files.get(pagePath(page))
    return words && Buffer.from(words).toString('utf8')
  }

  // The Rego as written, when the bundle keeps it; compiled rules are missing from the rest.
  const files = [...bundle.files].sort(([a], [b]) => a.localeCompare(b))
  const written = files.some(([name]) => isSourcePath(name))
  for (const [name, bytes] of files) {
    if (written ? !isSourcePath(name) : !name.endsWith('.rego')) continue
    const file = written ? regoPath(name) : name
    const source = Buffer.from(bytes).toString('utf8')
    const declared = PACKAGE_LINE.exec(source)?.[1]
    if (!declared) continue
    // As a path's parts are named, so that it is the package its decisions' entrypoints are in.
    const pkg = segmentsOf(declared).join('.')
    // Tests show how the rules behave, but they are not the rules.
    if (pkg.endsWith('_test')) continue
    const disclosed = packageOf(pkg)
    const layer = layerOf(file)
    disclosed.sources.push({ path: file, ...(layer ? { layer: layer.path } : {}), ...(isPublic(file) ? { public: true as const } : {}), text: source })
    const page = pageLinked(file, metadataBlocks(source))
    const words = page === undefined ? undefined : pageText(page)
    if (page === undefined || words === undefined || disclosed.page) continue
    const chapter = chapterOf(page, pageText)
    disclosed.page = { path: page, ...(isPublic(page) ? { public: true as const } : {}), ...(chapter ? { chapter } : {}), text: words }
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

/** Every part of the data a file of Rego reads, as a path: `data.handbook.garden.policies` is `handbook/garden/policies`, and `data` alone is all of it. */
const readsIn = (source: string): string[] =>
  [...source.matchAll(/"(?:[^"\\\n]|\\.)*"|`[^`]*`|#[^\n]*|(?<![\w.])data\b((?:\.[A-Za-z_]\w*|\["(?:[^"\\\n]|\\.)*"\])*)/g)].flatMap(([, at]) => (at === undefined ? [] : [segmentsOf(at.replace(/^\./, '')).join('/')]))

const meets = (one: string, other: string) => one === '' || isUnder(one, other) || isUnder(other, one)

/** What the decisions in these packages go by: the packages, whatever those read, and so on; and which parts of the data that is. */
const goneByIn = (packages: readonly DisclosedPackage[], first: readonly DisclosedPackage[], roots: readonly string[]) => {
  const at = new Map(packages.map((one) => [one, atOf(one)]))
  const found = new Set(first)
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

/** What a service shows beside what it decides itself, and to whom. */
export interface ForWhom {
  /**
   * The standards the service is about: a policy of the organization's that
   * answers one is for anyone to read there, as `documents.fairgarden.org/policies/personal-information`
   * is where people have their accounts. One that ends in a slash is each
   * there is under it.
   */
  standards?: readonly string[]
  /** Whose page it is, where the bundle serves several tenants: the documents of the others are none of its. */
  tenant?: string
  /**
   * The policy as it is now, where one that was built before is shown: an
   * organization's policy that nobody outside is to read any more is not
   * shown as it was, either.
   */
  latest?: Disclosure
}

/** The packages that answer these standards, as the build found: a parent's only where it binds those who follow it. */
export const answering = (packages: readonly DisclosedPackage[], standards: readonly string[]): Set<string> => {
  const asked = (name: string) => standards.some((standard) => name === standard || (standard.endsWith('/') && name.startsWith(standard)))
  return new Set(
    packages.flatMap(({ sources }) =>
      sources.flatMap((source) => {
        // The standard's own package, which the build writes: no layer has it.
        if (source.layer !== undefined || !source.text.includes('answered_by')) return []
        return metadataBlocks(source.text).flatMap(({ annotations, target }) => {
          const { standard, answered_by: answers } = customOf(annotations)
          if (!target.startsWith('package ') || typeof standard !== 'string' || !asked(standard)) return []
          return namesOf(answers).map((rule) => segmentsOf(rule).slice(0, -1).join('/'))
        })
      })
    )
  )
}

/** Whether a package is one tenant's, where the bundle has several's: its own documents, or what every tenant shares. */
export const isTheirs = ({ organization: { tenants } }: Disclosure, tenant: string | undefined) => {
  const tenancy = isTenancy(tenants) ? tenants : undefined
  return (one: DisclosedPackage): boolean => {
    const whose = tenant === undefined ? undefined : tenantsOf(tenancy, packageNamed(atOf(one).split('/')))
    return !whose || whose.includes(tenant!)
  }
}

/** What says who holds an office, or sits on a committee, kept beside the page that has them: it has no words there of its own. */
const isRecord = (file: string) => /\.(?:position|committee)\.rego$/.test(file)

/** Without what is linked to by where it is among the organization's files, which is nowhere whoever comes by can go. */
const linked = (one: DisclosedPackage): DisclosedPackage => ({ ...one, related: one.related.filter(isLink), decisions: one.decisions.map((decision) => ({ ...decision, related: decision.related.filter(isLink) })) })

const isLink = ({ ref }: RelatedResource) => /^https?:\/\//i.test(ref)

/**
 * A policy as whoever comes by a service may read it. What the service
 * decides, in the packages under `only`, as `fairgarden/id`, is shown whole
 * wherever it is kept: it is about whoever is reading. So are the
 * organization's policies the service is about: those that answer one of
 * `standards`, unless they say themselves where they are shown, as
 * `custom.shown_by`; and a parent's only where it binds those who follow it.
 * Of what those go by besides, what anybody can read where it is kept is shown. The rest is
 * left out and counted, as anything is that says it is withheld, and is no
 * less in force for it, or kept from an audit. What none of it goes by is not
 * the service's to show, and is not here at all.
 *
 * The page a policy is read from is shown with it, where there is nothing on
 * it that would not be: a page has the words of every policy beside it. What
 * it links to that is not shown is not named on it.
 */
export const forAnyone = (disclosure: Disclosure, only: readonly string[], { standards = [], tenant, latest }: ForWhom = {}): Disclosure => {
  const { source, tenants: _tenants, ...organization } = disclosure.organization
  const there = disclosure.packages.filter(isTheirs(disclosure, tenant))
  const answers = answering(there, standards)
  const isOwn = (at: string) => only.some((root) => isUnder(at, root))
  const own = new Set(there.filter((one) => isOwn(atOf(one))))
  const parents = new Set(disclosure.layers.filter(({ role }) => role === 'parent').map(({ path }) => path))
  const speaksHere = ({ sources }: DisclosedPackage) =>
    !sources.some(({ layer }) => layer !== undefined && parents.has(layer)) || sources.some((source) => metadataBlocks(source.text).some(({ annotations }) => customOf(annotations).binds_followers === true))
  // What is for anyone to read is as it is now, whenever this was built.
  const now = latest && new Map(latest.packages.map((one) => [atOf(one), one]))
  const stillAbout = latest && new Set(forAnyone(latest, only, { standards, tenant }).packages.flatMap((one) => (one.about ? [atOf(one)] : [])))
  const isWithheld = (one: DisclosedPackage) => one.withheld === true || now?.get(atOf(one))?.withheld === true
  const about = new Set(
    there.filter(
      (one) =>
        !own.has(one) &&
        (one.shownBy ? speaksHere(one) && one.shownBy.some((service) => only.includes(segmentsOf(service).join('/'))) : answers.has(atOf(one))) &&
        (stillAbout?.has(atOf(one)) ?? true)
    )
  )
  const { packages: all, reads } = goneByIn(there, [...own, ...about], only)
  /** Whether all that a page says may be read here: every policy whose words are on it, or that is kept beside it. */
  const isPageShown = ({ path: at, public: open }: NonNullable<DisclosedPackage['page']>, whole: boolean) => {
    const beside = disclosure.packages.filter((one) => one.page?.path === at || one.sources.some((source) => path.posix.dirname(source.path) === path.posix.dirname(at) && (isWithheld(one) || !isRecord(source.path))))
    return (whole || open === true) && beside.every((one) => !isWithheld(one) && (own.has(one) || about.has(one) || (open === true && one.sources.every((source) => source.public))))
  }
  /** What a page says, without what another that it links to is called, where that is not for whoever is reading. */
  const saidOn = (page: NonNullable<DisclosedPackage['page']>) => ({
    ...page,
    text: relink(page.path, page.text, ({ at, said, link }) =>
      disclosure.packages.some((one) => one.page?.path === at && (isWithheld(one) || !(own.has(one) || about.has(one) || one.page.public))) ? unnamed(said) : link
    ),
  })
  let withheld = 0
  const packages = all.flatMap((one): DisclosedPackage[] => {
    const whole = own.has(one) || about.has(one)
    const sources = isWithheld(one) ? [] : one.sources.filter((source) => source.public || whole)
    withheld += one.sources.length - sources.length
    if (sources.length === 0) return []
    const said = about.has(one) ? { about: true as const } : {}
    if (sources.length === one.sources.length) {
      const { page, ...rest } = one
      return [linked({ ...rest, ...said, ...(page && isPageShown(page, whole) ? { page: saidOn(page) } : {}) })]
    }
    // What a file that is left out says of the package, or of a decision, is left out with it.
    const blocks = sources.flatMap((source) => metadataBlocks(source.text))
    const decisions = one.decisions.flatMap((decision) => {
      const words = blocks.find(({ target }) => new RegExp(`^(?:default\\s+)?${decision.name}\\b`).test(target))?.annotations
      return words ? [{ name: decision.name, path: decision.path, title: text(words.title), description: text(words.description), related: related(words.related_resources) }] : []
    })
    return [linked({ name: one.name, ...said, ...saidOfPackage(blocks), decisions, sources })]
  })
  const isShown = ({ path }: Layer) => packages.some(({ sources }) => sources.some(({ layer }) => layer === path))
  // Settings are merged from every layer: whose each is, nobody can say any more. The service's own are its own all the same.
  const everything = settingsAt(disclosure.data, reads)
  const open = disclosure.layers.length > 0 && disclosure.layers.every((layer) => layer.public)
  const settings = open ? everything : own.size === 0 ? undefined : settingsAt(disclosure.data, new Set(only))
  if (JSON.stringify(everything) !== JSON.stringify(settings)) withheld += 1
  const { commit: _commit, minified: _minified, ...rest } = disclosure
  const known = disclosure.layers.at(-1)?.public === true
  return {
    ...rest,
    organization: { ...organization, ...(known && source !== undefined ? { source } : {}) },
    ...(known && disclosure.commit ? { commit: disclosure.commit } : {}),
    layers: disclosure.layers.filter(isShown),
    packages,
    data: settings ?? {},
    ...(withheld > 0 ? { withheld } : {}),
  }
}

/**
 * The same, as a bundle that any opa reads and answers from: the Rego as it
 * was written, and no compiled module, which has every rule in it, so opa
 * compiles it as it reads it. Where a policy is all the service's and all
 * public, it is the bundle that was built, as it was signed.
 */
export const bundleForAnyone = (archive: Uint8Array, only: readonly string[], whom: ForWhom = {}): Uint8Array => {
  const files = untar(archive)
  const manifest = JSON.parse(files.get('.manifest')?.toString('utf8') ?? '{}') as Manifest
  const whole = disclose({ revision: manifest.revision ?? '', manifest, files, data: dataOf(files) })
  const shown = forAnyone(whole, only, whom)
  const kept = shown.packages.flatMap(({ sources }) => sources)
  const pages = new Map(shown.packages.flatMap(({ page }) => (page ? [[page.path, page.text] as const] : [])))
  const { isPublic } = placesIn(manifest)
  const isEveryPage = [...files.keys()].filter(isPagePath).map(pageAt).every((page) => pages.has(page) || isPublic(page))
  if (!shown.withheld && isEveryPage && kept.length === [...files.keys()].filter(isSourcePath).length && JSON.stringify(shown.data) === JSON.stringify(whole.data)) return archive
  return tar(
    new Map<string, Uint8Array>([
      ['.manifest', Buffer.from(JSON.stringify({ revision: whole.revision, metadata: { ...shown.organization, [LAYERS_KEY]: shown.layers, ...(shown.commit ? { [COMMIT_KEY]: shown.commit } : {}), ...(shown.withheld ? { [WITHHELD]: shown.withheld } : {}) } }))],
      ...(Object.keys(shown.data as object).length > 0 ? [['data.json', Buffer.from(JSON.stringify(shown.data))] as const] : []),
      ...kept.map(({ path: file, text: source }) => [file, Buffer.from(source)] as const),
      ...[...pages].map(([file, words]) => [file, Buffer.from(words)] as const),
    ])
  )
}

/**
 * What a service shows, with the organization's policies it is about as they
 * are in `latest`: adopted since the service was deployed, on a dashboard,
 * whether or not it decides by that yet.
 */
export const withLatest = (disclosure: Disclosure, latest: Disclosure, only: readonly string[], whom: Omit<ForWhom, 'latest'> = {}): Disclosure => {
  const shown = forAnyone(disclosure, only, { ...whom, latest })
  const now = forAnyone(latest, only, whom)
  const packages = [...shown.packages.filter(({ about }) => !about), ...now.packages.filter(({ about }) => about)]
  const layers = [...shown.layers, ...now.layers.filter(({ path }) => !shown.layers.some((layer) => layer.path === path))]
  return { ...shown, packages, layers: layers.filter(({ path }) => packages.some(({ sources }) => sources.some(({ layer }) => layer === path))) }
}
