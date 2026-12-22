import { cpSync, readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { isUnder } from './minify.ts'
import { pathOf, segmentsOf } from './packages.ts'
import { annotationsIn, STANDARD_NAME, standardPackage } from './standards.ts'

/**
 * Splitting a policy by namespace, for a service that asks a few of its
 * decisions and would sooner not download the rest. The policy is written,
 * tested and built as one; then compiled again for each namespace, with only
 * that one's decisions to answer, and opa leaves out whatever they never
 * reach. What they do reach, in the organization's own documents or a
 * parent's, comes along.
 *
 * The namespaces are the standards', as `membership.fairgarden.org` for each
 * decision at `membership.fairgarden.org/policies/…`, and each service's own
 * package, as `fairgarden.members`. An organization's own packages are asked
 * from the whole.
 */
export interface Namespace {
  /** What it is called, and its bundle: `membership.fairgarden.org`. */
  name: string
  /** Where its decisions are: `org/fairgarden/membership/policies`. */
  root: string
}

/** A file of Rego, laid out to be compiled. */
export interface LaidOut {
  /** Where it is, among what is compiled. */
  file: string
  /** Whether a service wrote it, or the build did: whoever's policy it is, those packages are asked by name. */
  shared: boolean
}

const read = (dir: string, file: string) => annotationsIn(readFileSync(path.join(dir, file), 'utf8'))

/** The namespaces the Rego laid out in `dir` has decisions in, by name. */
export const namespacesIn = (dir: string, files: readonly LaidOut[]): Namespace[] => {
  const standards = new Map<string, Namespace>()
  const services = new Map<string, Namespace>()
  for (const { file, shared } of files) {
    if (!shared) continue
    for (const { pkg, annotation } of read(dir, file).annotated) {
      if (annotation.entrypoint !== true) continue
      const { standard } = (annotation.custom ?? {}) as { standard?: unknown }
      if (typeof standard === 'string' && STANDARD_NAME.test(standard) && standardPackage(standard) === pkg) {
        const name = standard.slice(0, standard.indexOf('/'))
        standards.set(name, { name, root: segmentsOf(pkg).slice(0, -1).join('/') })
      } else {
        const name = segmentsOf(pkg).join('.')
        services.set(name, { name, root: pathOf(pkg) })
      }
    }
  }
  // A package under a namespace already there is part of it.
  const namespaces = [...standards.values()]
  for (const service of [...services.values()].sort((a, b) => a.root.length - b.root.length)) {
    if (!namespaces.some(({ root }) => isUnder(service.root, root))) namespaces.push(service)
  }
  return namespaces.sort((a, b) => (a.name < b.name ? -1 : 1))
}

/** Whether any of the Rego laid out in `dir` decides something under these roots. */
export const decidesUnder = (dir: string, files: readonly LaidOut[], roots: readonly string[]): boolean =>
  files.some(({ file }) => read(dir, file).annotated.some(({ pkg, annotation }) => annotation.entrypoint === true && roots.some((root) => isUnder(pathOf(pkg), root))))

/** `# entrypoint: true`, in a rule's METADATA: what makes it a decision. */
const ENTRYPOINT = /^[ \t]*#[ \t]*(["']?)entrypoint\1[ \t]*:[ \t]*true[ \t]*(?:#.*)?\r?\n/gm

/** Lay `from` out again in `into`, with only the decisions under these roots marked as ones to answer. */
export const layOutOnly = (from: string, files: readonly LaidOut[], roots: readonly string[], into: string) => {
  cpSync(from, into, { recursive: true })
  for (const { file } of files) {
    const text = readFileSync(path.join(from, file), 'utf8')
    const { pkg } = annotationsIn(text)
    if (pkg && roots.some((root) => isUnder(pathOf(pkg), root))) continue
    const without = text.replace(ENTRYPOINT, '')
    if (without !== text) writeFileSync(path.join(into, file), without)
  }
}
