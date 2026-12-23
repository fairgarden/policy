import { randomUUID } from 'node:crypto'
import { holds, loadEngine, type Engine } from './engines.ts'
import type { Disclosure } from './disclose.ts'
import { erase, record } from './log.ts'
import { pathOf } from './packages.ts'
import { standardPackage } from './standards.ts'
import type { DecisionLogEntry, DecisionLogger, Decisions, EngineName, PolicySource } from './types.ts'

export type { DecisionLogEntry, DecisionLogger, Decisions, EngineName, PolicySource, PublicKeys } from './types.ts'
export { erase, jsonLinesLogger } from './log.ts'
export { BundleRejectedError, readBundle, type Bundle, type BundleTrust, type Manifest } from './bundle.ts'
export { bundleForAnyone, disclose, forAnyone, type DisclosedPackage, type Disclosure, type ForWhom, type RelatedResource, withLatest } from './disclose.ts'
export type { Layer } from './layers.ts'
export { asksIn, type AskedFact, type AskedRequirement, type Asks } from './asks.ts'
export { type Citation, type DocumentPage, pagesIn, readPage, type PageWords } from './page.ts'
export type { Minified } from './minify.ts'
export { policySourceFromEnv } from './env.ts'
export { DEPLOYMENT_BUNDLE, DEPLOYMENT_MINIFIED, deploymentBundle, deploymentMinified } from './deployment.ts'
export { BUILTINS } from './builtins.ts'

/** Keeps a revision of the policy, for its decisions to be read beside later. */
export interface KeepRevision {
  (disclosure: Disclosure): void | Promise<void>
  /** Whether this revision is kept already: asked first, so that what a policy says is read only when it is not. */
  has?: (revision: string) => boolean | Promise<boolean>
}

/** Asks another decision, for a built-in rule that turns on it. Throws as `decide` does, and what asked cannot be decided either. */
export type Ask<D extends Decisions> = <K extends keyof D & string>(decision: K, input: D[K]['input']) => Promise<D[K]['result']>

export interface PolicyOptions<D extends Decisions> {
  /**
   * The Rego package the decisions are rules in, as a path or dotted:
   * `fairgarden/id`. Without it, a decision that is no standard is the
   * service's own, and is always answered by its built-in rule.
   */
  package?: string
  /** What the service's own decisions are recorded as being in, without a `package`: `fairgarden/id`. */
  name?: string
  /**
   * The decisions the organization's documents make, by the standard each is:
   * `{ admit: 'membership.fairgarden.org/policies/joining' }`. Asked with
   * `{ tenant, facts }`, whichever policies fill it answer. Where none does, or
   * none of the tenant's, the built-in rule does: documents that say nothing
   * of something leave it as the service has it.
   */
  standards?: { [K in keyof D]?: string }
  /** The organization's Rego. Without it, the built-in rules answer. */
  source?: PolicySource
  /**
   * The rules in TypeScript, for when there is no Rego: a service works the
   * same without a policy, and a policy only has to write the decisions it
   * disagrees with — any the bundle has no rule for are answered here.
   *
   * One that turns on another can `ask` it. What the organization's documents
   * answered it is recorded too, and so is it as decided by them.
   */
  builtIn: { [K in keyof D]: (input: D[K]['input'], ask: Ask<D>) => D[K]['result'] | Promise<D[K]['result']> }
  /** Where every decision is recorded. */
  loggers?: DecisionLogger[]
  /** Added to every entry's labels, such as `{ service: 'id' }`. */
  labels?: Record<string, string>
  /** What to leave out of the log, per decision, as JSON pointers into the entry. */
  erase?: { [K in keyof D]?: string[] }
  /**
   * Called for each revision of the organization's policy this runs, until
   * it succeeds, to keep it — `drizzleRevisions(...).record` — so every
   * decision can be traced to the rules that made it. A failure is reported
   * and tried again with the next decision; it never stops one. Not called
   * where the rules are nowhere to be read: an OPA server's, or a minified
   * bundle's whose `source` does not say where the `whole` one is.
   */
  onRevision?: KeepRevision
  /** How long an OPA server gets to answer. Default 2 seconds. */
  timeoutMs?: number
  fetch?: typeof fetch
}

export interface Policy<D extends Decisions> {
  /**
   * Ask a decision, and record it. Throws `PolicyUnavailableError` when it
   * cannot be made — the rules are missing, the server is down — which a
   * caller should take as no.
   */
  decide<K extends keyof D & string>(decision: K, input: D[K]['input']): Promise<D[K]['result']>
  /**
   * The organization's policy, for showing the people it governs: its
   * revision, who signed it, what each decision is for, and the Rego itself.
   * Undefined when the built-in rules answer, an OPA server holds the
   * rules, or the bundle is minified and its `source` does not say where the
   * `whole` one is. Throws when the bundle was refused — unsigned, or not signed by
   * the organization — and why.
   */
  disclose(): Promise<Disclosure | undefined>
  /**
   * The whole bundle, as it was built, to give to whoever asks for it: any
   * opa reads it, so anybody can check a decision for themselves. Undefined
   * and throws as `disclose` does.
   */
  bundle(): Promise<Uint8Array | undefined>
  readonly engine: EngineName
}

/** How long a policy that would not load is left before it is tried again. */
const RETRY_AFTER_MS = 30_000

/** A decision that could not be made. Treat it as no. */
export class PolicyUnavailableError extends Error {
  readonly path: string

  constructor(path: string, cause: unknown) {
    super(`The ${path} decision could not be made`, { cause })
    this.name = 'PolicyUnavailableError'
    this.path = path
  }
}

/**
 * A service's decisions: built-in rules, or its community organization's
 * Open Policy Agent Rego — the bundle its deployment was built with, run in
 * this process, or an OPA server — with every decision recorded for audits.
 *
 * ```ts
 * const policy = createPolicy<IdDecisions>({
 *   package: 'fairgarden/id',
 *   source: policySourceFromEnv(),
 *   builtIn: { authz: builtInAuthz, release: builtInRelease },
 *   loggers: [databaseLogger],
 * })
 * const { allow } = await policy.decide('authz', input)
 * ```
 */
export const createPolicy = <D extends Decisions>(options: PolicyOptions<D>): Policy<D> => {
  const pkg = options.package?.replace(/\./g, '/')
  const standardOf = (decision: keyof D) => options.standards?.[decision]
  const pathTo = (decision: keyof D & string) => {
    const standard = standardOf(decision)
    return standard ? `${pathOf(standardPackage(standard))}/decision` : pkg || options.name ? `${pkg ?? options.name}/${decision}` : decision
  }
  const engineName: EngineName = options.source?.engine ?? 'builtin'
  const timeoutMs = options.timeoutMs ?? 2_000
  let loaded: Promise<Engine> | undefined
  let failedAt = 0
  let kept: string | undefined

  // A policy that would not load is tried again after a while, not for every
  // decision: a refused bundle stays refused, and an unreachable URL is not
  // asked again at once.
  const engine = () => {
    if (loaded && failedAt && Date.now() - failedAt > RETRY_AFTER_MS) loaded = undefined
    return (loaded ??= loadEngine(options.source!, timeoutMs, options.fetch ?? fetch).then(
      (loadedEngine) => {
        failedAt = 0
        return loadedEngine
      },
      (error: unknown) => {
        failedAt = Date.now()
        throw error
      }
    ))
  }

  // Keep each revision once. A failure — the table not migrated yet, say — is
  // reported and tried again with the next decision; a slow store waits no
  // longer than an OPA server would.
  const keep = async (loadedEngine: Engine) => {
    if (!options.onRevision || !loadedEngine.disclosure || kept === loadedEngine.revision) return
    const { onRevision } = options
    const { revision, disclosure } = loadedEngine
    let timer: ReturnType<typeof setTimeout> | undefined
    try {
      await Promise.race([
        (async () => {
          if (!(await onRevision.has?.(revision))) await onRevision(await disclosure())
        })(),
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new Error(`no answer in ${timeoutMs}ms`)), timeoutMs)
        }),
      ])
      kept = revision
    } catch (error) {
      console.error(`[policy] could not keep revision ${revision}; trying again next time`, error)
    } finally {
      clearTimeout(timer)
    }
  }

  interface Answered<K extends keyof D> {
    result: D[K]['result']
    engine: EngineName
    revision: string
  }

  /** `asking` for one that another decision asks: what a built-in rule answers it is part of what that decides. */
  const run = async <K extends keyof D & string>(decision: K, input: D[K]['input'], asking = false): Promise<Answered<K>> => {
    const path = pathTo(decision)
    // Asked of the organization's Rego, where it has any: a decision that is the service's own is not.
    const isAsked = options.source !== undefined && (pkg !== undefined || standardOf(decision) !== undefined)
    const started = process.hrtime.bigint()
    let answeredBy = engineName
    // Until a bundle loads, nobody knows which revision it is.
    let revision = isAsked ? 'unavailable' : 'builtin'
    let result: unknown
    let failure: unknown

    try {
      const loadedEngine = isAsked ? await engine() : undefined
      if (loadedEngine) await keep(loadedEngine)
      // One namespace's bundle says nothing of the others: the organization may have a rule there, so the built-in one is no answer.
      if (loadedEngine && !holds(loadedEngine, path)) {
        revision = loadedEngine.revision
        throw new Error(`this bundle holds only ${loadedEngine.only!.join(' and ') || 'nothing'}: ask the organization's whole policy, or the bundle that holds it`)
      }
      if (loadedEngine?.decides(path)) {
        revision = loadedEngine.revision
        result = await loadedEngine.evaluate(path, input)
        if (result === undefined && !standardOf(decision)) throw new Error(`the policy's ${path} rule has no value for this input`)
      }
      if (result === undefined) {
        answeredBy = 'builtin'
        revision = 'builtin'
        result = await options.builtIn[decision](input, async (other, about) => {
          const answered = await run(other, about, true)
          if (answered.engine !== 'builtin') ({ engine: answeredBy, revision } = answered)
          return answered.result
        })
      }
    } catch (error) {
      failure = error
    }

    if (!asking || answeredBy !== 'builtin' || failure !== undefined) {
      const entry: DecisionLogEntry = {
        decision_id: randomUUID(),
        path,
        input,
        ...(failure === undefined
          ? { result }
          : { error: failure instanceof Error ? failure.message : String(failure) }),
        timestamp: new Date().toISOString(),
        labels: { ...options.labels, engine: answeredBy, revision },
        metrics: { timer_rego_query_eval_ns: Number(process.hrtime.bigint() - started) },
      }
      await record(options.loggers ?? [], erase(entry, options.erase?.[decision]))
    }

    if (failure !== undefined) throw new PolicyUnavailableError(path, failure)
    return { result: result as D[K]['result'], engine: answeredBy, revision }
  }

  return {
    engine: engineName,
    async disclose() {
      if (!options.source) return undefined
      const loadedEngine = await engine()
      await keep(loadedEngine)
      return loadedEngine.disclosure?.()
    },
    async bundle() {
      if (!options.source) return undefined
      return (await engine()).whole?.()
    },
    async decide(decision, input) {
      return (await run(decision, input)).result
    },
  }
}
