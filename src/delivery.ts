import { randomUUID } from 'node:crypto'
import { createLocalJWKSet, createRemoteJWKSet, customFetch, decodeJwt, importJWK, jwtVerify, SignJWT, type JWK, type JWTPayload, type JWTVerifyGetKey } from 'jose'
import { readBundle } from './bundle.ts'
import { deploymentBundle } from './deployment.ts'
import { atMost } from './at-most.ts'
import { openPolicy } from './engines.ts'
import { sourcesOf } from './sources.ts'
import type { PolicySource } from './types.ts'

/**
 * How a service has its organization's policy as it is now, and not only as
 * it was when the service was deployed.
 *
 * The service that keeps the documents (procedure) tells every other one when
 * something is adopted:
 *
 * 1. It posts a `PolicyDelivery` to the service, with a token it signs, which
 *    the service checks by the keys the keeper publishes.
 * 2. The service sends back the Rego it was deployed with, and says which
 *    decisions it asks. The keeper puts the documents in force into it,
 *    compiles that, and answers with the bundle. So a service always runs the
 *    rules of its own release, whichever of the two was deployed last.
 * 3. The service opens it, keeps it in its own database, and only then says
 *    it has it. Until it does, the keeper goes on trying.
 *
 * Decisions are then made in the service from what it kept, with nobody
 * asked, and the keeper can be down. It may ask whether there is anything
 * newer (`askForPolicy`), which is answered by a delivery like any other: so
 * nothing is ever told to whoever asks, only to the services there are.
 */

export { atMost, TooLargeError } from './at-most.ts'

export const DELIVERY_VERSION = 'policy.fairgarden.org/v1alpha1'
export const DELIVERY_TOKEN_TYPE = 'fg-policy-delivery+jwt'
/**
 * The same for another organization, which is told of the documents that
 * concern it, and fetches those: never the policy, which has everybody's in it.
 */
export const DOCUMENTS_TOKEN_TYPE = 'fg-documents-delivery+jwt'
export const ASKING_TOKEN_TYPE = 'fg-policy-request+jwt'
/** Where each side is asked, under its own URL. */
export const DELIVERIES_PATH = '/api/v1alpha1/policydeliveries'
export const BUNDLES_PATH = '/api/v1alpha1/policybundles'
export const KEYS_PATH = '/auth/jwks'

/** Long enough to compile a policy while the service waits. */
const TOKEN_AGE = '5m'
const TIMEOUT_MS = 60_000
/** Far more than any policy. */
const MAX_BYTES = 32 * 1024 * 1024
/** Far more than a delivery, or the answer to one, has to say. */
const MAX_SAID = 64 * 1024
/** How long a key that is no longer published can still be taken for one that is. */
const KEYS_KEPT_MS = 60_000

export interface PolicyDelivery {
  apiVersion: typeof DELIVERY_VERSION
  kind: 'PolicyDelivery'
  request?: {
    uid: string
    /** Which version of the documents is in force. */
    version: number
    /** When it was adopted. RFC 3339. */
    adoptedAt: string
  }
  response?: {
    uid: string
    /** Whether the service has it now; `reason` says why not, where it never will. */
    accepted: boolean
    reason?: string
    /** What it has. */
    version?: number
    revision?: string
    /** The revision it was deployed with. */
    deployed?: string
    /**
     * An organization's, which follows the keeper's and looks a change over
     * before it goes by it: which version it goes by now, where that has a
     * number there; and since when it has had another to look over.
     */
    goesBy?: number
    waitingSince?: string
  }
}

/** What a service has been given, as it keeps it. */
export interface DeliveredPolicy {
  tenant: string
  /** The revision the service was deployed with, that this was built on: it is for that deployment alone. */
  base: string
  version: number
  adoptedAt: Date
  revision: string
  /**
   * What decides, minified, with only what this service asks; and the whole
   * policy, for showing. Neither, where nothing was adopted that the service
   * was not deployed with: what it was deployed with is then in force.
   */
  minified: Uint8Array | null
  whole: Uint8Array | null
}

export interface DeliveryStore {
  /** The one for a deployment, where there is one. */
  find(tenant: string, base: string): Promise<DeliveredPolicy | undefined>
  /** Which it is, without reading it. */
  peek(tenant: string, base: string): Promise<Pick<DeliveredPolicy, 'version' | 'revision' | 'adoptedAt'> | undefined>
  /** Keep it, unless what is there was adopted later. */
  keep(delivered: DeliveredPolicy): Promise<void>
}

/* The keeper's side. */

export interface Announcement {
  /** The keeper's own URL for this site, which is who signs. */
  issuer: string
  key: JWK & { kid: string }
  /** The service's URL for this site. */
  to: string
  version: number
  adoptedAt: Date
  /** What it is told of: the policy, unless it is another organization's service. */
  typ?: typeof DELIVERY_TOKEN_TYPE | typeof DOCUMENTS_TOKEN_TYPE
  fetch?: typeof fetch
  timeoutMs?: number
}

/** Tell a service which version is in force, and hear what it has. Throws where it does not answer as one that takes deliveries. */
export const announcePolicy = async ({ issuer, key, to, version, adoptedAt, typ = DELIVERY_TOKEN_TYPE, fetch: fetcher = fetch, timeoutMs = TIMEOUT_MS }: Announcement): Promise<NonNullable<PolicyDelivery['response']>> => {
  const uid = randomUUID()
  const request = { uid, version, adoptedAt: adoptedAt.toISOString() }
  const alg = key.alg ?? 'ES256'
  const token = await new SignJWT({ version, adoptedAt: request.adoptedAt })
    .setProtectedHeader({ alg, kid: key.kid, typ })
    .setIssuer(issuer)
    .setAudience(to)
    .setJti(uid)
    .setIssuedAt()
    .setExpirationTime(TOKEN_AGE)
    .sign(await importJWK(key, alg))
  const response = await fetcher(`${to}${DELIVERIES_PATH}`, {
    method: 'POST',
    redirect: 'error',
    headers: { accept: 'application/json', 'content-type': 'application/json', authorization: `Bearer ${token}` },
    body: JSON.stringify({ apiVersion: DELIVERY_VERSION, kind: 'PolicyDelivery', request } satisfies PolicyDelivery),
    signal: AbortSignal.timeout(timeoutMs),
  })
  const answer = (await atMost(response, MAX_SAID).json().catch(() => undefined)) as (PolicyDelivery & { message?: unknown }) | undefined
  if (!response.ok) throw new Error(`It answered ${response.status}${typeof answer?.message === 'string' ? `: ${answer.message.slice(0, 1_000)}` : ''}`)
  if (answer?.kind !== 'PolicyDelivery' || answer.response?.uid !== uid) throw new Error('It did not answer the PolicyDelivery it was sent.')
  return answer.response
}

const bearerOf = (request: Request) => /^Bearer (\S+)$/i.exec(request.headers.get('authorization') ?? '')?.[1]

const verifyToken = async (token: string | undefined, keys: JWTVerifyGetKey, { issuer, audience, typ = DELIVERY_TOKEN_TYPE }: { issuer: string; audience?: string; typ?: string }): Promise<JWTPayload | undefined> => {
  if (!token) return undefined
  try {
    const { payload } = await jwtVerify(token, keys, { issuer, ...(audience ? { audience } : {}), typ, maxTokenAge: TOKEN_AGE, requiredClaims: ['jti', 'exp', 'aud'] })
    return payload
  } catch {
    return undefined
  }
}

/** What a service asks the keeper for: its policy, out of what it was deployed with. */
export interface BundleRequest {
  /** The service's URL, as the keeper told it. */
  service: string
  /** What the service was deployed with: see `sourcesOf`. */
  from: Uint8Array
  /** The packages whose decisions it asks, as paths. */
  only: string[]
}

/** Read a service's request, which has to come with the token the keeper sent it. Undefined where it does not. */
export const readBundleRequest = async (request: Request, keeper: { issuer: string; keys: JWK[] }): Promise<BundleRequest | undefined> => {
  const payload = await verifyToken(bearerOf(request), createLocalJWKSet({ keys: keeper.keys }), { issuer: keeper.issuer })
  if (typeof payload?.aud !== 'string') return undefined
  const service = payload.aud
  const form = await atMost(request, MAX_BYTES).formData()
  const from = form.get('deployed')
  const only = form.getAll('only').filter((value) => typeof value === 'string')
  if (!(from instanceof Blob) || only.length === 0) throw new Error('Send what the service was deployed with as `deployed`, and each package it asks as `only`.')
  return { service, from: new Uint8Array(await from.arrayBuffer()), only }
}

/** Answer it: with the policy, or without where the one it was deployed with is in force as it is. */
export const answerBundleRequest = ({ base, version, adoptedAt, revision, minified, whole }: Omit<DeliveredPolicy, 'tenant'>): Response => {
  const form = new FormData()
  form.set('delivered', JSON.stringify({ base, version, adoptedAt: adoptedAt.toISOString(), revision }))
  if (minified) form.set('minified', new Blob([minified as Uint8Array<ArrayBuffer>]))
  if (whole) form.set('whole', new Blob([whole as Uint8Array<ArrayBuffer>]))
  return new Response(form, { headers: { 'cache-control': 'no-store' } })
}

/* The side of a service that runs the policy. */

export interface Receiving {
  tenant: string
  /** The service's own URL for this site: who a delivery has to be for. */
  audience: string
  /** The keeper's URL for this site: who it has to be from. Without one, the service takes none. */
  issuer: string | undefined
  /** The packages whose decisions the service asks, as paths: `fairgarden/members`. */
  only: readonly string[]
  store: DeliveryStore
  /** The whole policy the service was deployed with; undefined where it runs its built-in rules, or a policy from elsewhere. */
  deployed?: () => Uint8Array | undefined
  fetch?: typeof fetch
  /** The keeper's keys, instead of the ones it publishes. */
  keys?: JWTVerifyGetKey
}

const failure = (code: number, reason: string, message: string) =>
  Response.json({ apiVersion: 'v1', kind: 'Status', metadata: {}, status: 'Failure', code, reason, message }, { status: code, headers: { 'Cache-Control': 'no-store' } })

const published = new WeakMap<typeof fetch, Map<string, JWTVerifyGetKey>>()
/** The keys somebody publishes, read again every minute: one that leaked is done away with, and is no use to anybody soon after. */
const publishedBy = (issuer: string, fetcher: typeof fetch = fetch): JWTVerifyGetKey => {
  const known = published.get(fetcher) ?? new Map<string, JWTVerifyGetKey>()
  published.set(fetcher, known)
  let keys = known.get(issuer)
  if (!keys) {
    if (known.size > 200) known.clear()
    keys = createRemoteJWKSet(new URL(`${issuer}${KEYS_PATH}`), { cacheMaxAge: KEYS_KEPT_MS, [customFetch]: async (url, init) => atMost(await fetcher(url, init), MAX_SAID) })
    known.set(issuer, keys)
  }
  return keys
}

/** The revision this deployment was built with. It is read once: another is another process. */
const revisions = new WeakMap<Uint8Array, string>()
let own: { bundle: Uint8Array | undefined } | undefined
/** What it was deployed with, unless its environment has it run another policy, or none: nothing is added to those. */
const deployedBundle = () =>
  process.env.FG_POLICY_BUNDLE?.trim() || process.env.FG_POLICY_OPA_URL?.trim() ? undefined : (own ??= { bundle: deploymentBundle() }).bundle
const revisionOf = async (bundle: Uint8Array): Promise<string> => {
  const known = revisions.get(bundle)
  if (known) return known
  const { revision } = await readBundle(bundle, { allowUnsigned: true })
  revisions.set(bundle, revision)
  return revision
}

/** Ask the keeper for the policy, sending it what this service was deployed with. */
const fetchPolicy = async (token: string, issuer: string, deployed: Uint8Array, { tenant, only, fetch: fetcher = fetch }: Receiving): Promise<DeliveredPolicy> => {
  const form = new FormData()
  form.set('deployed', new Blob([(await sourcesOf(deployed)) as Uint8Array<ArrayBuffer>]))
  for (const root of only) form.append('only', root)
  const response = await fetcher(`${issuer}${BUNDLES_PATH}`, { method: 'POST', redirect: 'error', headers: { authorization: `Bearer ${token}` }, body: form, signal: AbortSignal.timeout(TIMEOUT_MS) })
  if (!response.ok) {
    const { message } = (await atMost(response, MAX_SAID).json().catch(() => ({}))) as { message?: unknown }
    throw new Error(`the policy could not be had from ${new URL(issuer).host}, which answered ${response.status}${typeof message === 'string' ? `: ${message}` : ''}`)
  }
  const answer = await atMost(response, MAX_BYTES).formData()
  const said = JSON.parse(String(answer.get('delivered'))) as { base: string; version: number; adoptedAt: string; revision: string }
  const bytes = async (name: string) => {
    const file = answer.get(name)
    return file instanceof Blob ? new Uint8Array(await file.arrayBuffer()) : null
  }
  const [minified, whole] = await Promise.all([bytes('minified'), bytes('whole')])
  const adoptedAt = new Date(said.adoptedAt)
  if (!Number.isInteger(said.version) || Number.isNaN(adoptedAt.getTime())) throw new Error('the policy came without saying which version it is')
  const base = await revisionOf(deployed)
  if (said.base !== base) throw new Error(`the policy was built on ${said.base}, and this service was deployed with ${base}`)
  if ((minified === null) !== (whole === null) || (minified === null) !== (said.revision === base)) throw new Error('the policy came in part')
  // Opened as it will be, before it is ever relied on: one that cannot be run is never kept.
  if (minified && whole) {
    const [read, shown] = await Promise.all([readBundle(minified, { allowUnsigned: true }), readBundle(whole, { allowUnsigned: true })])
    if (read.revision !== said.revision || shown.revision !== said.revision) throw new Error('the policy is not the revision it was said to be')
    await openPolicy(read)
  }
  return { tenant, base, version: said.version, adoptedAt, revision: said.revision, minified, whole }
}

type Answer = Omit<NonNullable<PolicyDelivery['response']>, 'uid'>

/** What a delivery is about, once it is known to be from the keeper; and the token to fetch that with. */
export interface Told {
  token: string
  version: number
  adoptedAt: Date
}

/** Who a request says it is from, before that is known: to know which of several to check it against. */
export const claimedIssuer = (request: Request): string | undefined => {
  try {
    return decodeJwt(bearerOf(request) ?? '').iss
  } catch {
    return undefined
  }
}

/*
 * One service asking another for something by itself, with the keys it signs
 * in to the id service with, which each publishes at `KEYS_PATH` already.
 */

/** A token to ask `audience` with, as `issuer`: a bearer token, for a few minutes. */
export const askingToken = async ({ issuer, key, audience }: { issuer: string; key: JWK & { kid: string }; audience: string }): Promise<string> => {
  const alg = key.alg ?? 'ES256'
  return new SignJWT({})
    .setProtectedHeader({ alg, kid: key.kid, typ: ASKING_TOKEN_TYPE })
    .setIssuer(issuer)
    .setAudience(audience)
    .setJti(randomUUID())
    .setIssuedAt()
    .setExpirationTime(TOKEN_AGE)
    .sign(await importJWK(key, alg))
}

/** Which of these a request is from, by its token, checked against the keys that one publishes. Undefined for anybody else. */
export const whoAsks = async (request: Request, { audience, among, keys, fetch: fetcher }: { audience: string; among: readonly string[]; keys?: JWTVerifyGetKey; /** What its keys are fetched with, where not anybody's address is to be gone to. */ fetch?: typeof fetch }): Promise<string | undefined> => {
  const issuer = claimedIssuer(request)
  if (!issuer || !among.includes(issuer)) return undefined
  return (await verifyToken(bearerOf(request), keys ?? publishedBy(issuer, fetcher), { issuer, audience, typ: ASKING_TOKEN_TYPE })) && issuer
}

/** Take a delivery: see that it is the keeper's, for this service, and as it was sent; and answer with what `take` says became of it. What it throws, the keeper tries again after. */
export const takeDelivery = async (
  request: Request,
  { issuer, audience, keys, typ }: { issuer: string; audience: string; keys?: JWTVerifyGetKey; /** What it takes deliveries of: the policy, unless it says. */ typ?: Announcement['typ'] },
  take: (told: Told) => Promise<Answer>
): Promise<Response> => {
  const token = bearerOf(request)
  const payload = await verifyToken(token, keys ?? publishedBy(issuer), { issuer, audience, ...(typ ? { typ } : {}) })
  if (!token || !payload) return failure(401, 'Unauthorized', `A token is required that ${issuer} signed for ${audience}, in the last few minutes.`)
  const body = (await atMost(request, MAX_SAID).json().catch(() => undefined)) as PolicyDelivery | undefined
  const asked = body?.request
  if (body?.apiVersion !== DELIVERY_VERSION || body.kind !== 'PolicyDelivery' || !asked) return failure(422, 'Invalid', `Send a ${DELIVERY_VERSION} PolicyDelivery with a request.`)
  // The body says nothing the signed token does not.
  if (asked.uid !== payload.jti || asked.version !== payload.version || asked.adoptedAt !== payload.adoptedAt) return failure(403, 'Forbidden', 'The delivery does not match its token.')

  let said: Answer
  try {
    said = await take({ token, version: asked.version, adoptedAt: new Date(asked.adoptedAt) })
  } catch (error) {
    console.error(`[policy] version ${asked.version} could not be taken from ${issuer}`, error)
    return failure(502, 'BadGateway', error instanceof Error ? error.message : String(error))
  }
  return Response.json({ apiVersion: DELIVERY_VERSION, kind: 'PolicyDelivery', response: { uid: asked.uid, ...said } } satisfies PolicyDelivery, { headers: { 'Cache-Control': 'no-store' } })
}

/** `POST /api/v1alpha1/policydeliveries` on a service: take a delivery, keep the policy it is about, and say so. */
export const receivePolicy = async (request: Request, receiving: Receiving): Promise<Response> => {
  const { tenant, issuer, audience, store, deployed = deployedBundle, keys } = receiving
  if (!issuer) return failure(404, 'NotFound', 'This service has not been told where its policy is kept, and takes no deliveries.')
  return takeDelivery(request, { issuer, audience, ...(keys ? { keys } : {}) }, async ({ token, version, adoptedAt }) => {
    const bundle = deployed()
    if (!bundle) return { accepted: false, reason: 'It does not run the policy built from the repository, so there is nothing to add this to.' }
    const base = await revisionOf(bundle)
    const kept = await store.peek(tenant, base)
    if (kept?.version === version && kept.adoptedAt.getTime() === adoptedAt.getTime()) return { accepted: true, version: kept.version, revision: kept.revision, deployed: base }
    await store.keep(await fetchPolicy(token, issuer, bundle, receiving))
    const now = await store.peek(tenant, base)
    return { accepted: true, version: now?.version, revision: now?.revision, deployed: base }
  })
}

/** Ask the keeper whether there is anything newer. It answers with a delivery, if there is; and with nothing here. */
export const askForPolicy = async ({ issuer, audience, fetch: fetcher = fetch }: { issuer: string; audience: string; fetch?: typeof fetch }): Promise<void> => {
  const response = await fetcher(`${issuer}${DELIVERIES_PATH}`, {
    method: 'POST',
    redirect: 'error',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ apiVersion: DELIVERY_VERSION, kind: 'PolicyDelivery', request: { service: audience } }),
    signal: AbortSignal.timeout(10_000),
  })
  if (!response.ok) throw new Error(`${new URL(issuer).host} answered ${response.status}`)
}

/** How long what was kept is taken to be the latest, and how long before the keeper is asked again. */
const LOOK_AGAIN_MS = 30_000
const ASK_AGAIN_MS = 60 * 60 * 1000

/**
 * The policy in force for a site, from what a service was given: to run as it
 * runs the one it was deployed with. Undefined where that one is in force, or
 * nothing has come for it yet; the keeper is then asked, and nobody waits.
 */
export const deliveredPolicies = ({ store, deployed = deployedBundle, fetch: fetcher }: Pick<Receiving, 'store' | 'deployed' | 'fetch'>) => {
  const read = new Map<string, { at: number; revision: string; source: PolicySource | undefined }>()
  const asked = new Map<string, number>()

  const ask = (tenant: string, { issuer, audience }: Pick<Receiving, 'issuer' | 'audience'>) => {
    if (!issuer || Date.now() - (asked.get(tenant) ?? 0) < ASK_AGAIN_MS) return
    asked.set(tenant, Date.now())
    askForPolicy({ issuer, audience, ...(fetcher ? { fetch: fetcher } : {}) }).catch((error: unknown) => console.warn(`[policy] ${issuer} could not be asked for the policy of ${tenant}:`, error instanceof Error ? error.message : error))
  }

  return {
    /**
     * See that the latest has come, without running it: the keeper is asked
     * where nothing has for this deployment, which is new, and again hourly in
     * case it could not say so itself. For now and then, once somebody has
     * their page.
     */
    async look(site: Pick<Receiving, 'tenant' | 'issuer' | 'audience'>): Promise<void> {
      const { tenant, issuer } = site
      const bundle = deployed()
      if (!bundle || !issuer || Date.now() - (asked.get(tenant) ?? 0) < ASK_AGAIN_MS) return
      const base = await revisionOf(bundle)
      // An hour from now, then, for a process that lasts so long.
      if (!asked.has(tenant) && (await store.peek(tenant, base))) asked.set(tenant, Date.now())
      else ask(tenant, site)
    },
    async sourceFor(site: Pick<Receiving, 'tenant' | 'issuer' | 'audience'>): Promise<PolicySource | undefined> {
      const { tenant } = site
      const bundle = deployed()
      if (!bundle) return undefined
      const base = await revisionOf(bundle)
      const known = read.get(tenant)
      if (known && Date.now() - known.at < LOOK_AGAIN_MS) return known.source
      ask(tenant, site)
      const latest = await store.peek(tenant, base)
      if (!latest) return undefined
      if (known?.revision === latest.revision) {
        known.at = Date.now()
        return known.source
      }
      const found = await store.find(tenant, base)
      const { minified, whole } = found ?? {}
      const source: PolicySource | undefined = minified && whole ? { engine: 'bundle', source: minified, whole: () => whole, allowUnsigned: true } : undefined
      if (read.size > 200) read.clear()
      read.set(tenant, { at: Date.now(), revision: found?.revision ?? base, source })
      return source
    },
  }
}
