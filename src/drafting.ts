import { createHash, randomUUID } from 'node:crypto'
import { importJWK, SignJWT, type JWK, type JWTVerifyGetKey } from 'jose'
import { atMost, TooLargeError } from './at-most.ts'
import { bearerOf, claimedIssuer, publishedBy, TOKEN_AGE, verifyToken } from './tokens.ts'

/**
 * How a service has somebody change what it goes by, where they do the work
 * it is for: what the membership application asks, in the service that shows
 * it to people.
 *
 * The documents stay with the service that keeps them (procedure). It is
 * there that somebody lets another service write drafts for them, of the
 * policies that one goes by and nothing else, and there that they stop it
 * again. With that, the service sends what they put together (`sendDraft`),
 * saying who it is for. The keeper sees that the service is the one it says,
 * that they let it, and that the documents leave it to them; and makes a
 * draft of it, as theirs. Who agrees to it, and when it is in force, is as
 * for any other draft, and nothing the service can say changes that.
 *
 * What is in force then comes as it always does: see `delivery.ts`.
 */

export const DRAFTING_VERSION = 'policy.fairgarden.org/v1alpha1'
export const DRAFTS_PATH = '/api/v1alpha1/policydrafts'
export const DRAFT_TOKEN_TYPE = 'fg-policy-draft+jwt'

/** How somebody answers a question: in a line or in several, by picking, or by agreeing to it. */
export const ANSWER_KINDS = ['line', 'paragraph', 'phone', 'address', 'yes-no', 'one', 'several', 'agree'] as const
export type AnswerKind = (typeof ANSWER_KINDS)[number]

/** A question of a form. */
export interface FormQuestion {
  /** What it goes by: absent for one that is new. Kept, what was answered to it before is still told apart. */
  id?: string
  asks: string
  answer: AnswerKind
  required: boolean
  help?: string
  /** What there is to pick from, for `one` and `several`. */
  options?: { id?: string; label: string }[]
  /** Asked only of somebody who answered one of these to another before it: `yes` or `no`, or an option. */
  when?: { question: string; is: string[] }
}
/** What a form has, from its top to its foot. */
export type FormPart = { heading: string } | { words: string } | { question: FormQuestion }

export interface PolicyDraft {
  apiVersion: typeof DRAFTING_VERSION
  kind: 'PolicyDraft'
  metadata: {
    /** The draft it is, once there is one. */
    name?: string
    /** Which version of the policy it was written from: refused where that has changed since. */
    resourceVersion?: string
  }
  spec: {
    /** The policy, by the standard it fills. */
    standard: string
    form: FormPart[]
    /** What was changed, and why, for whoever looks it over. */
    message?: string
  }
  status?: {
    /** Being written, in front of whoever has to agree to it, or agreed to and on its way. */
    state: 'open' | 'review' | 'approved'
    title: string
    /** Its page, at the keeper. */
    url: string
  }
}

export interface PolicyDraftList {
  apiVersion: typeof DRAFTING_VERSION
  kind: 'PolicyDraftList'
  metadata: Record<never, never>
  /** Those that this service has underway for whoever keeps the policy: the one to go on with, first. None until they let it. */
  items: PolicyDraft[]
  status: {
    /** Whether they let this service write drafts for them. */
    granted: boolean
    /** Where they do, or stop it. */
    grantUrl: string
    /** The policy as it is now, where there is one: `resourceVersion` is what a draft of it is written from. */
    inForce?: { form: FormPart[]; resourceVersion: string; url: string }
    /** What to start from, where there is none: what the keeper has other organizations ask. */
    suggested?: { form: FormPart[] }
    /** Where it is changed instead, when no draft at the keeper can be of it: in the files that the organization's site is built from, or by another organization, whose it is. Said before anybody writes one. */
    keptElsewhere?: 'repository' | 'organization'
  }
}

/** Why the keeper would not: `NotGranted`, where they have not let the service; `NotTheirs`, where the documents leave it to somebody else; `KeptElsewhere`, where it is not changed there; `Conflict`, where it has changed since. */
export class DraftRefusedError extends Error {
  readonly code: number
  readonly reason: string
  constructor(code: number, reason: string, message: string) {
    super(message)
    this.name = 'DraftRefusedError'
    this.code = code
    this.reason = reason
  }
}

/** Far more than any form. */
const MOST_BYTES = 256 * 1024
const TIMEOUT_MS = 60_000

const digestOf = (body: string | Uint8Array) => createHash('sha256').update(body).digest('base64url')

/* The side of the service that writes them. */

export interface Drafting {
  /** This service's own URL for this site, which is who signs. */
  issuer: string
  key: JWK & { kid: string }
  /** The keeper's URL for this site. */
  to: string
  /** Whose draft it is: their `sub`, which both services know them by. */
  user: string
  fetch?: typeof fetch
}

const asked = async <T>({ issuer, key, to, user, fetch: fetcher = fetch }: Drafting, standard: string, body?: string): Promise<T> => {
  const alg = key.alg ?? 'ES256'
  // Good for this and nothing else: for whom, of which policy, and what it says.
  const token = await new SignJWT({ standard, ...(body === undefined ? {} : { digest: digestOf(body) }) })
    .setProtectedHeader({ alg, kid: key.kid, typ: DRAFT_TOKEN_TYPE })
    .setIssuer(issuer)
    .setAudience(to)
    .setSubject(user)
    .setJti(randomUUID())
    .setIssuedAt()
    .setExpirationTime(TOKEN_AGE)
    .sign(await importJWK(key, alg))
  const response = await fetcher(`${to}${DRAFTS_PATH}${body === undefined ? `?${new URLSearchParams({ standard })}` : ''}`, {
    method: body === undefined ? 'GET' : 'POST',
    redirect: 'error',
    headers: { accept: 'application/json', authorization: `Bearer ${token}`, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
    ...(body === undefined ? {} : { body }),
    cache: 'no-store',
    signal: AbortSignal.timeout(TIMEOUT_MS),
  })
  const said = (await atMost(response, MOST_BYTES * 4).json().catch(() => undefined)) as (T & { reason?: unknown; message?: unknown }) | undefined
  if (response.ok && said) return said
  throw new DraftRefusedError(response.status, typeof said?.reason === 'string' ? said.reason : 'Unknown', typeof said?.message === 'string' ? said.message.slice(0, 1_000) : `It answered ${response.status}`)
}

/** What there is to go on with: whether they let this service, the policy as it is, and any draft of it that is underway. Throws where the keeper does not answer. */
export const draftsOf = (drafting: Drafting, standard: string): Promise<PolicyDraftList> => asked<PolicyDraftList>(drafting, standard)

/** Send what somebody put together, to be looked over. The one underway is changed, where there is one. Throws `DraftRefusedError`. */
export const sendDraft = (drafting: Drafting, { metadata = {}, spec }: Pick<PolicyDraft, 'spec'> & Partial<Pick<PolicyDraft, 'metadata'>>): Promise<PolicyDraft> =>
  asked<PolicyDraft>(drafting, spec.standard, JSON.stringify({ apiVersion: DRAFTING_VERSION, kind: 'PolicyDraft', metadata, spec } satisfies PolicyDraft))

/* The keeper's side. */

export interface DraftRequest {
  /** The service's URL, of those there are. */
  service: string
  user: string
  standard: string
  /** What it sent, where it sent anything: as JSON, and not read any further. */
  body?: unknown
}

/** Read a service's request about drafts. Undefined where it is not from one of these, or is not as it was signed. Throws `TooLargeError`. */
export const readDraftRequest = async (request: Request, { audience, among, keys, fetch: fetcher }: { audience: string; among: readonly string[]; keys?: JWTVerifyGetKey; fetch?: typeof fetch }): Promise<DraftRequest | undefined> => {
  const service = claimedIssuer(request)
  if (!service || !among.includes(service)) return undefined
  const claims = await verifyToken(bearerOf(request), keys ?? publishedBy(service, fetcher), { issuer: service, audience, typ: DRAFT_TOKEN_TYPE })
  if (!claims?.sub || typeof claims.standard !== 'string') return undefined
  const about = { service, user: claims.sub, standard: claims.standard }
  if (request.method === 'GET') return claims.digest === undefined && new URL(request.url).searchParams.get('standard') === about.standard ? about : undefined
  const sent = await atMost(request, MOST_BYTES).text()
  if (claims.digest !== digestOf(sent)) return undefined
  try {
    return { ...about, body: JSON.parse(sent) as unknown }
  } catch {
    return undefined
  }
}

export { TooLargeError }
