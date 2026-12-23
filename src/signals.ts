import { randomUUID } from 'node:crypto'
import { decodeJwt, importJWK, jwtVerify, SignJWT, type JWK, type JWTVerifyGetKey } from 'jose'
import { atMost } from './at-most.ts'
import { publishedBy, TOKEN_AGE } from './tokens.ts'

/**
 * How one service tells another at once that somebody has to sign in there
 * again: what they are to the organization has changed, and the other knows
 * only what it was told as they signed in. Whoever set an organization up was
 * an officer while they did, say, and is one no longer.
 *
 * It is a security event as the OpenID Shared Signals Framework has them:
 * CAEP's `session-revoked`, about one person, pushed (RFC 8935). There is no
 * stream to set up, since the services of a site know each other already, and
 * each is known by the keys it signs in to the id service with. Nothing is
 * said of what they are now: they sign in again, and what the other service is
 * told then is for the id service and its policy to say, as it always is.
 */

export const EVENTS_PATH = '/api/v1alpha1/securityevents'
export const EVENT_TYPE = 'secevent+jwt'
export const EVENT_CONTENT_TYPE = `application/${EVENT_TYPE}`
export const SESSION_REVOKED = 'https://schemas.openid.net/secevent/caep/event-type/session-revoked'

/** Far more than any event. */
const MOST_BYTES = 16 * 1024
const TIMEOUT_MS = 10_000

export interface Signalling {
  /** This service's own URL for this site, which is who signs. */
  issuer: string
  key: JWK & { kid: string }
  /** The other service's URL for this site. */
  to: string
  fetch?: typeof fetch
}

/** Somebody, as every service of a site knows them: by their `sub` at its id service. */
export interface Subject {
  issuer: string
  sub: string
}

/** Say that every session somebody has at another service is over. Throws where that one does not take it. */
export const revokeSessions = async ({ issuer, key, to, fetch: fetcher = fetch }: Signalling, subject: Subject, reason?: string): Promise<void> => {
  const alg = key.alg ?? 'ES256'
  const now = Math.floor(Date.now() / 1000)
  // Neither `sub` nor `exp`, which keeps an event from being taken for a token that lets somebody in.
  const event = await new SignJWT({
    sub_id: { format: 'iss_sub', iss: subject.issuer, sub: subject.sub },
    events: { [SESSION_REVOKED]: { event_timestamp: now, initiating_entity: 'policy', ...(reason ? { reason_admin: { en: reason } } : {}) } },
  })
    .setProtectedHeader({ alg, kid: key.kid, typ: EVENT_TYPE })
    .setIssuer(issuer)
    .setAudience(to)
    .setJti(randomUUID())
    .setIssuedAt(now)
    .sign(await importJWK(key, alg))
  const response = await fetcher(`${to}${EVENTS_PATH}`, {
    method: 'POST',
    redirect: 'error',
    headers: { 'content-type': EVENT_CONTENT_TYPE, accept: 'application/json' },
    body: event,
    cache: 'no-store',
    signal: AbortSignal.timeout(TIMEOUT_MS),
  })
  if (!response.ok) throw new Error(`It answered ${response.status}: ${(await atMost(response, MOST_BYTES).text().catch(() => '')).slice(0, 500)}`)
}

/** What is wrong with an event, as RFC 8935 names it. */
export type EventError = 'invalid_request' | 'invalid_issuer' | 'invalid_key' | 'invalid_audience' | 'authentication_failed'

const refused = (err: EventError, description: string) =>
  Response.json({ err, description }, { status: 400, headers: { 'Cache-Control': 'no-store', 'Content-Language': 'en' } })

export interface Receiving {
  /** This service's own URL for this site. */
  audience: string
  /** The site's id service, which is who says who anybody is. */
  subjects: string
  /** The services of this site that are listened to, by their URLs. */
  among: readonly string[]
  /** End every session they have here that began before now. */
  revoke: (sub: string) => Promise<void>
  keys?: JWTVerifyGetKey
  fetch?: typeof fetch
}

const objectIn = (value: unknown): Record<string, unknown> => (typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : {})

/** Who an event says it is from, before that is known: only to know whose keys to check it with. */
const issuerIn = (event: string): string | undefined => {
  try {
    return decodeJwt(event).iss
  } catch {
    return undefined
  }
}

/** Take an event. One of a kind this does not act on is taken as well, as the framework has it, and nothing comes of it. */
export const receiveEvent = async (request: Request, { audience, subjects, among, revoke, keys, fetch: fetcher }: Receiving): Promise<Response> => {
  if (request.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== EVENT_CONTENT_TYPE) return refused('invalid_request', `Send one event, as ${EVENT_CONTENT_TYPE}.`)
  const event = await atMost(request, MOST_BYTES).text().catch(() => '')
  const issuer = issuerIn(event)
  if (!issuer || !among.includes(issuer)) return refused('invalid_issuer', 'It is not from a service of this site.')
  let claims: Record<string, unknown>
  try {
    ;({ payload: claims } = await jwtVerify(event, keys ?? publishedBy(issuer, fetcher), { issuer, audience, typ: EVENT_TYPE, maxTokenAge: TOKEN_AGE, requiredClaims: ['jti', 'aud', 'iat'] }))
  } catch {
    return refused('authentication_failed', 'It is not signed by whom it says for this site, or was a while ago.')
  }
  const about = objectIn(claims.sub_id)
  if (about.format !== 'iss_sub' || about.iss !== subjects || typeof about.sub !== 'string') return refused('invalid_request', 'It is about nobody the id service of this site knows.')
  if (Object.hasOwn(objectIn(claims.events), SESSION_REVOKED)) await revoke(about.sub)
  return new Response(null, { status: 202, headers: { 'Cache-Control': 'no-store' } })
}
