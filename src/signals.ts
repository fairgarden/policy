import { randomUUID } from 'node:crypto'
import { decodeJwt, errors, importJWK, jwtVerify, SignJWT, type JWK, type JWTVerifyGetKey } from 'jose'
import { atMost, TooLargeError } from './at-most.ts'
import { KEYS_PATH, keysAt } from './tokens.ts'

/**
 * How one service tells another at once of what that one knows only from when
 * somebody signed in there:
 *
 * - Any service of a site, that somebody has to sign in again: what they are
 *   to the organization has changed. Whoever set an organization up was an
 *   officer while they did, say, and is one no longer. Nothing is said of what
 *   they are now: they sign in again, and what the other service is told then
 *   is for the id service and its policy to say, as it always is.
 * - The id service, besides, that one sign-in is over and no other; and that
 *   what somebody lets that service know is something else now, or nothing.
 *
 * They are security events as the OpenID Shared Signals Framework has them:
 * CAEP's `session-revoked` and `token-claims-change`, pushed (RFC 8935). There
 * is no stream to set up, since the services of a site know each other already,
 * and each is known by the keys it publishes.
 *
 * An event may come twice, late, or after a newer one, and somebody may sign in
 * while it is on its way. So the moment of an event is compared with the `iat` of
 * an ID token, and with that of other events. That is worth something only where
 *
 * - whatever a token says was read no earlier than its `iat`, and whatever an
 *   event is about was committed before its `at`: see `SecurityEvent`;
 * - whoever takes them keeps the later moment, in one transaction that holds the
 *   person, and has a sign-in pass the same test as an event: see `FromId`.
 */

export const EVENTS_PATH = '/api/v1alpha1/securityevents'
export const EVENT_TYPE = 'secevent+jwt'
export const EVENT_CONTENT_TYPE = `application/${EVENT_TYPE}`
export const SESSION_REVOKED = 'https://schemas.openid.net/secevent/caep/event-type/session-revoked'
export const TOKEN_CLAIMS_CHANGE = 'https://schemas.openid.net/secevent/caep/event-type/token-claims-change'

/** Far more than any event. */
const MOST_BYTES = 16 * 1024
const TIMEOUT_MS = 10_000
/** How far another service's clock can be from this one's. */
const CLOCKS_APART_S = 60
/** An event is signed as it is sent. With that much between the clocks, one is good for five minutes. */
const AGE_S = 4 * 60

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

/** What a claim is now; null where it is not shared any more, or there is none. */
export type ClaimValue = string | number | boolean | null

/** What the id service says to another service of its site. */
export type SecurityEvent = {
  /** Whom it is about. */
  sub: string
  /**
   * A moment by which it had happened, and was committed: by the database's
   * clock, once the transaction of the last change that is part of it is over,
   * and no later than this is first sent. Not one from inside that transaction:
   * an ID token made meanwhile says what was true before, and would be taken for
   * the newer of the two. It is the same each time this is sent again, and is
   * taken anew where another change is merged into it, or that one would be
   * refused as older than a sign-in from between the two.
   *
   * That every session is over can be from inside its transaction, where that
   * holds what a token has to wait for before it is made, as the account is: then
   * nobody has begun one meanwhile. It is better so, as whoever signs in right
   * after it would else be ended with the rest.
   *
   * It is compared with the `iat` of ID tokens, which has to be by the same clock,
   * from the first statement of the request for the token: the one that finds the
   * code, before the grant, the session or the account is read. That is its
   * `statement_timestamp()`. The `clock_timestamp()` of a statement that reads can
   * be from after it has read, as when the token is signed always is.
   */
  at: Date
  /**
   * What it is known by: the same as long as `at` is, and another with another.
   * Once this is taken, only what still has this `jti` has been said. A change
   * that was merged into it meanwhile was not in what was sent, and is yet to be.
   */
  jti: string
} & (
  | { /** Every session they have there that began before then is over. */ kind: 'sessions-ended' }
  | { /** One sign-in is over, and no other. */ kind: 'sign-in-ended'; /** What the ID token that service was given has as `sid`. */ sid: string }
  | { /** What they let that service know has changed. */ kind: 'claims-changed'; /** Each that did, as it is read after `at`; and never one that service was not allowed. */ claims: Readonly<Record<string, ClaimValue>> }
)

const subjectOf = ({ issuer, sub }: Subject) => ({ format: 'iss_sub', iss: issuer, sub })

const push = async ({ issuer, key, to, fetch: fetcher = fetch }: Signalling, jti: string, claims: Record<string, unknown>): Promise<Response> => {
  const alg = key.alg ?? 'ES256'
  // Neither `sub` nor `exp`, which keeps an event from being taken for a token that lets somebody in.
  const event = await new SignJWT(claims)
    .setProtectedHeader({ alg, kid: key.kid, typ: EVENT_TYPE })
    .setIssuer(issuer)
    .setAudience(to)
    .setJti(jti)
    .setIssuedAt()
    .sign(await importJWK(key, alg))
  if (event.length > MOST_BYTES) throw new TooLargeError(MOST_BYTES)
  return fetcher(`${to}${EVENTS_PATH}`, {
    method: 'POST',
    redirect: 'error',
    headers: { 'content-type': EVENT_CONTENT_TYPE, accept: 'application/json' },
    body: event,
    cache: 'no-store',
    signal: AbortSignal.timeout(TIMEOUT_MS),
  })
}

/** Say that every session somebody has at another service is over. Throws where that one does not take it. */
export const revokeSessions = async (signalling: Signalling, subject: Subject, reason?: string): Promise<void> => {
  const response = await push(signalling, randomUUID(), {
    sub_id: subjectOf(subject),
    events: { [SESSION_REVOKED]: { event_timestamp: Math.floor(Date.now() / 1000), initiating_entity: 'policy', ...(reason ? { reason_admin: { en: reason } } : {}) } },
  })
  if (!response.ok) throw new Error(`It answered ${response.status}: ${(await atMost(response, MOST_BYTES).text().catch(() => '')).slice(0, 500)}`)
}

/**
 * Say, as the id service, what happened: nothing of why, which is no other
 * service's to know. It is signed anew each time, so one that was not taken
 * can be sent again days later. Throws where it is not taken, with nothing of
 * what it says in the error; and before it is sent, where nobody would take it.
 */
export const sendEvent = async (signalling: Signalling, event: SecurityEvent): Promise<void> => {
  const { issuer } = signalling
  const user = subjectOf({ issuer, sub: event.sub })
  // To the millisecond: two things can happen in one second, and the later one holds.
  const happened = { event_timestamp: event.at.getTime() / 1000 }
  const claims = {
    sub_id: event.kind === 'sign-in-ended' ? { format: 'complex', user, session: { format: 'opaque', id: event.sid } } : user,
    events: event.kind === 'claims-changed' ? { [TOKEN_CLAIMS_CHANGE]: { ...happened, claims: event.claims } } : { [SESSION_REVOKED]: happened },
  }
  readEvent({ ...claims, jti: event.jti }, issuer)
  const response = await push(signalling, event.jti, claims)
  if (response.status === 202) return
  const { err } = objectIn(await atMost(response, MOST_BYTES).json().catch(() => undefined))
  throw new Error(`It answered ${response.status}${typeof err === 'string' && /^\w{1,40}$/.test(err) ? `: ${err}` : ''}`)
}

/** What is wrong with an event, as RFC 8935 names it. */
export type EventError = 'invalid_request' | 'invalid_issuer' | 'invalid_key' | 'invalid_audience' | 'authentication_failed' | 'access_denied'

const refused = (err: EventError, description: string, status = 400) =>
  Response.json({ err, description }, { status, headers: { 'Cache-Control': 'no-store', 'Content-Language': 'en' } })

/** When this service was last told of a claim, if ever: the `at` of the change it is from, or the `iat` of the ID token. */
export type LastTold = (claim: string) => Date | null | undefined

/** The claims to take, each with what it is now, or null where it is not shared any more. One that is not here stays as it is. */
export type NewerClaims = Readonly<Partial<Record<string, ClaimValue>>>

/**
 * Which claims to take of those somebody told: the ones that nothing as new is
 * known of here. `at` is to be kept with each that is.
 *
 * It is for a sign-in as for an event, since either can be the older one: the
 * `at` of a sign-in is the `iat` of its ID token. It tells of the claims that it
 * asked for, of an id service that has them, and of those as null where they are
 * not in the token. Any other is not to be in `told`: nothing was said of it, and
 * null would take away what is known, and keep out an event that knows better.
 *
 * `known` is asked of each claim, since one moment for all of them would lose a
 * change of one that comes after a newer one of another.
 */
export const newerClaims = (told: Readonly<Record<string, ClaimValue>>, at: Date, known: LastTold): NewerClaims =>
  Object.fromEntries(
    Object.entries(told).filter(([claim]) => {
      const last = known(claim)
      return !last || at > last
    })
  )

/** What somebody lets this service know has changed. */
export interface ClaimsChange {
  sub: string
  /** To be kept with each claim that is taken from here. */
  at: Date
  /** What to take of it: `newerClaims`, which what a sign-in tells goes through as well. */
  newerThan: (known: LastTold) => NewerClaims
}

/**
 * What the id service is listened to for. Each may be called again with the
 * same, or with something older than the last, or at once with another about the
 * same person. So each reads and writes in one transaction that holds the
 * person's row, or a lock for them where there is no row yet, and so does
 * whatever begins a session. One that throws is not taken, and is sent again.
 */
export interface FromId {
  /** Where it publishes its keys: the `jwks_uri` it says of itself. */
  jwks: string
  /**
   * Every session of theirs is over whose ID token has an `iat` before then. Keep
   * the moment, or a later one that is kept already, for as long as a session can
   * last: one that has yet to begin, by such a token, is over as well.
   *
   * It is from after they ended, and an `iat` is a whole second: whoever signs in
   * again before that moment, or in the same second, may have to once more.
   */
  endSessions: (ended: { sub: string; before: Date }) => Promise<void>
  /** Every session of theirs is over whose ID token has this `sid`, and no other. Keep it as long: one that has yet to begin is over as well. */
  endSignIn: (ended: { sub: string; sid: string }) => Promise<void>
  changeClaims: (change: ClaimsChange) => Promise<void>
}

/** What the other services of the site are listened to for: that somebody has to sign in again, and nothing else. */
export interface FromServices {
  /** The services of this site that are listened to, by their URLs. */
  among: readonly string[]
  /**
   * End every session they have here that began before now, by this service's own
   * clock, and not by that of whoever says so. A session is dated from before its
   * code is exchanged: from after that, one with what they were before would go on.
   */
  revoke: (sub: string) => Promise<void>
}

export type Receiving = {
  /** This service's own URL for this site. */
  audience: string
  /** The site's id service, which is who says who anybody is. */
  subjects: string
  /** The keys of the services in `among`, instead of the ones they publish. */
  keys?: JWTVerifyGetKey
  fetch?: typeof fetch
} & ((FromServices & { id?: FromId }) | (Partial<Record<keyof FromServices, undefined>> & { id: FromId }))

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value)
const objectIn = (value: unknown): Record<string, unknown> => (isObject(value) ? value : {})

/** Far more claims than there are. How long each can be is only up to the event as a whole. */
const MOST_CLAIMS = 64
const CLAIM_NAME = /^[A-Za-z][\w.:/#-]{0,127}$/
/** What OpenID Connect lets a `sub` be; a `sid` and a `jti` are no more here. */
const IDENTIFIER = /^[\x20-\x7e]{1,255}$/
const isIdentifier = (value: unknown): value is string => typeof value === 'string' && IDENTIFIER.test(value)

const isClaims = (value: unknown): value is Record<string, ClaimValue> => {
  if (!isObject(value)) return false
  const claims = Object.entries(value)
  return (
    claims.length > 0 &&
    claims.length <= MOST_CLAIMS &&
    claims.every(([name, is]) => CLAIM_NAME.test(name) && (is === null || typeof is === 'string' || typeof is === 'boolean' || (typeof is === 'number' && Number.isFinite(is))))
  )
}

/** It is from whom it says, and is still not an event that anybody can go by. */
class MalformedError extends Error {}

/**
 * What an event says. Undefined where it is only of kinds that are not known
 * here. Another beside one that is known is passed over: the framework has two
 * in one event only where they are names for the same thing, so two that are
 * known, which are not, are refused.
 */
const readEvent = (claims: Record<string, unknown>, subjects: string): SecurityEvent | undefined => {
  const { jti, sub_id: about, events } = claims
  if ('sub' in claims || 'exp' in claims) throw new MalformedError('It has a `sub` or an `exp`, which a token has and an event does not.')
  if (!isObject(events) || Object.keys(events).length === 0) throw new MalformedError('It says nothing that happened.')
  const kinds = [SESSION_REVOKED, TOKEN_CLAIMS_CHANGE].filter((kind) => Object.hasOwn(events, kind))
  if (kinds.length === 0) return undefined
  if (kinds.length > 1) throw new MalformedError('It says two things: send each as an event of its own.')
  const said = objectIn(events[kinds[0]])

  const { format, user, session } = objectIn(about)
  const oneSignIn = format === 'complex'
  const who = objectIn(oneSignIn ? user : about)
  if (who.format !== 'iss_sub' || who.iss !== subjects || !isIdentifier(who.sub)) throw new MalformedError('It is about nobody the id service of this site knows.')
  if (!isIdentifier(jti)) throw new MalformedError('Its `jti` is not one.')
  const seconds = said.event_timestamp
  if (typeof seconds !== 'number' || !(seconds >= 0 && seconds <= Date.now() / 1000 + CLOCKS_APART_S)) throw new MalformedError('It does not say when it happened, as `event_timestamp`, in seconds; or that is still to come.')
  const happened = { sub: who.sub, at: new Date(Math.round(seconds * 1000)), jti }

  if (kinds[0] === TOKEN_CLAIMS_CHANGE) {
    if (oneSignIn) throw new MalformedError('What somebody shares changes for them, and not for one sign-in.')
    if (!isClaims(said.claims)) throw new MalformedError('Its `claims` are not a few names, each with a string, a number, a boolean or null.')
    return { ...happened, kind: 'claims-changed', claims: said.claims }
  }
  if (!oneSignIn) return { ...happened, kind: 'sessions-ended' }
  // Never taken for all of theirs, where it does not say which.
  const { format: as, id: sid } = objectIn(session)
  if (as !== 'opaque' || !isIdentifier(sid)) throw new MalformedError('It does not say which sign-in is over.')
  return { ...happened, kind: 'sign-in-ended', sid }
}

/** Who an event says it is from, before that is known: only to know whose keys to check it with. */
const issuerIn = (event: string): string | undefined => {
  try {
    return decodeJwt(event).iss
  } catch {
    return undefined
  }
}

/** The keys to check an event with could not be had, which is nothing against it. */
class NoKeysError extends Error {}

/** The keys published at a URL, telling one that is not among them from not having them at all. */
const reached =
  (url: string, keys: () => JWTVerifyGetKey): JWTVerifyGetKey =>
  async (header, token) => {
    try {
      return await keys()(header, token)
    } catch (cause) {
      if (cause instanceof errors.JWKSNoMatchingKey || cause instanceof errors.JWKSMultipleMatchingKeys || cause instanceof errors.JOSENotSupported) throw cause
      throw new NoKeysError(`the keys at ${url} could not be had`, { cause })
    }
  }

/** Do what the id service's event comes to. */
const take = (event: SecurityEvent, { endSessions, endSignIn, changeClaims }: FromId): Promise<void> => {
  const { sub, at } = event
  switch (event.kind) {
    case 'sessions-ended':
      return endSessions({ sub, before: at })
    case 'sign-in-ended':
      return endSignIn({ sub, sid: event.sid })
    case 'claims-changed':
      return changeClaims({
        sub,
        at,
        newerThan: (known) => newerClaims(event.claims, at, known),
      })
  }
}

/**
 * Take an event. The id service may say anything there is to say; any other
 * service of the site only that somebody has to sign in again, and is refused
 * anything else. One of a kind that is not known here is taken as well, as the
 * framework has it, and nothing comes of it.
 */
export const receiveEvent = async (request: Request, { audience, subjects, among, revoke, id, keys, fetch: fetcher }: Receiving): Promise<Response> => {
  if (request.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== EVENT_CONTENT_TYPE) return refused('invalid_request', `Send one event, as ${EVENT_CONTENT_TYPE}.`)
  const sent = await atMost(request, MOST_BYTES).text().catch(() => '')
  const issuer = issuerIn(sent)
  // The id service is only ever itself, by the keys it signs everything with, and not one service among others.
  const isId = issuer === subjects
  if (!issuer || !(isId ? id : among?.includes(issuer))) return refused('invalid_issuer', 'It is not from a service of this site.')
  const url = isId ? id!.jwks : `${issuer}${KEYS_PATH}`
  let claims: Record<string, unknown>
  try {
    ;({ payload: claims } = await jwtVerify(sent, reached(url, () => (!isId && keys) || keysAt(url, fetcher)), { issuer, audience, typ: EVENT_TYPE, maxTokenAge: AGE_S, clockTolerance: CLOCKS_APART_S, requiredClaims: ['jti', 'aud', 'iat'] }))
  } catch (error) {
    if (error instanceof NoKeysError) {
      console.error('[policy] an event could not be checked:', error)
      return refused('authentication_failed', 'The keys of whom it is from could not be had just now.', 503)
    }
    return refused('authentication_failed', 'It is not signed by whom it says for this site, or was a while ago.')
  }
  let event: SecurityEvent | undefined
  try {
    event = readEvent(claims, subjects)
  } catch (error) {
    if (error instanceof MalformedError) return refused('invalid_request', error.message)
    throw error
  }
  if (event && isId) await take(event, id!)
  else if (event?.kind === 'sessions-ended') await revoke!(event.sub)
  else if (event) return refused('access_denied', 'Only the id service of this site says that.')
  return new Response(null, { status: 202, headers: { 'Cache-Control': 'no-store' } })
}
