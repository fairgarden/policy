import { generateKeyPairSync } from 'node:crypto'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { CompactSign, createLocalJWKSet, decodeJwt, importJWK, jwtVerify, SignJWT, type JWK, type JWTPayload } from 'jose'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import { announcePolicy, askingToken, DELIVERY_TOKEN_TYPE, takeDelivery, whoAsks } from '../src/delivery.ts'
import { EVENT_CONTENT_TYPE, EVENT_TYPE, EVENTS_PATH, receiveEvent, revokeSessions, sendEvent, SESSION_REVOKED, TOKEN_CLAIMS_CHANGE, type SecurityEvent } from '../src/signals.ts'

const MEMBERS = 'https://garden.example/members'
const PROCEDURE = 'https://garden.example/procedures'
const ID = 'https://garden.example/id'

const pair = () => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  return { key: { ...(privateKey.export({ format: 'jwk' }) as JWK), kid: 'one', alg: 'ES256' }, published: { ...(publicKey.export({ format: 'jwk' }) as JWK), kid: 'one', alg: 'ES256' } }
}
const mine = pair()

/** The service that is told: whose sessions it ended, and what it answered. */
const told = () => {
  const ended: string[] = []
  const answers: Response[] = []
  const take = async (request: Request) => {
    const answer = await receiveEvent(request, { audience: PROCEDURE, subjects: ID, among: [MEMBERS], keys: createLocalJWKSet({ keys: [mine.published] }), revoke: async (sub) => void ended.push(sub) })
    answers.push(answer.clone())
    return answer
  }
  const fetcher: typeof fetch = async (url, init) => {
    expect(String(url)).toBe(`${PROCEDURE}${EVENTS_PATH}`)
    return take(new Request(url as string, init))
  }
  return { ended, answers, take, signalling: { issuer: MEMBERS, key: mine.key, to: PROCEDURE, fetch: fetcher } }
}
const event = async (claims: Record<string, unknown>, typ = EVENT_TYPE) =>
  new SignJWT({ jti: 'one', ...claims }).setProtectedHeader({ alg: 'ES256', kid: 'one', typ }).setIssuer(MEMBERS).setAudience(PROCEDURE).setIssuedAt().sign(await importJWK(mine.key, 'ES256'))
const sent = (body: string, type = EVENT_CONTENT_TYPE) => new Request(`${PROCEDURE}${EVENTS_PATH}`, { method: 'POST', headers: { 'content-type': type }, body })
const ana = { format: 'iss_sub', iss: ID, sub: 'ana' }

describe('telling another service that somebody has to sign in again', () => {
  it('ends every session they have there', async () => {
    const { ended, answers, signalling } = told()
    await revokeSessions(signalling, { issuer: ID, sub: 'ana' }, 'They are an advisor now.')
    expect(ended).toEqual(['ana'])
    expect(answers[0].status).toBe(202)
    expect(await answers[0].text()).toBe('')
  })

  it('says so where it is not taken', async () => {
    const { ended, signalling } = told()
    for (const wrong of [{ key: pair().key }, { issuer: 'https://elsewhere.example' }]) await expect(revokeSessions({ ...signalling, ...wrong }, { issuer: ID, sub: 'ana' })).rejects.toThrow('It answered 400')
    await expect(revokeSessions(signalling, { issuer: 'https://another.example/id', sub: 'ana' })).rejects.toThrow('nobody the id service')
    expect(ended).toEqual([])
  })

  it('is only ever an event, from a service of the site, a moment ago', async () => {
    const { ended, take } = told()
    const events = { [SESSION_REVOKED]: { event_timestamp: 1 } }
    const refusals = [
      sent(await event({ sub_id: ana, events }), 'application/json'),
      sent('not an event'),
      sent(await event({ sub_id: ana, events }, 'JWT')),
      sent(await event({ sub_id: { format: 'email', email: 'ana@example.org' }, events })),
      sent(await new SignJWT({ jti: 'one', sub_id: ana, events }).setProtectedHeader({ alg: 'ES256', kid: 'one', typ: EVENT_TYPE }).setIssuer(MEMBERS).setAudience(PROCEDURE).setIssuedAt(Math.floor(Date.now() / 1000) - 3600).sign(await importJWK(mine.key, 'ES256'))),
    ]
    const said = await Promise.all(refusals.map(async (request) => (await (await take(request)).json()) as { err: string }))
    expect(said.map(({ err }) => err)).toEqual(['invalid_request', 'invalid_issuer', 'authentication_failed', 'invalid_request', 'authentication_failed'])
    expect(ended).toEqual([])
    // Another kind of event is taken, and nothing comes of it.
    expect((await take(sent(await event({ sub_id: ana, events: { 'https://schemas.openid.net/secevent/caep/event-type/credential-change': {} } })))).status).toBe(202)
    expect(ended).toEqual([])
    expect((await take(sent(await event({ sub_id: ana, events })))).status).toBe(202)
    expect(ended).toEqual(['ana'])
  })
})

describe('what the id service says to a service of its site', () => {
  const OTHER = 'https://kites.example'
  const [byId, byProcedure, byOther] = [pair(), pair(), pair()]
  const at = new Date(Date.now() - 90_250)
  const said = { sub: 'ana', at, jti: 'the-one' }
  const signedOut: SecurityEvent = { ...said, kind: 'sessions-ended' }
  const oneOver: SecurityEvent = { ...said, kind: 'sign-in-ended', sid: 'laptop' }
  const renamed: SecurityEvent = { ...said, kind: 'claims-changed', claims: { nickname: 'Ana', email_shown: null } }

  /** Members, which listens to its id service and to procedure: what it was asked to do, and what came. */
  const members = ({ fails = false } = {}) => {
    const did: [string, unknown][] = []
    const came: string[] = []
    const known = new Map<string, Date>()
    const publishedAt: Record<string, JWK> = {
      [`${ID}/jwks`]: byId.published,
      [`${PROCEDURE}/auth/jwks`]: byProcedure.published,
      [`${OTHER}/id/jwks`]: byOther.published,
      [`${OTHER}/procedures/auth/jwks`]: byOther.published,
    }
    const asked: string[] = []
    const fetcher: typeof fetch = async (url, init) => {
      if (String(url) !== `${MEMBERS}${EVENTS_PATH}`) {
        asked.push(String(url))
        return publishedAt[String(url)] ? Response.json({ keys: [publishedAt[String(url)]] }) : new Response(null, { status: 404 })
      }
      came.push(String(init!.body))
      return take(new Request(url as string, init))
    }
    const take = (request: Request) =>
      receiveEvent(request, {
        audience: MEMBERS,
        subjects: ID,
        among: [PROCEDURE],
        revoke: async (sub) => void did.push(['revoke', sub]),
        id: {
          jwks: `${ID}/jwks`,
          endSessions: async (ended) => {
            if (fails) throw new Error('The database is down')
            did.push(['endSessions', ended])
          },
          endSignIn: async (ended) => void did.push(['endSignIn', ended]),
          changeClaims: async ({ sub, at, newerThan }) => {
            const claims = newerThan((claim) => known.get(claim))
            for (const claim of Object.keys(claims)) known.set(claim, at)
            did.push(['changeClaims', { sub, at, claims }])
          },
        },
        fetch: fetcher,
      })
    return { did, came, asked, take, signalling: { issuer: ID, key: byId.key, to: MEMBERS, fetch: fetcher } }
  }
  /** Anything at all, signed as whoever is said. */
  const signed = async (claims: JWTPayload, { key = byId.key, typ = EVENT_TYPE }: { key?: JWK; typ?: string } = {}) =>
    new SignJWT({ iss: ID, aud: MEMBERS, jti: 'one', iat: Math.floor(Date.now() / 1000), ...claims }).setProtectedHeader({ alg: 'ES256', kid: 'one', typ }).sign(await importJWK(key, 'ES256'))
  const post = (body: string) => new Request(`${MEMBERS}${EVENTS_PATH}`, { method: 'POST', headers: { 'content-type': EVENT_CONTENT_TYPE }, body })
  const seconds = at.getTime() / 1000
  const revoked = { [SESSION_REVOKED]: { event_timestamp: seconds } }
  const changed = (claims: unknown) => ({ [TOKEN_CLAIMS_CHANGE]: { event_timestamp: seconds, claims } })
  const laptop = { format: 'complex', user: ana, session: { format: 'opaque', id: 'laptop' } }

  it('says that every session is over, that one is, and what somebody shares now, each to the millisecond it happened', async () => {
    const { did, came, signalling } = members()
    for (const event of [signedOut, oneOver, renamed]) await sendEvent(signalling, event)
    expect(did).toEqual([
      ['endSessions', { sub: 'ana', before: at }],
      ['endSignIn', { sub: 'ana', sid: 'laptop' }],
      ['changeClaims', { sub: 'ana', at, claims: { nickname: 'Ana', email_shown: null } }],
    ])
    // By the names the framework has for it, and nothing of why.
    const envelope = { iss: ID, aud: MEMBERS, jti: 'the-one', iat: expect.any(Number) }
    expect(came.map((event) => decodeJwt(event))).toEqual([
      { ...envelope, sub_id: ana, events: revoked },
      { ...envelope, sub_id: laptop, events: revoked },
      { ...envelope, sub_id: ana, events: changed({ nickname: 'Ana', email_shown: null }) },
    ])
  })

  it('takes nothing older than what is known of a claim, nor the same again', async () => {
    const { did, signalling } = members()
    const later = new Date(at.getTime() + 1)
    await sendEvent(signalling, { ...renamed, at: later, claims: { nickname: 'Annie' } })
    // From before that, and come after it: of another claim it is still news.
    await sendEvent(signalling, renamed)
    await sendEvent(signalling, renamed)
    expect(did.map(([, change]) => (change as { claims: object }).claims)).toEqual([{ nickname: 'Annie' }, { email_shown: null }, {}])
  })

  it('lets any other service say only that somebody has to sign in again', async () => {
    const { did, signalling, take } = members()
    const procedure = { ...signalling, issuer: PROCEDURE, key: byProcedure.key }
    await revokeSessions(procedure, { issuer: ID, sub: 'ana' })
    expect(did).toEqual([['revoke', 'ana']])
    for (const claims of [
      { sub_id: laptop, events: revoked },
      { sub_id: ana, events: changed({ nickname: 'Mallory' }) },
    ]) {
      const answer = await take(post(await signed({ iss: PROCEDURE, ...claims }, { key: byProcedure.key })))
      expect([answer.status, ((await answer.json()) as { err: string }).err]).toEqual([400, 'access_denied'])
    }
    expect(did).toHaveLength(1)
  })

  it('is said by nobody else in its name, nor of another site', async () => {
    const { did, asked, take } = members()
    const about = { sub_id: ana, events: revoked }
    const errors = await Promise.all(
      [
        signed(about, { key: byProcedure.key }),
        signed({ ...about, iss: PROCEDURE }),
        signed(about, { key: byOther.key }),
        signed({ ...about, iss: `${OTHER}/id` }, { key: byOther.key }),
        signed({ ...about, iss: `${OTHER}/procedures` }, { key: byOther.key }),
        // Said to another service, which passes it on; and of somebody of another site.
        signed({ ...about, aud: PROCEDURE }),
        signed({ ...about, sub_id: { ...ana, iss: `${OTHER}/id` } }),
        signed({ ...about, sub_id: { ...laptop, user: { ...ana, iss: `${OTHER}/id` } } }),
      ].map(async (event) => ((await (await take(post(await event))).json()) as { err: string }).err)
    )
    expect(errors).toEqual(['authentication_failed', 'authentication_failed', 'authentication_failed', 'invalid_issuer', 'invalid_issuer', 'authentication_failed', 'invalid_request', 'invalid_request'])
    expect(did).toEqual([])
    // Nor are the keys of anybody else so much as looked at.
    expect(new Set(asked)).toEqual(new Set([`${ID}/jwks`, `${PROCEDURE}/auth/jwks`]))
  })

  it('is not listened to where a service has not said so, even among the others', async () => {
    const { signalling } = members()
    const ended: string[] = []
    const answer = await receiveEvent(post(await signed({ sub_id: ana, events: revoked })), { audience: MEMBERS, subjects: ID, among: [ID, PROCEDURE], revoke: async (sub) => void ended.push(sub), fetch: signalling.fetch })
    expect(((await answer.json()) as { err: string }).err).toBe('invalid_issuer')
    expect(ended).toEqual([])
  })

  it('is no other token, and no other token is one', async () => {
    const { did, came, signalling, take } = members()
    const [iat, exp] = [Math.floor(Date.now() / 1000), Math.floor(Date.now() / 1000) + 300]
    const token = { sub: 'ana', sid: 'laptop', iat, exp }
    // Even with an event in it, and typed as one.
    const others = [signed(token, { typ: 'JWT' }), signed({ ...token, sub_id: ana, events: revoked }, { typ: 'JWT' }), signed({ ...token, sub_id: ana, events: revoked }, { typ: DELIVERY_TOKEN_TYPE }), signed({ sub: 'ana', sub_id: ana, events: revoked }), signed({ exp, sub_id: ana, events: revoked })]
    expect(await Promise.all(others.map(async (other) => ((await (await take(post(await other))).json()) as { err: string }).err))).toEqual(['authentication_failed', 'authentication_failed', 'authentication_failed', 'invalid_request', 'invalid_request'])
    // What procedure signs for members, for a delivery and to ask something, with the key it signs events with.
    const procedure = { issuer: PROCEDURE, key: byProcedure.key }
    let delivery = ''
    await announcePolicy({ ...procedure, to: MEMBERS, version: 1, adoptedAt: at, fetch: async (_, init) => ((delivery = new Headers(init!.headers).get('authorization')!.slice(7)), new Response(null, { status: 500 })) }).catch(() => undefined)
    for (const other of [delivery, await askingToken({ ...procedure, audience: MEMBERS })]) expect(((await (await take(post(other))).json()) as { err: string }).err).toBe('authentication_failed')
    expect(did).toEqual([])

    await revokeSessions({ ...signalling, ...procedure }, { issuer: ID, sub: 'ana' })
    const asking = new Request(MEMBERS, { method: 'POST', headers: { authorization: `Bearer ${came[0]}` }, body: '{}' })
    expect(await whoAsks(asking.clone(), { audience: MEMBERS, among: [PROCEDURE], fetch: signalling.fetch })).toBeUndefined()
    expect((await takeDelivery(asking, { audience: MEMBERS, issuer: PROCEDURE, keys: createLocalJWKSet({ keys: [byProcedure.published] }) }, async () => ({ accepted: true }))).status).toBe(401)
    // An ID token says who somebody is and until when, and an event neither.
    await sendEvent(signalling, renamed)
    const idKeys = createLocalJWKSet({ keys: [byId.published] })
    await expect(jwtVerify(came[1], idKeys, { issuer: ID, audience: MEMBERS, requiredClaims: ['sub', 'exp'] })).rejects.toThrow('missing required')
  })

  it('is refused where it is not as an event is, before anything is done', async () => {
    const { did, take } = members()
    const now = Date.now() / 1000
    const over = (event_timestamp: unknown) => ({ sub_id: ana, events: { [SESSION_REVOKED]: { event_timestamp } } })
    const many = (count: number) => Object.fromEntries(Array.from({ length: count }, (_, index) => [`claim_${index}`, true]))
    const wrong: JWTPayload[] = [
      { sub_id: ana },
      { sub_id: ana, events: {} },
      { sub_id: ana, events: [SESSION_REVOKED] },
      { sub_id: ana, events: { [SESSION_REVOKED]: null } },
      { sub_id: ana, events: { ...revoked, ...changed({ nickname: 'Ana' }) } },
      { events: revoked },
      ...['', 7, null, 'a'.repeat(256), 'a\nb'].map((sub) => ({ sub_id: { ...ana, sub }, events: revoked })),
      { sub_id: [ana], events: revoked },
      { sub_id: { ...ana, format: 'opaque', id: 'ana' }, events: revoked },
      // One sign-in, and not which: never every one.
      { sub_id: { format: 'complex', user: ana }, events: revoked },
      { sub_id: { format: 'complex', session: laptop.session }, events: revoked },
      { sub_id: { ...laptop, session: { format: 'opaque' } }, events: revoked },
      { sub_id: { ...laptop, session: { format: 'opaque', id: '' } }, events: revoked },
      { sub_id: { ...laptop, session: { format: 'email', id: 'laptop' } }, events: revoked },
      { sub_id: { ...laptop, session: 'laptop' }, events: revoked },
      { sub_id: laptop, events: changed({ nickname: 'Ana' }) },
      ...[undefined, null, '1', String(now), -1, now + 90, now * 1000].map(over),
      ...[undefined, null, 'nickname', ['nickname'], {}, many(65), { address: { locality: 'New York' } }, { roles: ['chair'] }, { '': 'x' }, { 'a b': 'x' }, { ['a'.repeat(129)]: 'x' }, JSON.parse('{"__proto__":"x"}')].map((claims) => ({ sub_id: ana, events: changed(claims) })),
      { sub_id: ana, events: revoked, jti: '' },
    ]
    for (const claims of wrong) {
      const answer = await take(post(await signed(claims)))
      expect([JSON.stringify(claims).slice(0, 200), answer.status]).toEqual([JSON.stringify(claims).slice(0, 200), 400])
      expect(((await answer.json()) as { err: string }).err).toBe('invalid_request')
    }
    // JSON has numbers that are none, once they are read.
    const endless = JSON.stringify({ iss: ID, aud: MEMBERS, jti: 'one', iat: Math.floor(now), sub_id: ana, events: changed({ score: 'ENDLESS' }) }).replace('"ENDLESS"', '1e999')
    const compact = await new CompactSign(new TextEncoder().encode(endless)).setProtectedHeader({ alg: 'ES256', kid: 'one', typ: EVENT_TYPE }).sign(await importJWK(byId.key, 'ES256'))
    expect(((await (await take(post(compact))).json()) as { description: string }).description).toContain('`claims`')
    expect((await take(post(await signed({ sub_id: ana, events: revoked, padding: 'a'.repeat(16 * 1024) })))).status).toBe(400)
    expect(did).toEqual([])
    expect((await take(post(await signed({ sub_id: ana, events: changed(many(64)) })))).status).toBe(202)
    expect((await take(post(await signed(over(now + 30))))).status).toBe(202)
  })

  it('is signed only just now, by a clock that is no more than a minute ahead', async () => {
    const { did, take } = members()
    const now = Math.floor(Date.now() / 1000)
    const statuses = await Promise.all([-3600, -310, 90, 45, -280].map(async (off) => (await take(post(await signed({ iat: now + off, sub_id: ana, events: revoked })))).status))
    expect(statuses).toEqual([400, 400, 400, 202, 202])
    expect(did).toHaveLength(2)
  })

  it('goes by the kind it knows, where another is a name for the same; and does nothing for one it does not know', async () => {
    const { did, take } = members()
    const another = { 'https://schemas.openid.net/secevent/risc/event-type/sessions-revoked': {} }
    expect((await take(post(await signed({ sub_id: ana, events: another })))).status).toBe(202)
    expect(did).toEqual([])
    expect((await take(post(await signed({ sub_id: ana, events: { ...another, ...revoked } })))).status).toBe(202)
    expect(did).toEqual([['endSessions', { sub: 'ana', before: at }]])
  })

  it('is sent again until it is taken: signed anew, and the same', async () => {
    const { came, signalling } = members({ fails: true })
    // What it throws is for the service that takes it to answer 500 for: nothing was taken.
    await expect(sendEvent(signalling, signedOut)).rejects.toThrow('The database is down')
    await expect(sendEvent(signalling, signedOut)).rejects.toThrow()
    const [first, again] = came.map((event) => decodeJwt(event))
    expect({ ...again, iat: first.iat }).toEqual(first)
    expect(came[0]).not.toBe(came[1])

    // Nothing of what it says is in the error, whatever a service answers, and only 202 is a yes.
    const answering = (answer: Response) => sendEvent({ ...signalling, fetch: async () => answer }, renamed)
    await expect(answering(Response.json({ err: 'invalid_key', description: 'Ana' }, { status: 400 }))).rejects.toThrow(/^It answered 400: invalid_key$/)
    await expect(answering(Response.json({ err: 'No Ana here' }, { status: 400 }))).rejects.toThrow(/^It answered 400$/)
    await expect(answering(new Response('Ana', { status: 500 }))).rejects.toThrow(/^It answered 500$/)
    await expect(answering(new Response('<html>Ana</html>'))).rejects.toThrow(/^It answered 200$/)
  })

  it('is not sent where nobody would take it', async () => {
    const { came, signalling } = members()
    for (const event of [
      { ...oneOver, sid: undefined as unknown as string },
      { ...signedOut, sub: '' },
      { ...signedOut, at: new Date(Number.NaN) },
      { ...signedOut, at: new Date(Date.now() + 90_000) },
      { ...renamed, claims: {} },
      { ...renamed, claims: { address: { locality: 'New York' } as unknown as string } },
      { ...renamed, claims: { nickname: 'a'.repeat(16 * 1024) } },
    ] satisfies SecurityEvent[])
      await expect(sendEvent(signalling, event)).rejects.toThrow()
    expect(came).toEqual([])
  })
})

describe('keys that cannot be had', () => {
  const about = { sub_id: ana, events: { [SESSION_REVOKED]: { event_timestamp: 1 } } }
  const answered = async (keys: () => Promise<Response>, jwks = `${ID}/jwks`) => {
    const log = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    const ended: string[] = []
    const answer = await receiveEvent(sent(await event(about)), { audience: PROCEDURE, subjects: ID, among: [MEMBERS], revoke: async (sub) => void ended.push(sub), id: { jwks, endSessions: async () => undefined, endSignIn: async () => undefined, changeClaims: async () => undefined }, fetch: keys })
    const logged = log.mock.calls.map((said) => said.map((one) => (one instanceof Error ? `${one.message} ${String(one.cause)}` : String(one))).join(' '))
    log.mockRestore()
    expect(ended).toEqual([])
    return { status: answer.status, logged }
  }

  it('are nothing against an event: it is logged, without the event, and answered 503', async () => {
    const without = [async () => new Response(null, { status: 500 }), async () => new Response(null, { status: 404 }), async () => new Response(null, { status: 302, headers: { location: '/' } }), async () => new Response('<html>'), async () => Response.json({}), async () => Promise.reject(new TypeError('fetch failed'))]
    for (const keys of without) {
      const { status, logged } = await answered(keys)
      expect(status).toBe(503)
      expect(logged).toHaveLength(1)
      expect(logged[0]).toContain(`${MEMBERS}/auth/jwks`)
      expect(logged[0]).not.toMatch(/ana|eyJ/)
    }
  })

  it('are not one that is not among them, which is', async () => {
    for (const keys of [[], [{ ...mine.published, kid: 'two' }], [pair().published]]) expect(await answered(async () => Response.json({ keys }))).toEqual({ status: 400, logged: [] })
  })
})

// The page is what a service is written from, so what it says to do is run as it stands there.
describe('the service in the docs', () => {
  type Service = { [Name in 'isOver' | 'takeEvent' | 'beginSession']: (...given: never[]) => unknown }
  type Person = { endedBefore?: Date; endedSignIns: Set<string>; claims: Record<string, unknown>; told: Map<string, Date> }
  type SignIn = { sid?: string; asked?: string[]; supported?: string[]; nickname?: string; email_shown?: string }
  const KEPT = ['nickname', 'email_shown']
  let service: Service
  const byId = pair()

  beforeAll(async () => {
    const root = path.resolve(import.meta.dirname, '..')
    const page = readFileSync(path.join(root, 'docs/app/(lib)/reference/functions/page.mdx'), 'utf8')
    const [code] = [...page.matchAll(/^```ts\n([^]*?)^```$/gm)].map(([, block]) => block).filter((block) => block.includes('export const takeEvent'))
    const file = path.join(root, 'test/tmp/service-in-the-docs.ts')
    mkdirSync(path.dirname(file), { recursive: true })
    writeFileSync(file, code.replace("'@fairgarden/policy/signals'", "'../../src/signals.ts'"))
    service = (await import(file)) as Service
    vi.stubGlobal('fetch', async (url: string | URL) => (String(url) === `${ID}/jwks` ? Response.json({ keys: [byId.published] }) : new Response(null, { status: 404 })))
  })
  afterAll(() => vi.unstubAllGlobals())

  /** The whole second that things here happen in, and moments from it. */
  const T = Math.floor(Date.now() / 1000) - 100
  const after = (seconds: number) => new Date(T * 1000 + seconds * 1000)
  const wait = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

  /** Somebody, kept as a database keeps them: a change is there once it is committed, after a while, and `holding` has one wait for another. */
  const garden = () => {
    let kept: Person = { endedSignIns: new Set(), claims: {}, told: new Map() }
    let last: Promise<unknown> = Promise.resolve()
    const holding = <Result>(_: string, change: (person: Person) => Result): Promise<Result> => {
      const mine = last.then(async () => {
        const read = structuredClone(kept)
        await wait(2)
        const result = change(read)
        await wait(2)
        kept = read
        return result
      })
      last = mine.catch(() => undefined)
      return mine
    }
    const fetcher: typeof fetch = async (url, init) => service.takeEvent(...([new Request(url as string, init), holding] as never[])) as Promise<Response>
    const say = (at: Date, what: { kind: 'sessions-ended' } | { kind: 'sign-in-ended'; sid: string } | { kind: 'claims-changed'; claims: Record<string, string | null> }) =>
      sendEvent({ issuer: ID, key: byId.key, to: MEMBERS, fetch: fetcher }, { sub: 'ana', at, jti: String(at.getTime()), ...what })
    return {
      say,
      signIn: (iat: number, { sid = 'laptop', asked = KEPT, supported = KEPT, ...claims }: SignIn = {}) =>
        service.beginSession(...([{ sub: 'ana', sid, iat: T + iat, claims, asked, supported }, holding] as never[])) as Promise<boolean>,
      isSignedIn: (iat: number, sid = 'laptop') => !service.isOver(...([kept, { sid, iat: T + iat }] as never[])),
      shows: () => kept.claims,
    }
  }
  const shown = (email_shown: string | null) => ({ kind: 'claims-changed', claims: { email_shown } }) as const

  it('has a session stay over when an older ending comes after', async () => {
    const { say, signIn, isSignedIn } = garden()
    expect(await signIn(15)).toBe(true)
    await say(after(20), { kind: 'sessions-ended' })
    expect(isSignedIn(15)).toBe(false)
    await say(after(10), { kind: 'sessions-ended' })
    expect(isSignedIn(15)).toBe(false)
    // Whoever signs in after goes on, whichever of the two is sent again.
    expect(await signIn(21)).toBe(true)
    await say(after(20), { kind: 'sessions-ended' })
    expect(isSignedIn(21)).toBe(true)
  })

  it('goes by the later of two events that come at once, whichever is first', async () => {
    for (const turned of [false, true]) {
      const { say, shows } = garden()
      const both = [() => say(after(20.001), shown('ana@example.org')), () => say(after(20.002), shown(null))]
      await Promise.all((turned ? both.reverse() : both).map((one) => one()))
      expect(shows()).toEqual({ email_shown: null })
    }
  })

  it('takes nothing from an ID token that is older than an event, whichever comes first', async () => {
    // What was read for the token was taken back before it was signed. It is dated from before it was read.
    for (const turned of [false, true]) {
      const { say, signIn, shows } = garden()
      const both = [() => say(after(20.5), shown(null)), () => signIn(20, { nickname: 'Ana', email_shown: 'ana@example.org' })]
      for (const one of turned ? both.reverse() : both) await one()
      expect(shows()).toEqual({ nickname: 'Ana', email_shown: null })
      // The next one knows better, and an older event does not.
      await signIn(30, { nickname: 'Annie', email_shown: 'annie@example.org' })
      await say(after(25), shown('ana@example.org'))
      expect(shows()).toEqual({ nickname: 'Annie', email_shown: 'annie@example.org' })
      // What it does not say is not shared.
      await signIn(40, { nickname: 'Annie' })
      expect(shows()).toEqual({ nickname: 'Annie', email_shown: null })
    }
  })

  it('has a sign-in empty nothing that it did not ask for', async () => {
    const { say, signIn, shows } = garden()
    await signIn(10, { nickname: 'Ana', email_shown: 'ana@example.org' })
    // Only what to show, and nothing of who they are: they take back their address, and are called what they were.
    await signIn(20, { asked: ['email_shown'] })
    expect(shows()).toEqual({ nickname: 'Ana', email_shown: null })
    // What was so just before that, and comes after it, is still news.
    await say(after(19.5), { kind: 'claims-changed', claims: { nickname: 'Annie' } })
    expect(shows()).toEqual({ nickname: 'Annie', email_shown: null })
  })

  it('has an id service that does not know a claim yet empty nothing', async () => {
    const { say, signIn, shows } = garden()
    await signIn(10, { nickname: 'Ana', email_shown: 'ana@example.org' })
    await signIn(20, { supported: ['nickname'], nickname: 'Annie' })
    expect(shows()).toEqual({ nickname: 'Annie', email_shown: 'ana@example.org' })
    await say(after(19.5), shown(null))
    expect(shows()).toEqual({ nickname: 'Annie', email_shown: null })
  })

  it('begins no session that is over already', async () => {
    const { say, signIn, isSignedIn, shows } = garden()
    await say(after(20), { kind: 'sign-in-ended', sid: 'laptop' })
    expect(await signIn(30, { nickname: 'Ana' })).toBe(false)
    expect(await signIn(30, { sid: 'phone' })).toBe(true)
    await say(after(40.2), { kind: 'sessions-ended' })
    expect(isSignedIn(30, 'phone')).toBe(false)
    expect(await signIn(39, { sid: 'phone', nickname: 'Ana' })).toBe(false)
    expect(shows()).toMatchObject({ nickname: null })
    // Nor one from later in the same second, since its token does not say so; and the next second it does.
    expect(await signIn(40, { sid: 'phone' })).toBe(false)
    expect(await signIn(41, { sid: 'phone' })).toBe(true)
  })
})
