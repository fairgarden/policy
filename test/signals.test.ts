import { generateKeyPairSync } from 'node:crypto'
import { createLocalJWKSet, importJWK, SignJWT, type JWK } from 'jose'
import { describe, expect, it } from 'vitest'
import { EVENT_CONTENT_TYPE, EVENT_TYPE, EVENTS_PATH, receiveEvent, revokeSessions, SESSION_REVOKED } from '../src/signals.ts'

const MEMBERS = 'https://club.example/members'
const PROCEDURE = 'https://club.example/procedures'
const ID = 'https://club.example/id'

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
