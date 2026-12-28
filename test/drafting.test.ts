import { generateKeyPairSync } from 'node:crypto'
import { createLocalJWKSet, type JWK } from 'jose'
import { describe, expect, it } from 'vitest'
import { askingToken } from '../src/delivery.ts'
import { DRAFTING_VERSION, DRAFTS_PATH, DraftRefusedError, draftsOf, readDraftRequest, sendDraft, type DraftRequest } from '../src/drafting.ts'

const KEEPER = 'https://garden.example/procedures'
const SERVICE = 'https://garden.example/members'
const APPLICATION = 'membership.fairgarden.org/policies/application'

const pair = () => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  return { key: { ...(privateKey.export({ format: 'jwk' }) as JWK), kid: 'one', alg: 'ES256' }, published: { ...(publicKey.export({ format: 'jwk' }) as JWK), kid: 'one', alg: 'ES256' } }
}
const mine = pair()
const another = pair()

describe('writing a draft for somebody', () => {
  /** The keeper: what it read of each request, and what it answers. */
  const keeper = (answer: (read: DraftRequest) => Response, changed: (request: Request) => Request = (request) => request) => {
    const read: (DraftRequest | undefined)[] = []
    const fetcher: typeof fetch = async (url, init) => {
      const request = changed(new Request(url as string, init))
      const said = await readDraftRequest(request, { audience: KEEPER, among: [SERVICE], keys: createLocalJWKSet({ keys: [mine.published] }) })
      read.push(said)
      return said ? answer(said) : Response.json({ kind: 'Status', reason: 'Unauthorized', message: 'Who asks?' }, { status: 401 })
    }
    return { read, drafting: { issuer: SERVICE, key: mine.key, to: KEEPER, user: 'ana', fetch: fetcher } }
  }
  const spec = { standard: APPLICATION, form: [{ heading: 'About you' }, { question: { asks: 'Why do you want to join?', answer: 'paragraph' as const, required: true } }], message: 'Ask why' }

  it('says for whom, of which policy, and what it is', async () => {
    const { read, drafting } = keeper(({ body }) => Response.json(body ?? { kind: 'PolicyDraftList', items: [], status: { granted: false } }))
    expect(await draftsOf(drafting, APPLICATION)).toMatchObject({ items: [], status: { granted: false } })
    expect(await sendDraft(drafting, { metadata: { resourceVersion: 'abc' }, spec })).toMatchObject({ spec })
    expect(read).toEqual([
      { service: SERVICE, user: 'ana', standard: APPLICATION },
      { service: SERVICE, user: 'ana', standard: APPLICATION, body: { apiVersion: DRAFTING_VERSION, kind: 'PolicyDraft', metadata: { resourceVersion: 'abc' }, spec } },
    ])
  })

  it('says why not, where the keeper does', async () => {
    const { drafting } = keeper(() => Response.json({ kind: 'Status', reason: 'NotGranted', message: 'They have not let this service.' }, { status: 403 }))
    await expect(sendDraft(drafting, { spec })).rejects.toMatchObject({ code: 403, reason: 'NotGranted', message: 'They have not let this service.' })
    await expect(sendDraft(drafting, { spec })).rejects.toBeInstanceOf(DraftRefusedError)
  })

  it('is nobody’s where it was changed on the way, or signed by somebody else', async () => {
    const swapped = keeper(() => Response.json({}), (request) => new Request(request.url, { method: 'POST', headers: request.headers, body: JSON.stringify({ kind: 'PolicyDraft' }) }))
    await expect(sendDraft(swapped.drafting, { spec })).rejects.toMatchObject({ code: 401 })
    const elsewhere = keeper(() => Response.json({}), (request) => new Request(`${KEEPER}${DRAFTS_PATH}?standard=membership.fairgarden.org/policies/joining`, { headers: request.headers }))
    await expect(draftsOf(elsewhere.drafting, APPLICATION)).rejects.toMatchObject({ code: 401 })
    const forged = keeper(() => Response.json({}))
    await expect(draftsOf({ ...forged.drafting, key: another.key }, APPLICATION)).rejects.toMatchObject({ code: 401 })
    await expect(draftsOf({ ...forged.drafting, issuer: 'https://elsewhere.example' }, APPLICATION)).rejects.toMatchObject({ code: 401 })
    // A token for asking for the policy says nothing of anybody.
    const token = await askingToken({ issuer: SERVICE, key: mine.key, audience: KEEPER })
    const request = new Request(`${KEEPER}${DRAFTS_PATH}?standard=${encodeURIComponent(APPLICATION)}`, { headers: { authorization: `Bearer ${token}` } })
    expect(await readDraftRequest(request, { audience: KEEPER, among: [SERVICE], keys: createLocalJWKSet({ keys: [mine.published] }) })).toBeUndefined()
  })
})
