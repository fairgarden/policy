import { generateKeyPairSync } from 'node:crypto'
import { createLocalJWKSet, importJWK, SignJWT, type JWK } from 'jose'
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { rebuild } from '../src/build.ts'
import {
  announcePolicy,
  answerBundleRequest,
  askForPolicy,
  askingToken,
  atMost,
  DELIVERY_TOKEN_TYPE,
  DOCUMENTS_TOKEN_TYPE,
  deliveredPolicies,
  readBundleRequest,
  receivePolicy,
  takeDelivery,
  whoAsks,
  type DeliveredPolicy,
  type DeliveryStore,
  type Receiving,
} from '../src/delivery.ts'
import { createPolicy, readBundle } from '../src/index.ts'
import { buildBundle, hasOpa } from './helpers/bundles.ts'

const KEEPER = 'https://garden.example/procedures'
const SERVICE = 'https://garden.example/members'

const keyOf = (kid: string) => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  return { key: { ...(privateKey.export({ format: 'jwk' }) as JWK), kid, alg: 'ES256' }, published: { ...(publicKey.export({ format: 'jwk' }) as JWK), kid, alg: 'ES256' } }
}
const mine = keyOf('one')
const other = keyOf('one')

const RULE = `package handbook.garden.policies.quiet

import rego.v1

# METADATA
# title: Quiet hours
# entrypoint: true
# custom:
#   kind: permission
#   standard: "operations.fairgarden.org/policies/quiet"
decision := {"allow": count(reasons) == 0, "reasons": reasons, "missing": []}

reasons contains "It is late." if input.facts.late
`

/** What a service keeps, in memory. */
const inMemory = (): DeliveryStore & { rows: Map<string, DeliveredPolicy> } => {
  const rows = new Map<string, DeliveredPolicy>()
  const at = (tenant: string, base: string) => `${tenant} ${base}`
  return {
    rows,
    find: async (tenant, base) => rows.get(at(tenant, base)),
    peek: async (tenant, base) => rows.get(at(tenant, base)),
    last: async (tenant) => [...rows.values()].filter((row) => row.tenant === tenant).sort((a, b) => b.adoptedAt.getTime() - a.adoptedAt.getTime())[0],
    keep: async (delivered) => {
      const there = rows.get(at(delivered.tenant, delivered.base))
      if (!there || there.adoptedAt <= delivered.adoptedAt) rows.set(at(delivered.tenant, delivered.base), delivered)
    },
  }
}

describe.runIf(hasOpa)('delivering a policy', () => {
  let deployed: Uint8Array
  let base: string
  beforeAll(async () => {
    deployed = buildBundle(undefined, { revision: false })
    base = (await readBundle(deployed, { allowUnsigned: true })).revision
  }, 30_000)

  /** The keeper: what is in force there, and the services it can reach. */
  const inForce = { version: 1, adoptedAt: new Date('2026-12-01T00:00:00Z'), rules: [] as string[] }
  let store: ReturnType<typeof inMemory>
  let asked: string[]
  beforeEach(() => {
    Object.assign(inForce, { version: 1, adoptedAt: new Date('2026-12-01T00:00:00Z'), rules: [] })
    store = inMemory()
    asked = []
  })

  const bundles = async (request: Request): Promise<Response> => {
    const wanted = await readBundleRequest(request, { issuer: KEEPER, keys: [mine.published] })
    if (!wanted) return Response.json({ message: 'No.' }, { status: 401 })
    const { version, adoptedAt, rules } = inForce
    const again = await rebuild({ from: wanted.from, change: (sources) => new Map([...sources, ...rules.map((text, at): [string, string] => [`policies/added/${at}.rego`, text])]) })
    try {
      const changed = again.revision !== again.from
      const [minified, whole] = changed ? await Promise.all([again.minified(wanted.only), again.whole()]) : [null, null]
      return answerBundleRequest({ base: again.from, version, adoptedAt, revision: again.revision, minified, whole })
    } catch (error) {
      return Response.json({ message: (error as Error).message }, { status: 500 })
    } finally {
      again.close()
    }
  }

  const network = (receiving: Partial<Receiving> = {}): typeof fetch =>
    (async (input: string | URL | Request, init?: RequestInit) => {
      const request = new Request(input as string, { ...init, ...(init?.body ? { duplex: 'half' } : {}) } as RequestInit)
      asked.push(new URL(request.url).pathname)
      if (request.url === `${SERVICE}/api/v1alpha1/policydeliveries`) return receivePolicy(request, settings(receiving))
      if (request.url === `${KEEPER}/api/v1alpha1/policybundles`) return bundles(request)
      if (request.url === `${KEEPER}/api/v1alpha1/policydeliveries`) return new Response(null, { status: 202 })
      throw new Error(`Nobody is at ${request.url}`)
    }) as typeof fetch

  const settings = (more: Partial<Receiving> = {}): Receiving => ({
    tenant: 'garden.example',
    issuer: KEEPER,
    audience: SERVICE,
    only: ['org/fairgarden/operations/policies'],
    store,
    deployed: () => deployed,
    keys: createLocalJWKSet({ keys: [mine.published] }),
    fetch: network(more),
    ...more,
  })

  const announce = (more: Partial<Receiving> = {}, key = mine.key) => announcePolicy({ issuer: KEEPER, key, to: SERVICE, version: inForce.version, adoptedAt: inForce.adoptedAt, fetch: network(more) })

  it('is told of a version, fetches it, keeps it, and only then says so; and answers from it by itself', async () => {
    Object.assign(inForce, { version: 2, rules: [RULE] })
    const said = await announce()
    expect(said).toMatchObject({ accepted: true, version: 2, deployed: base })
    expect(said.revision).not.toBe(base)
    expect(asked).toEqual(['/members/api/v1alpha1/policydeliveries', '/procedures/api/v1alpha1/policybundles'])

    const offline = vi.fn(async () => Promise.reject(new Error('offline'))) as unknown as typeof fetch
    const source = await deliveredPolicies({ store, deployed: () => deployed, fetch: offline }).sourceFor(settings())
    const policy = createPolicy<{ decision: { input: unknown; result: { allow: boolean } } }>({
      package: 'org/fairgarden/operations/policies/quiet',
      source,
      builtIn: { decision: () => ({ allow: true }) },
      fetch: offline,
    })
    expect(await policy.decide('decision', { facts: { late: true } })).toMatchObject({ allow: false, reasons: ['It is late.'] })
    // The whole of it is there to show, whichever part the service asks.
    expect((await policy.disclose())?.packages.map(({ name }) => name)).toContain('handbook.garden.policies.quiet')
  }, 30_000)

  it('asks for what is in force where nothing came for this deployment yet, and not where something has', async () => {
    await deliveredPolicies({ store, deployed: () => deployed, fetch: network() }).look(settings())
    expect(asked).toEqual(['/procedures/api/v1alpha1/policydeliveries'])
    await announce()
    asked.length = 0
    await deliveredPolicies({ store, deployed: () => deployed, fetch: network() }).look(settings())
    expect(asked).toEqual([])
    // Nor where nobody was named to ask, or the policy it runs is not the one it was deployed with.
    const elsewhere = inMemory()
    await deliveredPolicies({ store: elsewhere, deployed: () => deployed, fetch: network() }).look(settings({ issuer: undefined }))
    await deliveredPolicies({ store: elsewhere, deployed: () => undefined, fetch: network() }).look(settings())
    expect(asked).toEqual([])
  }, 30_000)

  it('knows who asks it for something by the keys they publish, and takes no other token of theirs for it', async () => {
    const asking = async (token: string) => new Request(KEEPER, { headers: { authorization: `Bearer ${token}` } })
    const from = { audience: KEEPER, among: [SERVICE], keys: createLocalJWKSet({ keys: [mine.published] }) }
    const token = await askingToken({ issuer: SERVICE, key: mine.key, audience: KEEPER })
    expect(await whoAsks(await asking(token), from)).toBe(SERVICE)
    expect(await whoAsks(await asking(token), { ...from, among: [] })).toBeUndefined()
    expect(await whoAsks(await asking(token), { ...from, audience: SERVICE })).toBeUndefined()
    expect(await whoAsks(await asking(await askingToken({ issuer: SERVICE, key: other.key, audience: KEEPER })), from)).toBeUndefined()
    expect(await whoAsks(new Request(KEEPER), from)).toBeUndefined()
  })

  it('stops taking a key a minute after it is no longer published', async () => {
    let keys = [mine.published]
    const fetcher = (async () => Response.json({ keys })) as unknown as typeof fetch
    const asking = async () => whoAsks(new Request(KEEPER, { headers: { authorization: `Bearer ${await askingToken({ issuer: SERVICE, key: mine.key, audience: KEEPER })}` } }), { audience: KEEPER, among: [SERVICE], fetch: fetcher })
    vi.useFakeTimers({ toFake: ['Date'] })
    try {
      expect(await asking()).toBe(SERVICE)
      keys = []
      vi.setSystemTime(Date.now() + 61_000)
      expect(await asking()).toBeUndefined()
    } finally {
      vi.useRealTimers()
    }
  })

  it('is told again of what it has, and fetches nothing', async () => {
    Object.assign(inForce, { version: 2, rules: [RULE] })
    await announce()
    asked = []
    expect(await announce()).toMatchObject({ accepted: true, version: 2 })
    expect(asked).toEqual(['/members/api/v1alpha1/policydeliveries'])
  }, 30_000)

  it('keeps that nothing was added, and then runs what it was deployed with', async () => {
    Object.assign(inForce, { version: 2, rules: [RULE] })
    await announce()
    Object.assign(inForce, { version: 3, adoptedAt: new Date('2026-12-02T00:00:00Z'), rules: [] })
    expect(await announce()).toMatchObject({ accepted: true, version: 3, revision: base })
    expect([...store.rows.values()]).toMatchObject([{ version: 3, minified: null, whole: null }])
    expect(await deliveredPolicies({ store, deployed: () => deployed, fetch: network() }).sourceFor(settings())).toBeUndefined()
  }, 30_000)

  it('keeps what it had where the new one does not compile, and says why', async () => {
    Object.assign(inForce, { version: 2, rules: [RULE] })
    await announce()
    Object.assign(inForce, { version: 3, adoptedAt: new Date('2026-12-02T00:00:00Z'), rules: ['package handbook.garden.broken\n\nimport rego.v1\n\nx := nowhere\n'] })
    const said = vi.spyOn(console, 'error').mockImplementation(() => {})
    await expect(announce()).rejects.toThrow(/502.*nowhere/s)
    said.mockRestore()
    expect([...store.rows.values()]).toMatchObject([{ version: 2 }])
  }, 30_000)

  it('goes by what it was last given after it is deployed again, until it has its own', async () => {
    Object.assign(inForce, { version: 2, rules: [RULE] })
    await announce()
    const [{ minified }] = [...store.rows.values()]
    const next = buildBundle(undefined, { revision: 'next' })
    const policies = deliveredPolicies({ store, deployed: () => next, fetch: network() })
    // The documents are still in force, and what it is deployed with now says nothing of them.
    expect(await policies.sourceFor(settings())).toMatchObject({ engine: 'bundle', source: minified })
    // And has asked whether there is one of its own.
    await vi.waitFor(() => expect(asked.at(-1)).toBe('/procedures/api/v1alpha1/policydeliveries'))
    await announce({ deployed: () => next })
    expect(store.rows.size).toBe(2)
    const its = [...store.rows.values()].find((row) => row.base !== base)
    expect(await deliveredPolicies({ store, deployed: () => next, fetch: network() }).sourceFor(settings())).toMatchObject({ source: its?.minified })
    // Not for another site, nor where no keeper is left to wait for.
    const elsewhere = deliveredPolicies({ store, deployed: () => buildBundle(undefined, { revision: 'third' }), fetch: network() })
    expect(await elsewhere.sourceFor(settings({ tenant: 'other.example' }))).toBeUndefined()
    expect(await elsewhere.sourceFor(settings({ issuer: undefined }))).toBeUndefined()
  }, 30_000)

  it('takes nothing that the keeper did not sign, for this service, just now', async () => {
    Object.assign(inForce, { version: 2, rules: [RULE] })
    await expect(announce({}, other.key)).rejects.toThrow(/401/)
    await expect(announce({ audience: 'https://garden.example/id' })).rejects.toThrow(/401/)
    await expect(announce({ issuer: 'https://elsewhere.example/procedures' })).rejects.toThrow(/401/)
    await expect(announce({ issuer: undefined })).rejects.toThrow(/404/)

    const signed = async (claims: Record<string, unknown>, { typ = DELIVERY_TOKEN_TYPE, at = Math.floor(Date.now() / 1000) } = {}) =>
      new SignJWT(claims)
        .setProtectedHeader({ alg: 'ES256', kid: 'one', typ })
        .setIssuer(KEEPER)
        .setAudience(SERVICE)
        .setJti('it')
        .setIssuedAt(at)
        .setExpirationTime(at + 3600)
        .sign(await importJWK(mine.key, 'ES256'))
    const adoptedAt = inForce.adoptedAt.toISOString()
    const send = async (token: string, request: Record<string, unknown> = { uid: 'it', version: 2, adoptedAt }) =>
      (await network()(`${SERVICE}/api/v1alpha1/policydeliveries`, { method: 'POST', headers: { authorization: `Bearer ${token}` }, body: JSON.stringify({ apiVersion: 'policy.fairgarden.org/v1alpha1', kind: 'PolicyDelivery', request }) })).status
    const claims = { version: 2, adoptedAt }
    expect(await send(await signed(claims, { typ: 'JWT' }))).toBe(401)
    expect(await send(await signed(claims, { at: Math.floor(Date.now() / 1000) - 600 }))).toBe(401)
    expect(await send(await signed(claims), { uid: 'it', version: 9, adoptedAt })).toBe(403)
    expect(await send(await signed(claims), { uid: 'it', version: 2, adoptedAt: '2030-01-01T00:00:00.000Z' })).toBe(403)
    expect(store.rows.size).toBe(0)
    expect(await send(await signed(claims))).toBe(200)
  }, 30_000)

  it('gives the policy to nobody without the token it sent', async () => {
    for (const headers of [{}, { authorization: 'Bearer nothing' }]) {
      const form = new FormData()
      form.set('deployed', new Blob([deployed as Uint8Array<ArrayBuffer>]))
      form.set('only', 'fairgarden/id')
      expect((await network()(`${KEEPER}/api/v1alpha1/policybundles`, { method: 'POST', headers: headers as Record<string, string>, body: form })).status).toBe(401)
    }
  })

  it('tells another organization’s service with a token that is good for that alone, and never for the policy', async () => {
    let told: string | undefined
    const taking = (typ?: typeof DOCUMENTS_TOKEN_TYPE) =>
      announcePolicy({
        ...{ issuer: KEEPER, key: mine.key, to: SERVICE, version: 1, adoptedAt: inForce.adoptedAt, typ: DOCUMENTS_TOKEN_TYPE },
        fetch: (async (input: string, init?: RequestInit) =>
          takeDelivery(new Request(input, init), { issuer: KEEPER, audience: SERVICE, keys: createLocalJWKSet({ keys: [mine.published] }), ...(typ ? { typ } : {}) }, async ({ token }) => {
            told = token
            return { accepted: true }
          })) as unknown as typeof fetch,
      })
    expect(await taking(DOCUMENTS_TOKEN_TYPE)).toMatchObject({ accepted: true })
    // One that runs the policy takes no such token for a delivery of it.
    await expect(taking()).rejects.toThrow(/401/)

    const form = new FormData()
    form.set('deployed', new Blob([deployed as Uint8Array<ArrayBuffer>]))
    form.set('only', 'fairgarden/id')
    expect(await readBundleRequest(new Request(`${KEEPER}/api/v1alpha1/policybundles`, { method: 'POST', headers: { authorization: `Bearer ${told}` }, body: form }), { issuer: KEEPER, keys: [mine.published] })).toBeUndefined()
  })

  it('reads no more of what it is sent than there should be, whatever that says of its size', async () => {
    const endless = () => {
      let sent = 0
      const body = new ReadableStream<Uint8Array>({
        pull: (controller) => {
          sent += 1
          controller.enqueue(new Uint8Array(1024))
        },
      })
      return { read: () => sent, response: new Response(body) }
    }
    const { read, response } = endless()
    await expect(atMost(response, 10 * 1024).arrayBuffer()).rejects.toThrow('larger than the 10 KB it can be')
    expect(read()).toBeLessThan(20)
    expect(await atMost(new Response('{"a":1}', { status: 201 }), 10).json()).toEqual({ a: 1 })
    expect(atMost(new Response(null, { status: 204 }), 10).status).toBe(204)
    // A service that answers a delivery with no end to it has not answered.
    await expect(announcePolicy({ issuer: KEEPER, key: mine.key, to: SERVICE, version: 1, adoptedAt: inForce.adoptedAt, fetch: (async () => endless().response) as unknown as typeof fetch })).rejects.toThrow('did not answer')
  })

  it('keeps nothing it could not run, or that is not what it was said to be', async () => {
    const said = vi.spyOn(console, 'error').mockImplementation(() => {})
    const answering = (answer: Partial<DeliveredPolicy>) => {
      const real = network()
      const fake = (async (input: string, init?: RequestInit) =>
        input.endsWith('/policybundles') ? answerBundleRequest({ base, version: 2, adoptedAt: inForce.adoptedAt, revision: `${base}x`, minified: deployed, whole: deployed, ...answer }) : real(input, init)) as unknown as typeof fetch
      return announce({ fetch: fake })
    }
    await expect(answering({})).rejects.toThrow(/not the revision/)
    await expect(answering({ minified: new Uint8Array([1, 2, 3]) })).rejects.toThrow(/502/)
    await expect(answering({ whole: null })).rejects.toThrow(/in part/)
    await expect(answering({ base: 'another' })).rejects.toThrow(/built on another/)
    expect(store.rows.size).toBe(0)
    said.mockRestore()
  }, 30_000)

  it('declines where it was deployed with no policy to add to', async () => {
    expect(await announce({ deployed: () => undefined })).toMatchObject({ accepted: false })
  })

  it('asks whether there is anything newer without being told what', async () => {
    await expect(askForPolicy({ issuer: KEEPER, audience: SERVICE, deployed: base, fetch: network() })).resolves.toBeUndefined()
  })
})
