import { createRemoteJWKSet, customFetch, decodeJwt, jwtVerify, type JWTPayload, type JWTVerifyGetKey } from 'jose'
import { atMost } from './at-most.ts'

/**
 * What one service proves to another who it is with: a token it signs with
 * the keys it signs in to the id service with, which it publishes already.
 */

/** Where each publishes them, under its own URL. */
export const KEYS_PATH = '/auth/jwks'
/** How long a token is good for: long enough to compile a policy while a service waits. */
export const TOKEN_AGE = '5m'
/** How long a key that is no longer published can still be taken for one that is. */
const KEYS_KEPT_MS = 60_000
/** Far more than anybody's keys. */
const MOST_KEYS = 64 * 1024

export const bearerOf = (request: Request) => /^Bearer (\S+)$/i.exec(request.headers.get('authorization') ?? '')?.[1]

/** What a token says, where it is one of this type that `issuer` signed for `audience`, in the last few minutes. */
export const verifyToken = async (token: string | undefined, keys: JWTVerifyGetKey, { issuer, audience, typ }: { issuer: string; audience?: string; typ: string }): Promise<JWTPayload | undefined> => {
  if (!token) return undefined
  try {
    const { payload } = await jwtVerify(token, keys, { issuer, ...(audience ? { audience } : {}), typ, maxTokenAge: TOKEN_AGE, requiredClaims: ['jti', 'exp', 'aud'] })
    return payload
  } catch {
    return undefined
  }
}

const published = new WeakMap<typeof fetch, Map<string, JWTVerifyGetKey>>()
/** The keys published at a URL, read again every minute: one that leaked is done away with, and is no use to anybody soon after. */
export const keysAt = (url: string, fetcher: typeof fetch = fetch): JWTVerifyGetKey => {
  const known = published.get(fetcher) ?? new Map<string, JWTVerifyGetKey>()
  published.set(fetcher, known)
  let keys = known.get(url)
  if (!keys) {
    if (known.size > 200) known.clear()
    keys = createRemoteJWKSet(new URL(url), { cacheMaxAge: KEYS_KEPT_MS, [customFetch]: async (asked, init) => atMost(await fetcher(asked, init), MOST_KEYS) })
    known.set(url, keys)
  }
  return keys
}
/** Those a service signs in to the id service with. */
export const publishedBy = (issuer: string, fetcher?: typeof fetch): JWTVerifyGetKey => keysAt(`${issuer}${KEYS_PATH}`, fetcher)

/** Who a request says it is from, before that is known: to know which of several to check it against. */
export const claimedIssuer = (request: Request): string | undefined => {
  try {
    return decodeJwt(bearerOf(request) ?? '').iss
  } catch {
    return undefined
  }
}
