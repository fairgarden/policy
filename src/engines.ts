import { readFile } from 'node:fs/promises'
import { loadPolicy } from '@open-policy-agent/opa-wasm'
import { atMost, TooLargeError } from './at-most.ts'
import { BUILTINS } from './builtins.ts'
import { readBundle, type Bundle } from './bundle.ts'
import { disclose, type Disclosure } from './disclose.ts'
import { isUnder, minifiedIn } from './minify.ts'
import type { PolicySource } from './types.ts'

export interface Engine {
  /** Which rules answer: the bundle's revision, or where they are asked. */
  revision: string
  evaluate(path: string, input: unknown): Promise<unknown>
  /** Whether the rules decide this, or leave it to the built-in rules. */
  decides(path: string): boolean
  /** The packages whose decisions it holds, as paths, where it holds only some: any other is asked elsewhere. */
  only?: readonly string[]
  /**
   * The whole bundle, as it was built, for anybody to read with an opa of
   * their own; and what it says, for the people it governs. Neither is read
   * until it is asked for. Absent when the rules are held elsewhere: by a
   * server, or in a whole bundle nobody said where to find.
   */
  whole?: () => Promise<Uint8Array>
  disclosure?: () => Promise<Disclosure>
}

/** WebAssembly's memory comes in pages of this many bytes. */
const PAGE = 65_536
/** What opa-wasm starts with by itself: enough for the rules' own working, with next to nothing to say. */
const WORKING = 5

/**
 * The memory a policy starts with. Everything it has to say is in the
 * WebAssembly, and is written to memory before the first answer; so it takes
 * at most as many pages as that has, beside those it works in. opa states a
 * least of its own there, which can come out a page too few.
 */
const memoryFor = (wasm: Uint8Array) => ({ initial: WORKING + Math.ceil(wasm.byteLength / PAGE) })

/** A bundle's rules, ready to be asked. */
export const openPolicy = async ({ wasm, data }: Pick<Bundle, 'wasm' | 'data'>) => {
  const policy = await loadPolicy(wasm, memoryFor(wasm), BUILTINS)
  policy.setData(data as object)
  return policy
}

/** Far more than any policy, gzipped. */
const MAX_DOWNLOAD = 16 * 1024 * 1024

const download = async (url: string, fetcher: typeof fetch): Promise<Uint8Array> => {
  // A policy server that never answers must not hold every decision with it.
  const response = await fetcher(url, { signal: AbortSignal.timeout(10_000) })
  if (!response.ok) throw new Error(`The policy at ${new URL(url).host} answered ${response.status}`)
  try {
    return new Uint8Array(await atMost(response, MAX_DOWNLOAD).arrayBuffer())
  } catch (error) {
    if (error instanceof TooLargeError) throw new Error(`The policy at ${new URL(url).host} is larger than any policy should be.`, { cause: error })
    throw error
  }
}

/** A bundle's bytes, from a URL or a path. */
const bytesAt = (at: string, fetcher: typeof fetch): Promise<Uint8Array> => (/^https?:\/\//.test(at) ? download(at, fetcher) : readFile(at))

/** `read`, once: whoever asks while it is read, or after, has the same; where it failed, the next to ask tries again. */
const once = <T>(read: () => Promise<T>): (() => Promise<T>) => {
  let reading: Promise<T> | undefined
  return () =>
    (reading ??= read().catch((error: unknown) => {
      reading = undefined
      throw error
    }))
}

const bundle = async (source: Extract<PolicySource, { engine: 'bundle' }>, fetcher: typeof fetch): Promise<Engine> => {
  const archive = typeof source.source === 'string' ? await bytesAt(source.source, fetcher) : source.source
  const read = await readBundle(archive, source)
  const policy = await openPolicy(read)
  const { revision } = read
  const minified = minifiedIn(read.manifest)
  const { whole: elsewhere } = source
  // What is shown is what is run: signed by the same key, and the same revision.
  const wholeOf = async () => {
    const bytes = typeof elsewhere === 'string' ? await bytesAt(elsewhere, fetcher) : await elsewhere!()
    const found = await readBundle(bytes, source)
    if (minifiedIn(found.manifest)) throw new Error('The bundle said to be the whole policy is minified: there is nothing in it to show.')
    if (found.revision !== revision) throw new Error(`The whole policy is revision ${found.revision}, and this service runs ${revision}.`)
    return { bytes, found }
  }
  const shown = !minified
    ? { whole: async () => archive, disclosure: once(async () => disclose(await readBundle(archive, source))) }
    : elsewhere
      ? { whole: async () => (await wholeOf()).bytes, disclosure: once(async () => disclose((await wholeOf()).found)) }
      : {}
  return {
    revision,
    ...(minified?.only ? { only: minified.only } : {}),
    ...shown,
    decides: (path) => path in policy.entrypoints,
    async evaluate(path, input) {
      const [first] = policy.evaluate(input, path) as Array<{ result?: unknown }>
      return first?.result
    },
  }
}

const server = (url: string, timeoutMs: number, fetcher: typeof fetch): Engine => {
  const base = url.replace(/\/+$/, '')
  const ask = async (path: string, input: unknown) => {
    const response = await fetcher(`${base}/v1/data/${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ input }),
      signal: AbortSignal.timeout(timeoutMs),
    })
    if (!response.ok) throw new Error(`OPA answered ${response.status}`)
    return ((await response.json()) as { result?: unknown }).result
  }
  return {
    revision: `server ${base}`,
    // The server holds the rules; asking is the only way to know.
    decides: () => true,
    /**
     * A server answers nothing to what no rule says, and to anything until its
     * bundles are there. Only the first is an answer: nobody is let in because
     * a server has just started. So what it says nothing to is asked again,
     * once it has said that they are.
     */
    async evaluate(path, input) {
      const result = await ask(path, input)
      if (result !== undefined) return result
      const health = await fetcher(`${base}/health?bundles`, { signal: AbortSignal.timeout(timeoutMs) })
      if (!health.ok) throw new Error('OPA has not loaded its policy yet')
      return ask(path, input)
    },
  }
}

/** Whether an engine can be asked this: it holds every decision, or this one's package is among those it holds. */
export const holds = ({ only }: Engine, path: string) => !only || only.some((root) => isUnder(path, root))

export const loadEngine = (source: PolicySource, timeoutMs: number, fetcher: typeof fetch) =>
  source.engine === 'bundle'
    ? bundle(source, fetcher)
    : Promise.resolve(server(source.url, timeoutMs, fetcher))
