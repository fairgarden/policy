import type { Manifest } from './bundle.ts'
import { isPagePath, isSourcePath } from './bundle.ts'

/**
 * A minified bundle keeps what answers, and nothing written for people to
 * read: not the Rego as it was written, nor what opa leaves of it, nor what
 * the METADATA says of each decision, nor the names of the WebAssembly's
 * functions. It gives the same answers, under the same revision; what its
 * rules say is read from the whole bundle.
 */
export interface Minified {
  /**
   * The packages whose decisions it has, as paths, where it has only some:
   * `org/fairgarden/membership/policies`. Asked for any other, a service is
   * refused, so that a decision left out is never taken for one the
   * organization has no rule for.
   */
  only?: string[]
}

/** The manifest's `metadata` key that says a bundle is minified; the build's own. */
export const MINIFIED_KEY = 'minified'

/** How a bundle is minified, as its manifest says; nothing, for a whole one. */
export const minifiedIn = (manifest: Manifest): Minified | undefined => {
  const said = manifest.metadata?.[MINIFIED_KEY]
  if (said === undefined) return undefined
  const only = (said as { only?: unknown } | null)?.only
  if (only === undefined) return {}
  // Said in some way this does not read: it is taken to have nothing, never everything.
  return { only: Array.isArray(only) && only.every((root) => typeof root === 'string') ? only : [] }
}

/** Whether a path is a root, or under it. */
export const isUnder = (path: string, root: string) => path === root || path.startsWith(`${root}/`)

/** The id of a WebAssembly section no engine needs: names, and what made it. */
const CUSTOM = 0
/** `\0asm` and the version. */
const HEADER = 8

/** A module without its custom sections. */
export const withoutNames = (wasm: Uint8Array): Uint8Array => {
  const kept = [wasm.subarray(0, HEADER)]
  for (let at = HEADER; at < wasm.length; ) {
    const start = at
    const id = wasm[at++]
    // The section's size, in LEB128: seven bits a byte, the lowest first.
    let size = 0
    for (let shift = 0; ; shift += 7) {
      const byte = wasm[at++]
      if (byte === undefined) throw new Error('The compiled policy is cut short.')
      size += (byte & 0x7f) * 2 ** shift
      if (byte < 0x80) break
    }
    at += size
    if (at > wasm.length) throw new Error('The compiled policy is cut short.')
    if (id !== CUSTOM) kept.push(wasm.subarray(start, at))
  }
  return Buffer.concat(kept)
}

/** A built bundle's files, minified; with only `only`'s decisions, where it was compiled with those alone. */
export const minify = (files: ReadonlyMap<string, Uint8Array>, only?: string[]): Map<string, Uint8Array> => {
  const kept = new Map<string, Uint8Array>()
  for (const [name, bytes] of files) {
    if (name.endsWith('.rego') || isSourcePath(name) || isPagePath(name)) continue
    if (name === '.manifest') {
      const manifest = JSON.parse(Buffer.from(bytes).toString('utf8')) as Manifest
      const said: Manifest = {
        ...manifest,
        ...(manifest.wasm ? { wasm: manifest.wasm.map(({ entrypoint, module }) => ({ entrypoint, module })) } : {}),
        metadata: { ...manifest.metadata, [MINIFIED_KEY]: only ? { only } : {} },
      }
      kept.set(name, Buffer.from(JSON.stringify(said)))
    } else {
      kept.set(name, name.endsWith('.wasm') ? withoutNames(bytes) : bytes)
    }
  }
  return kept
}
