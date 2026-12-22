import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { buildBundle } from '../src/build.ts'
import { loadEngine } from '../src/engines.ts'
import { hasOpa } from './helpers/bundles.ts'

/** An organization whose rules say this many KB of words, and answer with how many there are. */
const wordy = async (kilobytes: number) => {
  const dir = mkdtempSync(path.join(tmpdir(), 'fg-policy-size-'))
  mkdirSync(path.join(dir, 'policies'))
  const lines = Array.from({ length: kilobytes }, (_, index) => `\t"${String(index).padStart(6, '0')}${'x'.repeat(1018)}",`)
  writeFileSync(path.join(dir, 'policies/wordy.rego'), `package wordy\n\nimport rego.v1\n\nwords := [\n${lines.join('\n')}\n]\n\n# METADATA\n# entrypoint: true\ndecision := {"words": count(words)}\n`)
  const out = path.join(dir, 'policies.tar.gz')
  await buildBundle({ layers: [{ role: 'organization', path: 'policies', dir: path.join(dir, 'policies') }], out, revision: 'test' })
  return new Uint8Array(readFileSync(out))
}

describe.skipIf(!hasOpa)('a bundle of any size', () => {
  // About where the memory opa-wasm starts with by itself ends, a little past it, and what a land trust and its gardens have.
  it.each([1, 40, 120, 200, 260, 330, 1000, 2500])('loads, and answers: %i KB of words', async (kilobytes) => {
    const engine = await loadEngine({ engine: 'bundle', source: await wordy(kilobytes), allowUnsigned: true }, 1000, fetch)
    expect(await engine.evaluate('wordy/decision', {})).toEqual({ words: kilobytes })
    // And again: a second answer has the same room as the first.
    expect(await engine.evaluate('wordy/decision', {})).toEqual({ words: kilobytes })
  }, 30_000)
})
