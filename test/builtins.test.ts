import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { loadPolicy } from '@open-policy-agent/opa-wasm'
import { describe, expect, it } from 'vitest'
import { BUILTINS } from '../src/builtins.ts'
import { untar } from '../src/tar.ts'
import { hasOpa } from './helpers/bundles.ts'

const opa = process.env.OPA ?? 'opa'

/** Three in the morning on July 1, 2025, in UTC: still June 30 in New York, and July 1 in Auckland. */
const NS = Date.UTC(2025, 6, 1, 3) * 1e6

const eval_ = (query: string): unknown => JSON.parse(execFileSync(opa, ['eval', '-f', 'raw', query], { encoding: 'utf8' }))

describe('the builtins opa’s WebAssembly leaves to whoever runs it', () => {
  it('give the date somewhere, as opa does', () => {
    expect(BUILTINS['time.date'](NS)).toEqual([2025, 7, 1])
    expect(BUILTINS['time.date']([NS, 'America/New_York'])).toEqual([2025, 6, 30])
    expect(BUILTINS['time.date']([NS, ''])).toEqual([2025, 7, 1])
    expect(() => BUILTINS['time.date']([NS, 'Nowhere/Special'])).toThrow()
    expect(Math.abs(BUILTINS['time.now_ns']() - Date.now() * 1e6)).toBeLessThan(60e9)
  })

  it.skipIf(!hasOpa)('are what opa itself answers', () => {
    for (const zone of ['America/New_York', 'Pacific/Auckland', 'UTC', '']) {
      expect(BUILTINS['time.date']([NS, zone])).toEqual(eval_(`time.date([${NS}, ${JSON.stringify(zone)}])`))
    }
  })

  it.skipIf(!hasOpa)('let a policy compiled to WebAssembly ask what day it is', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'fg-policy-builtins-'))
    writeFileSync(path.join(dir, 'clock.rego'), 'package clock\n\nimport rego.v1\n\ntoday := time.date([time.now_ns(), "Pacific/Auckland"])\n')
    execFileSync(opa, ['build', '-t', 'wasm', '-e', 'clock/today', '-o', 'bundle.tar.gz', 'clock.rego'], { cwd: dir, stdio: 'ignore' })
    const wasm = untar(readFileSync(path.join(dir, 'bundle.tar.gz'))).get('policy.wasm')!
    const policy = await loadPolicy(wasm, undefined, BUILTINS)
    const [{ result }] = policy.evaluate({}, 'clock/today') as Array<{ result: unknown }>
    expect(result).toEqual(BUILTINS['time.date']([Date.now() * 1e6, 'Pacific/Auckland']))
    // Without them, it cannot.
    const bare = await loadPolicy(wasm)
    expect(() => bare.evaluate({}, 'clock/today')).toThrow()
  })
})
