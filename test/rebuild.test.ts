import { mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { rebuild, sourcesOf } from '../src/build.ts'
import { createPolicy, disclose, readBundle } from '../src/index.ts'
import { minify } from '../src/minify.ts'
import { tar, untar } from '../src/tar.ts'
import { buildBundle, hasOpa } from './helpers/bundles.ts'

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

const added = (sources: ReadonlyMap<string, string>) => new Map([...sources, ['policies/quiet/quiet.rego', RULE]])
const scratches = () => readdirSync(tmpdir()).length

describe.runIf(hasOpa)('building a policy again without its repository', () => {
  let whole: Uint8Array
  // A folder of its own to work in, to see what is left in it.
  const { TMPDIR } = process.env
  const temporary = mkdtempSync(path.join(tmpdir(), 'fg-policy-rebuild-'))
  afterAll(() => {
    if (TMPDIR === undefined) delete process.env.TMPDIR
    else process.env.TMPDIR = TMPDIR
    rmSync(temporary, { recursive: true, force: true })
  })
  beforeAll(() => {
    process.env.TMPDIR = temporary
    // Named as a distribution's build names it: its version, and a digest.
    whole = buildBundle(undefined, { revision: false })
  }, 30_000)

  it('is the same revision where nothing is different, from the whole bundle or only what it was built of', async () => {
    const { revision } = await readBundle(whole, { allowUnsigned: true })
    expect(revision).toMatch(/\+[0-9a-f]{12}$/)
    const small = await sourcesOf(whole)
    expect(small.byteLength).toBeLessThan(whole.byteLength / 2)
    for (const from of [whole, small]) {
      const again = await rebuild({ from, change: (sources) => sources })
      expect(again).toMatchObject({ from: revision, revision })
      again.close()
    }
  })

  it('knows a revision named by hand for the same one too', async () => {
    const named = buildBundle(undefined, { revision: 'by-hand' })
    const again = await rebuild({ from: named, change: (sources) => sources })
    expect(again.revision).toBe('by-hand')
    again.close()
    const other = await rebuild({ from: named, change: added })
    expect(other.revision).not.toBe('by-hand')
    other.close()
  })

  it('answers with a rule added since, under its standard, beside what was there', async () => {
    const before = scratches()
    const again = await rebuild({ from: await sourcesOf(whole), change: added })
    try {
      expect(again.revision).not.toBe(again.from)
      expect(again.revision.split('+')[0]).toBe(again.from.split('+')[0])
      const [all, some] = await Promise.all([again.whole(), again.minified(['org/fairgarden/operations/policies'])])
      // The whole one reads as a build's does, and builds again to the same.
      expect([...untar(all).keys()]).toContain('sources/policies/quiet/quiet.rego.txt')
      const twice = await rebuild({ from: all, change: (sources) => sources })
      expect(twice.revision).toBe(again.revision)
      twice.close()

      const policy = createPolicy<{ decision: { input: unknown; result: { allow: boolean; reasons: string[] } } }>({
        package: 'org/fairgarden/operations/policies/quiet',
        source: { engine: 'bundle', source: some, whole: () => all, allowUnsigned: true },
        builtIn: { decision: () => ({ allow: true, reasons: ['built in'] }) },
      })
      expect(await policy.decide('decision', { facts: { late: true } })).toMatchObject({ allow: false, reasons: ['It is late.'] })
      expect(await policy.decide('decision', { facts: { late: false } })).toMatchObject({ allow: true })
      expect((await policy.disclose())?.revision).toBe(again.revision)
    } finally {
      again.close()
    }
    expect(scratches()).toBe(before)
  }, 30_000)

  it('is another revision where only the words a rule is read from are different, and has them', async () => {
    const page = 'policies/quiet/page.md'
    const rule = RULE.replace('package', '# METADATA\n# related_resources:\n#   - ref: "file://./page.md"\npackage')
    const first = await rebuild({ from: whole, change: (sources) => new Map([...sources, ['policies/quiet/quiet.rego', rule], [page, '# Quiet\n\nAfter ten.\n']]) })
    const from = await first.whole()
    first.close()
    const again = await rebuild({ from: await sourcesOf(from), change: (sources) => new Map([...sources, [page, `${sources.get(page)}\nOr eleven, in June.\n`]]) })
    try {
      expect(again.revision).not.toBe(again.from)
      const shown = disclose(await readBundle(await again.whole(), { allowUnsigned: true })).packages.find(({ name }) => name === 'handbook.garden.policies.quiet')
      expect(shown?.page).toEqual({ path: page, text: '# Quiet\n\nAfter ten.\n\nOr eleven, in June.\n' })
      expect([...untar(await again.minified()).keys()].filter((file) => file.endsWith('.md'))).toEqual([])
    } finally {
      again.close()
    }
  }, 30_000)

  it('takes another layer before the organization’s own, and says that it has it', async () => {
    const again = await rebuild({
      from: whole,
      change: (sources, layers) => ({
        sources: new Map([...sources, ['parents/trust/trust.rego', 'package handbook.trust\n\nimport rego.v1\n\n# METADATA\n# entrypoint: true\ndecision := {"allow": true}\n']]),
        layers: [...layers.slice(0, -1), { path: 'parents/trust', role: 'parent' }, layers.at(-1)!],
      }),
    })
    const { manifest, files } = await readBundle(await again.whole(), { allowUnsigned: true })
    expect((manifest.metadata?.layers as { path: string }[]).map(({ path: at }) => at).slice(-2)).toEqual(['parents/trust', 'policies'])
    expect([...files.keys()].some((file) => file.endsWith('parents/trust/trust.rego'))).toBe(true)
    again.close()
    await expect(rebuild({ from: whole, change: (sources, layers) => ({ sources, layers: [...layers, { path: 'parents/trust', role: 'parent' }] }) })).rejects.toThrow('organization')
  })

  it('has no answer, and is no error, where nobody decides anything a service asks', async () => {
    const again = await rebuild({ from: whole, change: added })
    const some = await readBundle(await again.minified(['org/fairgarden/meetings/policies']), { allowUnsigned: true })
    expect(some.manifest.metadata).toMatchObject({ minified: { only: ['org/fairgarden/meetings/policies'] } })
    again.close()
  })

  it('says what opa says of Rego that does not compile, and leaves nothing behind', async () => {
    const before = scratches()
    const again = await rebuild({ from: whole, change: (sources) => new Map([...sources, ['policies/broken.rego', 'package handbook.garden.broken\n\nimport rego.v1\n\nx := nowhere\n']]) })
    await expect(again.whole()).rejects.toThrow(/nowhere/)
    again.close()
    expect(scratches()).toBe(before)
  })

  it('writes nowhere but in a layer', async () => {
    for (const file of ['elsewhere/x.rego', 'policies/../../x.rego', 'policies//x.rego', 'policies/x.sh']) {
      await expect(rebuild({ from: whole, change: (sources) => new Map([...sources, [file, 'package x\n']]) })).rejects.toThrow()
    }
  })

  it('refuses a minified bundle, and one that does not say what it was built of', async () => {
    await expect(rebuild({ from: tar(minify(untar(whole))), change: (sources) => sources })).rejects.toThrow(/minified/)
    const files = untar(whole)
    const manifest = JSON.parse(files.get('.manifest')!.toString('utf8'))
    for (const layers of [undefined, [], [{ path: '../..', role: 'organization' }], [{ path: '/etc', role: 'organization' }]]) {
      files.set('.manifest', Buffer.from(JSON.stringify({ ...manifest, metadata: { ...manifest.metadata, layers } })))
      await expect(rebuild({ from: tar(files), change: (sources) => sources })).rejects.toThrow(/layers/)
    }
  })
})
