import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { brotliDecompressSync, gunzipSync } from 'node:zlib'
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import { buildBundle, type BuiltPolicy } from '../src/build.ts'
import { createPolicy, disclose, PolicyUnavailableError, policySourceFromEnv, readBundle, type KeepRevision, type PolicySource } from '../src/index.ts'
import { loadEngine } from '../src/engines.ts'
import { minify, withoutNames } from '../src/minify.ts'
import { tar, tarBrotli, untar } from '../src/tar.ts'
import { hasOpa, keyPair } from './helpers/bundles.ts'

const MEMBERS = `# METADATA
# title: The members service
package fairgarden.members

import rego.v1

# METADATA
# title: Whether somebody may join
# entrypoint: true
admit := {"allow": count(unmet) == 0, "reasons": unmet}

unmet[requirement] := reason if {
	some requirement, reason in data.fairgarden.members.settings.requires
	not input[requirement]
}
`

/** A policy of an organization's, on \`standard\`: yes to whoever has \`fact\`. */
const answers = (id: string, standard: string, fact: string, more = '') => `package handbook.garden.policies["${id}"]

import rego.v1
${more}
# METADATA
# title: The garden's rule on ${id}
# description: Words only people read, about ${id}.
# entrypoint: true
# custom:
#   kind: permission
#   standard: "${standard}"
decision := {"allow": count(reasons) == 0, "reasons": reasons, "missing": []}

reasons contains "The garden asks for ${fact}." if not input.facts["${fact}"]
`

const garden = (files: Record<string, string> = {}) => {
  const dir = mkdtempSync(path.join(tmpdir(), 'fg-policy-split-'))
  const all = {
    'members/fairgarden/members/members.rego': MEMBERS,
    'members/fairgarden/members/settings/data.json': '{"requires":{"referral":"Ask a member."}}',
    'policies/.manifest': JSON.stringify({ roots: ['handbook/garden', 'fairgarden'], metadata: { organization: 'Example Garden' } }),
    'policies/dues.rego': answers('dues', 'membership.fairgarden.org/policies/dues', 'paid'),
    'policies/plots.rego': answers('plots', 'membership.fairgarden.org/policies/plots', 'on-the-list'),
    // Asks the garden's rule on dues itself: what a decision reaches comes with it, whatever namespace it is asked in.
    'policies/spending.rego': answers('spending', 'finances.fairgarden.org/policies/spending', 'approved', '\nreasons contains "Dues come first." if not data.handbook.garden.policies.dues.decision.allow\n'),
    ...files,
  }
  for (const [file, text] of Object.entries(all)) {
    mkdirSync(path.dirname(path.join(dir, file)), { recursive: true })
    writeFileSync(path.join(dir, file), text)
  }
  return dir
}

const build = (dir: string, options: Partial<Parameters<typeof buildBundle>[0]> = {}) =>
  buildBundle({
    layers: [
      { role: 'base', path: 'members', dir: path.join(dir, 'members') },
      { role: 'organization', path: 'policies', dir: path.join(dir, 'policies') },
    ],
    out: path.join(dir, 'out/policies.tar.gz'),
    revision: 'test',
    minify: true,
    split: true,
    ...options,
  })

const engineOf = (source: Uint8Array) => loadEngine({ engine: 'bundle', source, allowUnsigned: true }, 1000, fetch)

const QUESTIONS = [{}, { facts: { paid: true } }, { facts: { approved: true } }, { facts: { paid: true, approved: true, 'on-the-list': true } }, { referral: {} }]

describe.skipIf(!hasOpa)('a policy split by namespace', () => {
  let dir: string
  let built: BuiltPolicy
  beforeAll(async () => {
    dir = garden()
    built = await build(dir)
  }, 60_000)
  const part = (name: string) => built.parts!.find((candidate) => candidate.name === name)!

  it("has a bundle for each standard's namespace and each service's package, beside the whole one", () => {
    expect(readdirSync(path.join(dir, 'out')).sort()).toEqual(['policies.min.tar.br', 'policies.split', 'policies.tar.gz'])
    expect(readdirSync(path.join(dir, 'out/policies.split')).sort()).toEqual([
      'fairgarden.members.tar.br',
      'finances.fairgarden.org.tar.br',
      'membership.fairgarden.org.tar.br',
    ])
    expect(built.parts!.map(({ name, root }) => [name, root])).toEqual([
      ['fairgarden.members', 'fairgarden/members'],
      ['finances.fairgarden.org', 'org/fairgarden/finances/policies'],
      ['membership.fairgarden.org', 'org/fairgarden/membership/policies'],
    ])
    expect(part('membership.fairgarden.org').bundle.manifest.wasm!.map(({ entrypoint }) => entrypoint).sort()).toEqual([
      'org/fairgarden/membership/policies/dues/decision',
      'org/fairgarden/membership/policies/plots/decision',
    ])
  })

  it('answers as the whole one does, under the same revision, minified or split', async () => {
    const whole = await engineOf(built.archive)
    const minified = await engineOf(built.minified!.archive)
    let asked = 0
    for (const { archive, bundle } of [built.minified!, ...built.parts!]) {
      const engine = archive === built.minified!.archive ? minified : await engineOf(archive)
      expect(engine.revision).toBe(whole.revision)
      for (const { entrypoint } of bundle.manifest.wasm!) {
        for (const input of QUESTIONS) {
          expect(await engine.evaluate(entrypoint, input)).toEqual(await whole.evaluate(entrypoint, input))
          asked += 1
        }
      }
    }
    expect(asked).toBeGreaterThan(40)
    // Not only the same: what the garden's rules say, one of them through another.
    const finances = await engineOf(part('finances.fairgarden.org').archive)
    expect(await finances.evaluate('org/fairgarden/finances/policies/spending/decision', { facts: { approved: true } })).toMatchObject({ allow: false, reasons: ['Dues come first.'] })
  })

  it('leaves out what is only for people to read', async () => {
    for (const { archive, bundle } of [built.minified!, ...built.parts!]) {
      expect([...bundle.files.keys()].filter((name) => name.endsWith('.rego') || name.startsWith('sources/'))).toEqual([])
      expect([...bundle.files.values()].some((bytes) => Buffer.from(bytes).includes('Words only people read'))).toBe(false)
      expect(archive.byteLength).toBeLessThan(built.archive.byteLength)
      expect(bundle.wasm.byteLength).toBeLessThan(built.bundle.wasm.byteLength)
    }
    // Who it is by, and what it was built from, stay: a service says whose rules it runs.
    expect(disclose(built.minified!.bundle)).toMatchObject({ revision: 'test', organization: { organization: 'Example Garden' }, minified: {} })
    expect(disclose(part('finances.fairgarden.org').bundle).minified).toEqual({ only: ['org/fairgarden/finances/policies'] })
    expect(disclose(built.bundle).minified).toBeUndefined()
  })

  const ask = (archive: Uint8Array, pkg: string, onRevision?: () => void) =>
    createPolicy<{ decision: { input: unknown; result: { allow: boolean } }; other: { input: unknown; result: { allow: boolean } } }>({
      package: pkg,
      source: { engine: 'bundle', source: archive, allowUnsigned: true },
      builtIn: { decision: () => ({ allow: true }), other: () => ({ allow: true }) },
      onRevision,
    })

  it('refuses a decision it does not hold, rather than answer with the built-in rule', async () => {
    const pkg = 'org/fairgarden/finances/policies/spending'
    const entries: Array<{ labels: Record<string, string>; error?: string }> = []
    const policy = createPolicy<{ decision: { input: unknown; result: { allow: boolean } } }>({
      package: pkg,
      source: { engine: 'bundle', source: part('membership.fairgarden.org').archive, allowUnsigned: true },
      builtIn: { decision: () => ({ allow: true }) },
      loggers: [(entry) => void entries.push(entry)],
    })
    const refused = policy.decide('decision', { facts: {} })
    await expect(refused).rejects.toThrow(PolicyUnavailableError)
    await expect(refused).rejects.toMatchObject({ cause: { message: expect.stringContaining('holds only org/fairgarden/membership/policies') } })
    expect(entries[0]).toMatchObject({ labels: { engine: 'bundle', revision: 'test' }, error: expect.stringContaining('holds only') })
    // The whole policy, minified too, holds it.
    expect(await ask(built.minified!.archive, pkg).decide('decision', { facts: {} })).toMatchObject({ allow: false })
  })

  it('leaves to the built-in rule what the organization has no rule for, as the whole one does', async () => {
    const dues = ask(part('membership.fairgarden.org').archive, 'org/fairgarden/membership/policies/dues')
    expect(await dues.decide('decision', { facts: {} })).toMatchObject({ allow: false })
    expect(await dues.decide('other', {})).toEqual({ allow: true })
    expect(await ask(part('membership.fairgarden.org').archive, 'org/fairgarden/membership/policies/keys').decide('decision', {})).toEqual({ allow: true })
  })

  describe('beside the whole one', () => {
    const DUES = 'org/fairgarden/membership/policies/dues'
    const asked = (source: Partial<Extract<PolicySource, { engine: 'bundle' }>>, onRevision?: KeepRevision) =>
      createPolicy<{ decision: { input: unknown; result: { allow: boolean } } }>({
        package: DUES,
        source: { engine: 'bundle', source: built.minified!.archive, allowUnsigned: true, ...source },
        builtIn: { decision: () => ({ allow: true }) },
        onRevision,
      })
    const keeping = (kept: string[] = []) => {
      const record = vi.fn((disclosure: { revision: string }) => void kept.push(disclosure.revision))
      return { record, onRevision: Object.assign(record, { has: (revision: string) => kept.includes(revision) }) }
    }
    afterEach(() => vi.restoreAllMocks())

    it('decides by itself, and reads the whole one only for whoever asks to see it, once', async () => {
      const whole = vi.fn(() => built.archive)
      const policy = asked({ whole })
      expect(await policy.decide('decision', { facts: {} })).toMatchObject({ allow: false })
      expect(whole).not.toHaveBeenCalled()

      const [first, second] = await Promise.all([policy.disclose(), policy.disclose()])
      expect(whole).toHaveBeenCalledTimes(1)
      expect(second).toBe(first)
      expect(first).toEqual(await asked({ source: built.archive }).disclose())
      expect(JSON.stringify(first)).toContain('Words only people read, about dues.')
      // And the bundle itself, for an opa of their own: as it was built.
      expect(await policy.bundle()).toBe(built.archive)
      expect(await asked({ source: built.archive }).bundle()).toBe(built.archive)
    })

    it('keeps what a revision says the first time it runs, and reads nothing where it is kept', async () => {
      const whole = vi.fn(() => built.archive)
      const kept: string[] = []
      const first = keeping(kept)
      const policy = asked({ whole, source: part('membership.fairgarden.org').archive }, first.onRevision)
      await policy.decide('decision', {})
      await policy.decide('decision', {})
      expect(kept).toEqual(['test'])
      // All of it, though it runs one namespace: what its decisions are read beside.
      expect(first.record.mock.calls[0][0]).toMatchObject({ packages: expect.arrayContaining([expect.objectContaining({ name: 'handbook.garden.policies.spending' })]) })
      expect(whole).toHaveBeenCalledTimes(1)

      const next = keeping(kept)
      await asked({ whole }, next.onRevision).decide('decision', {})
      expect(next.record).not.toHaveBeenCalled()
      expect(whole).toHaveBeenCalledTimes(1)
    })

    it('shows nothing but the whole of what it runs, and goes on deciding', async () => {
      const other = await build(garden(), { revision: 'another' })
      await expect(asked({ whole: () => other.archive }).disclose()).rejects.toThrow('The whole policy is revision another, and this service runs test.')
      await expect(asked({ whole: () => other.archive }).bundle()).rejects.toThrow('revision another')
      await expect(asked({ whole: () => built.minified!.archive }).disclose()).rejects.toThrow('is minified')

      const error = vi.spyOn(console, 'error').mockImplementation(() => {})
      const { record, onRevision } = keeping()
      expect(await asked({ whole: () => other.archive }, onRevision).decide('decision', {})).toMatchObject({ allow: false })
      expect(record).not.toHaveBeenCalled()
      expect(error).toHaveBeenCalledWith(expect.stringContaining('could not keep revision test'), expect.anything())

      // Read again after it could not be: a policy server back up is asked again.
      const whole = vi.fn((): Uint8Array => built.archive).mockImplementationOnce(() => { throw new Error('down') })
      const policy = asked({ whole })
      await expect(policy.disclose()).rejects.toThrow('down')
      expect(await policy.disclose()).toMatchObject({ revision: 'test' })
    }, 60_000)

    it('is held to the same key', async () => {
      const [ours, theirs] = [keyPair(), keyPair()]
      const at = garden()
      const signed = await build(at, { signingKey: ours.privatePem })
      const forged = await build(at, { signingKey: theirs.privatePem })
      const source = { source: signed.minified!.archive, publicKey: ours.publicPem, allowUnsigned: false }
      expect(await asked({ ...source, whole: () => signed.archive }).disclose()).toMatchObject({ signature: { algorithm: 'ES256' } })
      await expect(asked({ ...source, whole: () => forged.archive }).disclose()).rejects.toThrow("not the organization's")
      await expect(asked({ ...source, whole: () => built.archive }).disclose()).rejects.toThrow('not signed')
    }, 60_000)

    it('has nothing to show or keep where nobody says where the whole one is', async () => {
      const { record, onRevision } = keeping()
      const policy = asked({}, onRevision)
      await policy.decide('decision', {})
      expect(await policy.disclose()).toBeUndefined()
      expect(await policy.bundle()).toBeUndefined()
      expect(record).not.toHaveBeenCalled()
    })

    it('is found in a deployment that has both, and by the settings', async () => {
      const saved = process.cwd()
      const project = mkdtempSync(path.join(tmpdir(), 'fg-policy-project-'))
      mkdirSync(path.join(project, '.policy'))
      writeFileSync(path.join(project, '.policy/policies.min.tar.br'), built.minified!.archive)
      try {
        process.chdir(project)
        const policy = asked(policySourceFromEnv({}) as Extract<PolicySource, { engine: 'bundle' }>)
        expect(await policy.decide('decision', { facts: {} })).toMatchObject({ allow: false })
        await expect(policy.disclose()).rejects.toThrow('There is no .policy/policies.tar.gz beside the minified policy')
        writeFileSync(path.join(project, '.policy/policies.tar.gz'), built.archive)
        expect(await policy.disclose()).toMatchObject({ revision: 'test' })
      } finally {
        process.chdir(saved)
      }

      const [minified, whole] = [path.join(dir, 'out/policies.min.tar.br'), path.join(dir, 'out/policies.tar.gz')]
      const source = policySourceFromEnv({ FG_POLICY_BUNDLE: minified, FG_POLICY_WHOLE_BUNDLE: whole, FG_POLICY_ALLOW_UNSIGNED: 'true' })
      expect(source).toEqual({ engine: 'bundle', source: minified, whole, allowUnsigned: true })
      expect(await asked(source as Extract<PolicySource, { engine: 'bundle' }>).disclose()).toMatchObject({ revision: 'test' })
      expect(() => policySourceFromEnv({ FG_POLICY_WHOLE_BUNDLE: whole })).toThrow('set that too')
    })

    it('comes from a server, however that says it is compressed', async () => {
      const at = { 'https://policy.example.org/min.tar.br': built.minified!.archive, 'https://policy.example.org/policies.tar.gz': built.archive }
      for (const undone of [false, true]) {
        const fetched: string[] = []
        const policy = createPolicy<{ decision: { input: unknown; result: { allow: boolean } } }>({
          package: DUES,
          source: { engine: 'bundle', source: 'https://policy.example.org/min.tar.br', whole: 'https://policy.example.org/policies.tar.gz', allowUnsigned: true },
          builtIn: { decision: () => ({ allow: true }) },
          fetch: async (input) => {
            fetched.push(String(input))
            const bytes = at[String(input) as keyof typeof at]
            // As a server that says `Content-Encoding`: fetch gives what was in it.
            return new Response(Buffer.from(undone ? (String(input).endsWith('.br') ? brotliDecompressSync(bytes) : gunzipSync(bytes)) : bytes))
          },
        })
        expect(await policy.decide('decision', { facts: {} })).toMatchObject({ allow: false })
        expect(fetched).toHaveLength(1)
        expect(await policy.disclose()).toMatchObject({ revision: 'test' })
        expect(fetched).toHaveLength(2)
      }
    })
  })

  it('leaves the whole one for any opa to read, which answers as the service does', async () => {
    const said = execFileSync(process.env.OPA ?? 'opa', ['eval', '-b', path.join(dir, 'out/policies.tar.gz'), '--format', 'raw', '--stdin-input', 'data.org.fairgarden.membership.policies.dues.decision'], { input: '{"facts":{}}', encoding: 'utf8' })
    expect(JSON.parse(said)).toEqual(await (await engineOf(built.minified!.archive)).evaluate('org/fairgarden/membership/policies/dues/decision', { facts: {} }))
  })

  it('is signed, each bundle by itself', async () => {
    const { privatePem, publicPem } = keyPair()
    const signed = await build(garden(), { signingKey: privatePem })
    for (const { archive } of [signed.minified!, ...signed.parts!]) {
      expect((await readBundle(archive, { publicKey: publicPem })).signature?.algorithm).toBe('ES256')
      await expect(readBundle(archive, { publicKey: keyPair().publicPem })).rejects.toThrow('not the organization')
    }
  }, 60_000)

  it('takes away the bundle of a namespace the policy has no more, and nothing else', async () => {
    const at = garden()
    const folder = path.join(at, 'out/policies.split')
    mkdirSync(folder, { recursive: true })
    writeFileSync(path.join(folder, 'mine.tar.br'), await tarBrotli(new Map([['notes.txt', Buffer.from('mine')]])))
    writeFileSync(path.join(folder, 'broken.tar.br'), 'mine')
    writeFileSync(path.join(folder, 'notes.txt'), 'mine')
    await build(at)
    writeFileSync(path.join(at, 'policies/spending.rego'), 'package handbook.garden.policies.spending\n')
    await build(at)
    expect(readdirSync(folder).sort()).toEqual(['broken.tar.br', 'fairgarden.members.tar.br', 'membership.fairgarden.org.tar.br', 'mine.tar.br', 'notes.txt'])
  }, 60_000)

  it('sees each way of marking a decision, and refuses to split one it does not', async () => {
    const marked = (line: string) => answers('dues', 'membership.fairgarden.org/policies/dues', 'paid').replace('# entrypoint: true', line)
    const quoted = await build(garden({ 'policies/dues.rego': marked('#   "entrypoint": true # asked') .replace('#   "', '# "') }))
    expect(quoted.parts!.find(({ name }) => name === 'finances.fairgarden.org')!.bundle.manifest.wasm).toHaveLength(1)
    const at = garden({ 'policies/dues.rego': marked('# entrypoint: True') })
    await expect(build(at)).rejects.toThrow("could not be split")
    // And writes none of it.
    expect(existsSync(path.join(at, 'out'))).toBe(false)
  }, 60_000)

  it('is written by the command, which says how much there is of each to download', () => {
    const at = garden()
    const said = execFileSync(process.execPath, [path.resolve(import.meta.dirname, '../src/cli.ts'), 'build', '--base', 'members', '--revision', 'test', '--minify', '--split'], { cwd: at, encoding: 'utf8' })
    expect(said).toMatch(/\d+ KB {2}policies\.tar\.gz\n +\d+ KB {2}policies\.min\.tar\.br\n +\d+ KB {2}policies\.split\/fairgarden\.members\.tar\.br/)
    const inspected = execFileSync(process.execPath, [path.resolve(import.meta.dirname, '../src/cli.ts'), 'inspect', '--allow-unsigned', 'policies.split/fairgarden.members.tar.br'], { cwd: at, encoding: 'utf8' })
    expect(inspected).toContain('Minified      only fairgarden/members')
  }, 60_000)
})

describe('an archive', () => {
  const files = new Map([['a/one.json', Buffer.from('{}')], ['two.wasm', Buffer.from([0, 1, 2])]])

  it('is read whichever way it is compressed, and refused where it is not one', async () => {
    const zipped = tar(files)
    for (const archive of [zipped, await tarBrotli(files), gunzipSync(zipped)]) expect(untar(archive)).toEqual(files)
    // A part of a larger buffer, as Node's own are.
    const pooled = Buffer.concat([Buffer.from('before'), gunzipSync(zipped)]).subarray(6)
    expect(untar(pooled)).toEqual(files)
    for (const other of ['<!doctype html><title>Not found</title>', '']) expect(() => untar(Buffer.from(other))).toThrow()
  })

  it('that unpacks to more than any policy would is refused, in Brotli too', async () => {
    const { brotliCompressSync, constants } = await import('node:zlib')
    const huge = brotliCompressSync(Buffer.alloc(65 * 1024 * 1024), { params: { [constants.BROTLI_PARAM_QUALITY]: 1 } })
    expect(() => untar(huge)).toThrow()
  })
})

describe('a minified bundle', () => {
  const custom = (name: string) => [0, name.length + 1, name.length, ...Buffer.from(name)]
  const HEADER = [0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]

  it('keeps every section of the WebAssembly but what names things', () => {
    // A section of 200 bytes, whose size takes two bytes to say.
    const long = [1, 0xc8, 0x01, ...Array.from({ length: 200 }, () => 7)]
    expect([...withoutNames(Uint8Array.from([...HEADER, ...custom('name'), ...long, ...custom('producers')]))]).toEqual([...HEADER, ...long])
    expect(() => withoutNames(Uint8Array.from([...HEADER, 1, 0xc8, 0x01, 7]))).toThrow('cut short')
    expect(() => withoutNames(Uint8Array.from([...HEADER, 1, 0xc8]))).toThrow('cut short')
  })

  it('never takes a list of namespaces it cannot read for all of them', async () => {
    const manifest = { revision: 'r', wasm: [{ entrypoint: 'a/b', module: '/policy.wasm' }] }
    const files = minify(new Map([['.manifest', Buffer.from(JSON.stringify(manifest))]]))
    const read = JSON.parse(Buffer.from(files.get('.manifest')!).toString('utf8')) as { metadata: { minified: unknown } }
    expect(read.metadata.minified).toEqual({})
    const { minifiedIn } = await import('../src/minify.ts')
    expect(minifiedIn({ metadata: { minified: { only: 'org/fairgarden' } } })).toEqual({ only: [] })
    expect(minifiedIn({ metadata: {} })).toBeUndefined()
  })
})
