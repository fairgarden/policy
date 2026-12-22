import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import { buildBundle, findLayers, isPublic, rebuild } from '../src/build.ts'
import { bundleForAnyone, createPolicy, disclose, forAnyone, readBundle } from '../src/index.ts'
import { untar } from '../src/tar.ts'
import { hasOpa } from './helpers/bundles.ts'

const FILES = {
  // A service's own, in a repository of its own that is public.
  '.gitmodules': '[submodule "apps/door"]\n\tpath = apps/door\n\turl = git@github.com:example/door.git\n[submodule "apps/shed"]\n\tpath = apps/shed\n\turl = https://github.com/example/shed.git\n',
  'apps/door/policies/door.rego': `# METADATA
# title: The door
package example.door

import rego.v1

# METADATA
# title: Who may come in
# entrypoint: true
default enter := {"allow": false, "reasons": []}

enter := {"allow": count(reasons) == 0, "reasons": reasons}

reasons contains "It is late." if input.late
`,
  'apps/door/policies/example/door/data.json': '{"hours": [9, 17]}',
  // Another service's, which is no business of the first's, in a repository that is private.
  'apps/shed/policies/shed.rego': `package example.shed

import rego.v1

# METADATA
# title: Who may open the shed
# entrypoint: true
open := {"allow": true}
`,
  'policies/.manifest': '{"metadata": {"organization": "The Club", "source": "https://github.com/club/files/tree/main/policies"}}',
  // What the organization adds to the service's, by a rule of its documents.
  'policies/door.rego': `package example.door

import rego.v1

import data.handbook.club.policies.quiet

reasons contains reason if some reason in quiet.reasons
`,
  'policies/quiet.rego': `# METADATA
# title: Quiet hours
package handbook.club.policies.quiet

import rego.v1

reasons contains "It is quiet now." if input.quiet
`,
  'policies/bylaws.rego': `# METADATA
# title: The bylaws
package handbook.club.bylaws

import rego.v1

# data.example.door is only spoken of here, as "data.example.shed" is.
articles := ["Purpose"]
`,
  'policies/oak.rego': `# METADATA
# title: Oak Street Garden
# custom:
#   withheld: true
package handbook.club.policies.quiet.oak

import rego.v1

signed := {"by": "Bea Lindqvist"}
`,
}
const DOOR = ['example/door']

const roots: string[] = []
const written = (files: Record<string, string>) => {
  const root = mkdtempSync(path.join(tmpdir(), 'fg-policy-withheld-'))
  roots.push(root)
  for (const [file, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(root, file)), { recursive: true })
    writeFileSync(path.join(root, file), text)
  }
  return root
}
afterAll(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

/** Built where only these can be opened by somebody who has signed in to nothing. */
const builtWhere = async (open: readonly string[], files: Record<string, string> = FILES) => {
  const root = written(files)
  vi.stubEnv('FG_POLICY_PUBLIC', '')
  vi.stubEnv('NODE_ENV', 'development')
  vi.stubGlobal('fetch', async (url: string) => new Response(null, { status: open.some((one) => url === one || url.startsWith(`${one}/`)) ? 200 : 404 }))
  try {
    const { archive } = await buildBundle({ layers: findLayers('policies', ['apps/*/policies'], root), out: path.join(root, 'policies.tar.gz'), revision: 'one' })
    return archive
  } finally {
    vi.unstubAllGlobals()
    vi.unstubAllEnvs()
  }
}
const said = async (archive: Uint8Array) => disclose(await readBundle(archive, { allowUnsigned: true }))
const namesIn = ({ packages }: { packages: ReadonlyArray<{ name: string }> }) => packages.map(({ name }) => name)
const everythingIn = (archive: Uint8Array) => [...untar(archive)].map(([name, bytes]) => `${name}\n${bytes.toString('utf8')}`).join('\n')

describe.runIf(hasOpa)('what a service shows of a policy to whoever comes by', () => {
  let open: Uint8Array
  let closed: Uint8Array
  beforeAll(async () => {
    // Addresses are asked of once in a process, so each of these has its own.
    open = await builtWhere(['https://github.com/example/door', 'https://github.com/club/files'])
    closed = await builtWhere(['https://github.com/example/door'], { ...FILES, 'policies/.manifest': FILES['policies/.manifest'].replace('club/files', 'club/private') })
  }, 60_000)

  it('is what its own decisions go by, however far that is, and nothing else of the organization’s', async () => {
    const all = await said(open)
    expect(namesIn(all)).toEqual(['example.door', 'example.shed', 'handbook.club.bylaws', 'handbook.club.policies.quiet', 'handbook.club.policies.quiet.oak'])
    const shown = forAnyone(all, DOOR)
    expect(namesIn(shown)).toEqual(['example.door', 'handbook.club.policies.quiet'])
    expect(shown).toMatchObject({ revision: 'one', organization: { organization: 'The Club', source: expect.stringContaining('club/files') }, layers: [{ path: 'apps/door/policies' }, { path: 'policies' }] })
    expect(shown.packages[0].decisions.map(({ title }) => title)).toEqual(['Who may come in'])
    // The other service's is that one's to show, or not.
    expect(forAnyone(all, ['example/shed'])).toMatchObject({ packages: [], withheld: 1 })
    expect(forAnyone(all, ['nobody'])).toMatchObject({ packages: [], data: {} })
  })

  it('leaves out what says it is withheld, wherever that is kept', async () => {
    const shown = forAnyone(await said(open), DOOR)
    // And the settings, as one of the layers they were put together from is in no public repository.
    expect(shown.withheld).toBe(2)
    expect(JSON.stringify(shown)).not.toMatch(/Oak|oak|Lindqvist/)
  })

  it('leaves out what is kept in a private repository, and says how much that is', async () => {
    const shown = forAnyone(await said(closed), DOOR)
    // The service's own rule is still there, as the service has it.
    expect(shown.packages).toMatchObject([{ name: 'example.door', title: 'The door', decisions: [{ name: 'enter', title: 'Who may come in' }], sources: [{ path: 'apps/door/policies/door.rego' }] }])
    expect(shown).toMatchObject({ organization: { organization: 'The Club' }, layers: [{ path: 'apps/door/policies' }], data: {}, withheld: 4 })
    expect(JSON.stringify(shown)).not.toMatch(/quiet|club\/private|Oak|bylaws/i)
    expect(everythingIn(bundleForAnyone(closed, DOOR))).not.toMatch(/quiet|club\/private|Oak|bylaws/i)
  })

  it('leaves out what was adopted since it was built, which is in no repository', async () => {
    const again = await rebuild({ from: open, change: (sources) => new Map([...sources, ['policies/quiet.rego', FILES['policies/quiet.rego'].replace('It is quiet now.', 'They are asleep.')]]) })
    const whole = await again.whole()
    again.close()
    const shown = forAnyone(await said(whole), DOOR)
    expect(namesIn(shown)).toEqual(['example.door'])
    expect(everythingIn(bundleForAnyone(whole, DOOR))).not.toMatch(/asleep/)
    // It is in force all the same, and for the service's own to read.
    expect(namesIn(await said(whole))).toContain('handbook.club.policies.quiet')
    const policy = createPolicy<{ enter: { input: unknown; result: unknown } }>({ package: 'example/door', source: { engine: 'bundle', source: whole, allowUnsigned: true }, builtIn: { enter: () => undefined } })
    expect(await policy.decide('enter', { quiet: true })).toEqual({ allow: false, reasons: ['They are asleep.'] })
    // Built again from that, it still is in none.
    const once = await rebuild({ from: whole, change: (sources) => sources })
    expect(namesIn(forAnyone(await said(await once.whole()), DOOR))).toEqual(['example.door'])
    once.close()
  }, 30_000)

  it('is a file any opa answers from, with nothing compiled in it', async () => {
    const copy = bundleForAnyone(open, DOOR)
    expect([...untar(copy).keys()].sort()).toEqual(['.manifest', 'apps/door/policies/door.rego', 'policies/door.rego', 'policies/quiet.rego'])
    const root = written({ 'input.json': '{"late": true, "quiet": true}' })
    writeFileSync(path.join(root, 'policy.tar.gz'), copy)
    const answer = execFileSync(process.env.OPA ?? 'opa', ['eval', '-b', path.join(root, 'policy.tar.gz'), '-i', path.join(root, 'input.json'), '-f', 'raw', 'data.example.door.enter'], { encoding: 'utf8' })
    expect(JSON.parse(answer)).toEqual({ allow: false, reasons: ['It is late.', 'It is quiet now.'] })
  })

  it('is the bundle that was built, byte for byte, where that is all the service’s and all public', async () => {
    const { '.gitmodules': modules, 'apps/door/policies/door.rego': door, 'apps/door/policies/example/door/data.json': data } = FILES
    const alone = await builtWhere(['https://github.com/example/door', 'https://github.com/alone/files'], {
      '.gitmodules': modules,
      'apps/door/policies/door.rego': door,
      'apps/door/policies/example/door/data.json': data,
      'policies/.manifest': '{"metadata": {"source": "https://github.com/alone/files"}}',
    })
    expect(bundleForAnyone(alone, DOOR)).toBe(alone)
    expect(forAnyone(await said(alone), DOOR)).toMatchObject({ data: { example: { door: { hours: [9, 17] } } } })
    expect(forAnyone(await said(alone), DOOR).withheld).toBeUndefined()
  })

  it('is nothing of one that does not say where it is kept, as an earlier release built it', async () => {
    const all = await said(open)
    const before = { ...all, layers: all.layers.map(({ public: _public, ...layer }) => layer), packages: all.packages.map((one) => ({ ...one, sources: one.sources.map(({ public: _public, ...source }) => source) })) }
    expect(forAnyone(before, DOOR)).toMatchObject({ packages: [], layers: [], data: {} })
  })
})

describe('whether anybody can read a policy where it is kept', () => {
  const asking = async (files: Record<string, string>, dir: string, { source, env = {}, open = [] as string[] }: { source?: string; env?: Record<string, string>; open?: string[] } = {}) => {
    const root = written({ [`${dir}/a.rego`]: '', ...files })
    if (files.remotes) {
      execFileSync('git', ['init', '-q', root])
      for (const [index, url] of files.remotes.split(' ').entries()) execFileSync('git', ['-C', root, 'remote', 'add', `r${index}`, url])
    }
    for (const [name, value] of Object.entries({ FG_POLICY_PUBLIC: '', VERCEL_GIT_PROVIDER: '', VERCEL_GIT_REPO_OWNER: '', VERCEL_GIT_REPO_SLUG: '', NODE_ENV: 'development', ...env })) vi.stubEnv(name, value)
    const asked: string[] = []
    vi.stubGlobal('fetch', async (url: string) => {
      asked.push(url)
      return new Response(null, { status: open.includes(url) ? 200 : 404 })
    })
    try {
      return { public: await isPublic(path.join(root, dir), source), asked }
    } finally {
      vi.unstubAllGlobals()
      vi.unstubAllEnvs()
    }
  }

  it('is asked of the repository a host builds, before what the policy says of itself', async () => {
    const env = { VERCEL_GIT_PROVIDER: 'github', VERCEL_GIT_REPO_OWNER: 'one', VERCEL_GIT_REPO_SLUG: 'copy' }
    expect(await asking({}, 'policies', { env, source: 'https://github.com/one/original', open: ['https://github.com/one/original'] })).toEqual({ public: false, asked: ['https://github.com/one/copy'] })
    expect(await asking({}, 'policies', { env: { ...env, VERCEL_GIT_PROVIDER: 'somewhere' }, source: 'https://github.com/one/original' })).toEqual({ public: false, asked: [] })
  })

  it('is asked of every place git sends it to: a private copy of a public one is private', async () => {
    const remotes = 'git@github.com:two/private.git https://github.com/two/upstream.git'
    expect(await asking({ remotes }, 'policies', { source: 'https://github.com/two/upstream', open: ['https://github.com/two/upstream'] })).toEqual({ public: false, asked: ['https://github.com/two/private', 'https://github.com/two/upstream'] })
    expect(await asking({ remotes: 'ssh://git@github.com:22/two/open.git' }, 'policies', { open: ['https://github.com/two/open'] })).toMatchObject({ public: true })
    expect(await asking({ remotes: '/srv/files.git' }, 'policies', { source: 'https://github.com/two/said', open: ['https://github.com/two/said'] })).toEqual({ public: false, asked: [] })
  })

  it('is asked of the submodule it is in, or the package it came with', async () => {
    const env = { VERCEL_GIT_PROVIDER: 'github', VERCEL_GIT_REPO_OWNER: 'three', VERCEL_GIT_REPO_SLUG: 'private' }
    const modules = '[submodule "a"]\n\tpath = apps/a\n\turl = https://github.com/three/a.git\n[submodule "b"]\n\tpath = apps/b\n\turl = ../b.git\n'
    const open = ['https://github.com/three/a', 'https://github.com/three/packaged']
    expect(await asking({ '.gitmodules': modules }, 'apps/a/policies', { env, open })).toMatchObject({ public: true })
    // Nothing says where a relative one is.
    expect(await asking({ '.gitmodules': modules }, 'apps/b/policies', { env, open })).toEqual({ public: false, asked: [] })
    expect(await asking({ 'node_modules/@x/packaged/package.json': '{"repository": {"type": "git", "url": "git+https://github.com/three/packaged.git"}}' }, 'node_modules/@x/packaged/policies', { env, open })).toMatchObject({ public: true })
    expect(await asking({ 'node_modules/@x/other/package.json': '{}' }, 'node_modules/@x/other/policies', { env, open })).toEqual({ public: false, asked: [] })
  })

  it('is no where nothing says where it is, and is what FG_POLICY_PUBLIC says where that is set', async () => {
    expect(await asking({}, 'policies')).toEqual({ public: false, asked: [] })
    expect(await asking({}, 'policies', { env: { FG_POLICY_PUBLIC: 'true' } })).toEqual({ public: true, asked: [] })
    expect(await asking({}, 'policies', { env: { FG_POLICY_PUBLIC: 'false' }, source: 'https://github.com/four/open' })).toEqual({ public: false, asked: [] })
    await expect(asking({}, 'policies', { env: { FG_POLICY_PUBLIC: 'yes' } })).rejects.toThrow('true or false')
  })
})
