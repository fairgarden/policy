import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import { buildBundle, findLayers, isPublic, rebuild } from '../src/build.ts'
import { bundleForAnyone, createPolicy, disclose, forAnyone, pagesIn, readBundle, readPage, withLatest } from '../src/index.ts'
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
  'policies/.manifest': '{"metadata": {"organization": "The Garden", "source": "https://github.com/garden/files/tree/main/policies"}}',
  // What the organization adds to the service's, by a rule of its documents.
  'policies/door.rego': `package example.door

import rego.v1

import data.handbook.garden.policies.quiet

reasons contains reason if some reason in quiet.reasons
`,
  'policies/quiet.rego': `# METADATA
# title: Quiet hours
package handbook.garden.policies.quiet

import rego.v1

reasons contains "It is quiet now." if input.quiet
`,
  'policies/bylaws.rego': `# METADATA
# title: The bylaws
package handbook.garden.bylaws

import rego.v1

# data.example.door is only spoken of here, as "data.example.shed" is.
articles := ["Purpose"]
`,
  'policies/oak.rego': `# METADATA
# title: Oak Street Garden
# custom:
#   withheld: true
package handbook.garden.policies.quiet.oak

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
    open = await builtWhere(['https://github.com/example/door', 'https://github.com/garden/files'])
    closed = await builtWhere(['https://github.com/example/door'], { ...FILES, 'policies/.manifest': FILES['policies/.manifest'].replace('garden/files', 'garden/private') })
  }, 60_000)

  it('is what its own decisions go by, however far that is, and nothing else of the organization’s', async () => {
    const all = await said(open)
    expect(namesIn(all)).toEqual(['example.door', 'example.shed', 'handbook.garden.bylaws', 'handbook.garden.policies.quiet', 'handbook.garden.policies.quiet.oak'])
    const shown = forAnyone(all, DOOR)
    expect(namesIn(shown)).toEqual(['example.door', 'handbook.garden.policies.quiet'])
    expect(shown).toMatchObject({ revision: 'one', organization: { organization: 'The Garden', source: expect.stringContaining('garden/files') }, layers: [{ path: 'apps/door/policies' }, { path: 'policies' }] })
    expect(shown.packages[0].decisions.map(({ title }) => title)).toEqual(['Who may come in'])
    expect(forAnyone(all, ['nobody'])).toMatchObject({ packages: [], data: {} })
  })

  it('leaves out what says it is withheld, wherever that is kept', async () => {
    const shown = forAnyone(await said(open), DOOR)
    expect(shown.withheld).toBe(1)
    expect(JSON.stringify(shown)).not.toMatch(/Oak|oak|Lindqvist/)
  })

  it('is what the service decides wherever that is kept, and of what that goes by, only what is public there', async () => {
    const shown = forAnyone(await said(closed), DOOR)
    // The organization's own addition to it as well, and the service's settings.
    expect(shown.packages).toMatchObject([{ name: 'example.door', title: 'The door', decisions: [{ name: 'enter', title: 'Who may come in' }], sources: [{ path: 'apps/door/policies/door.rego' }, { path: 'policies/door.rego' }] }])
    expect(shown).toMatchObject({ organization: { organization: 'The Garden' }, layers: [{ path: 'apps/door/policies' }, { path: 'policies' }], data: { example: { door: { hours: [9, 17] } } }, withheld: 2 })
    // Where it is kept is not for whoever comes by, nor what it goes by there.
    for (const words of [JSON.stringify(shown), everythingIn(bundleForAnyone(closed, DOOR))]) expect(words).not.toMatch(/It is quiet now|Quiet hours|garden\/private|Oak|bylaws/)
    expect(forAnyone(await said(closed), ['example/shed'])).toMatchObject({ packages: [{ name: 'example.shed' }] })
  })

  it('leaves out what was adopted since it was built, which is in no repository', async () => {
    const again = await rebuild({ from: open, change: (sources) => new Map([...sources, ['policies/quiet.rego', FILES['policies/quiet.rego'].replace('It is quiet now.', 'They are asleep.')]]) })
    const whole = await again.whole()
    again.close()
    const shown = forAnyone(await said(whole), DOOR)
    expect(namesIn(shown)).toEqual(['example.door'])
    expect(everythingIn(bundleForAnyone(whole, DOOR))).not.toMatch(/asleep/)
    // It is in force all the same, and for the service's own to read.
    expect(namesIn(await said(whole))).toContain('handbook.garden.policies.quiet')
    const policy = createPolicy<{ enter: { input: unknown; result: unknown } }>({ package: 'example/door', source: { engine: 'bundle', source: whole, allowUnsigned: true }, builtIn: { enter: () => undefined } })
    expect(await policy.decide('enter', { quiet: true })).toEqual({ allow: false, reasons: ['They are asleep.'] })
    // Built again from that, it still is in none.
    const once = await rebuild({ from: whole, change: (sources) => sources })
    expect(namesIn(forAnyone(await said(await once.whole()), DOOR))).toEqual(['example.door'])
    once.close()
  }, 30_000)

  it('is a file any opa answers from, with nothing compiled in it', async () => {
    const copy = bundleForAnyone(open, DOOR)
    expect([...untar(copy).keys()].sort()).toEqual(['.manifest', 'apps/door/policies/door.rego', 'data.json', 'policies/door.rego', 'policies/quiet.rego'])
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
      'policies/page.md': '# What the garden goes by\n',
    })
    expect(bundleForAnyone(alone, DOOR)).toBe(alone)
    expect(forAnyone(await said(alone), DOOR)).toMatchObject({ data: { example: { door: { hours: [9, 17] } } } })
    expect(forAnyone(await said(alone), DOOR).withheld).toBeUndefined()
  })

  it('is only what it decides, of one that does not say where it is kept, as an earlier release built it', async () => {
    const all = await said(open)
    const before = { ...all, layers: all.layers.map(({ public: _public, ...layer }) => layer), packages: all.packages.map((one) => ({ ...one, sources: one.sources.map(({ public: _public, ...source }) => source) })) }
    expect(namesIn(forAnyone(before, DOOR))).toEqual(['example.door'])
  })
})

describe.runIf(hasOpa)('the organization’s policies a service is about', () => {
  const policy = (at: string, custom: string, said: string, reads = '') => `# METADATA
# title: "${said}"
# description: "Why there is one."
# related_resources:
#   - ref: "file://./page.md"
#     description: "The words it is read from"
#   - ref: "https://garden.example/${said.toLowerCase()}"
${custom}package handbook${at}

import rego.v1
${reads}
# METADATA
# title: "${said}"
# entrypoint: true
# custom:
#   kind: permission
STANDARD
decision := {"allow": true, "reasons": {}, "missing": []}
`
  const PAGE = `# Section 2: Guests

<!-- section: { id: "guests", policy: "guests" } -->

Guests are welcome:

- before nine; and
- with a member.

---

[Comments on Section 2, which are not binding](./comments.md)
`
  const answers = (name: string) => `#   standard: "documents.example.org/policies/${name}"`
  const files = {
    ...FILES,
    'policies/.manifest': JSON.stringify({ metadata: { organization: 'The Garden', source: 'https://github.com/garden/secret', tenants: { 'handbook/oak.example': ['oak.example'], 'handbook/elm.example': ['elm.example'] } } }),
    'policies/oak/privacy.rego': policy('["oak.example"].policies["what-we-keep"]', '', 'What we keep', '\nimport data.handbook["oak.example"].policies.accounts\n\nkept := accounts.decision\n').replace('STANDARD', answers('personal-information')),
    'policies/oak/accounts.rego': policy('["oak.example"].policies.accounts', '', 'Accounts').replace('#   kind: permission\nSTANDARD', '#   kind: permission'),
    'policies/oak/elsewhere.rego': policy('["oak.example"].policies.elsewhere', '# custom:\n#   shown_by: example.shed\n', 'Elsewhere').replace('STANDARD', answers('elsewhere')),
    'policies/oak/list.rego': policy('["oak.example"].policies.list', '# custom:\n#   withheld: true\n', 'The list').replace('STANDARD', answers('list')),
    'policies/oak/page.md': '# Section 1: What we know\n\nThe list has Bea Lindqvist on it.\n',
    'policies/oak/guests/page.md': PAGE,
    'policies/oak/guests/guests.rego': policy('["oak.example"].policies.guests', '# custom:\n#   shown_by: example.door\n', 'Guests').replace('#   kind: permission\nSTANDARD', '#   kind: permission'),
    'policies/elm/privacy.rego': policy('["elm.example"].policies.elms', '', 'Elms').replace('STANDARD', answers('personal-information')),
  }
  const ABOUT = { standards: ['documents.example.org/policies/'] }
  let archive: Uint8Array
  let all: Awaited<ReturnType<typeof said>>
  beforeAll(async () => {
    archive = await builtWhere(['https://github.com/example/door'], files)
    all = await said(archive)
  }, 60_000)

  it('are shown beside what it decides, wherever they are kept: those that answer its standards, or name it', () => {
    const shown = forAnyone(all, DOOR, { ...ABOUT, tenant: 'oak.example' })
    expect(shown.packages.map(({ name, about }) => [name, about])).toEqual([
      ['example.door', undefined],
      ['handbook.oak.example.policies.guests', true],
      ['handbook.oak.example.policies.what-we-keep', true],
    ])
    // Not what says it is withheld, nor what one goes by that is not for everybody; and nobody is sent to a file they cannot open.
    const kept = shown.packages.at(-1)!
    expect(kept).toMatchObject({ title: 'What we keep', description: 'Why there is one.', related: [{ ref: 'https://garden.example/what we keep' }] })
    expect(shown.withheld).toBeGreaterThan(0)
    // Nor what says that it is another service's to show, whatever it answers.
    expect(namesIn(forAnyone(all, ['example/shed'], { tenant: 'oak.example' }))).toEqual(['example.shed', 'handbook.oak.example.policies.elsewhere'])
    // One standard alone, and not the rest there.
    expect(namesIn(forAnyone(all, DOOR, { standards: ['documents.example.org/policies/personal-information'], tenant: 'oak.example' }))).toContain('handbook.oak.example.policies.what-we-keep')
    expect(namesIn(forAnyone(all, DOOR, { standards: ['documents.example.org/policies/other'], tenant: 'oak.example' }))).toEqual(['example.door', 'handbook.oak.example.policies.guests'])
  })

  it('are shown with the page they are read from, where nothing on it is only for the organization', () => {
    const whom = { ...ABOUT, tenant: 'oak.example' }
    const [, guests, kept] = forAnyone(all, DOOR, whom).packages
    expect(guests.page).toEqual({ path: 'policies/oak/guests/page.md', text: PAGE })
    expect(readPage(guests.page!.text)).toEqual({ title: 'Section 2: Guests', words: 'Guests are welcome:\n\n- before nine; and\n- with a member.' })
    // What is withheld is read from the same page as this one.
    expect(all.packages.find(({ name }) => name === kept.name)?.page).toMatchObject({ path: 'policies/oak/page.md' })
    expect(kept.page).toBeUndefined()
    const copy = untar(bundleForAnyone(archive, DOOR, whom))
    expect([...copy.keys()].filter((file) => file.endsWith('.md'))).toEqual(['policies/oak/guests/page.md'])
    expect(everythingIn(bundleForAnyone(archive, DOOR, whom))).not.toMatch(/Lindqvist/)
  })

  it('are each tenant’s own, and nothing is said there of another’s', () => {
    const elm = forAnyone(all, DOOR, { ...ABOUT, tenant: 'elm.example' })
    expect(namesIn(elm)).toEqual(['example.door', 'handbook.elm.example.policies.elms'])
    expect(JSON.stringify(elm)).not.toMatch(/oak/i)
    expect(namesIn(forAnyone(all, DOOR, { ...ABOUT, tenant: 'ash.example' }))).toEqual(['example.door'])
  })

  it('are as they were adopted since, where that has come', () => {
    const whom = { ...ABOUT, tenant: 'elm.example' }
    const later = { ...all, packages: all.packages.map((one) => ({ ...one, title: `${one.title}, again` })) }
    const titles = (latest: typeof all) => withLatest(all, latest, DOOR, whom).packages.map(({ title }) => title)
    expect(titles(later)).toEqual(['The door', 'Elms, again'])
    expect(titles({ ...later, packages: [], layers: [] })).toEqual(['The door'])
  })

  it('are not shown as they were built, either, once they are for nobody outside to read', async () => {
    const whom = { ...ABOUT, tenant: 'oak.example' }
    const saying = async (file: string, was: string, now: string) => {
      const again = await rebuild({ from: archive, change: (sources) => new Map([...sources, [file, sources.get(file)!.replace(was, now)]]) })
      const latest = await said(await again.whole())
      again.close()
      return { ...whom, latest }
    }
    const closed = await saying('policies/oak/guests/guests.rego', 'shown_by: example.door', 'withheld: true')
    for (const words of [JSON.stringify(forAnyone(all, DOOR, closed)), everythingIn(bundleForAnyone(archive, DOOR, closed)), JSON.stringify(withLatest(all, closed.latest, DOOR, whom))]) {
      expect(words).toMatch(/What we keep/)
      expect(words).not.toMatch(/Guests/)
    }
    // Nor where it is another service's to show from now on.
    expect(namesIn(forAnyone(all, DOOR, await saying('policies/oak/guests/guests.rego', 'example.door', 'example.shed')))).toEqual(['example.door', 'handbook.oak.example.policies.what-we-keep'])
    // What was only for them when it was built still is, whatever it says now.
    expect(namesIn(forAnyone(all, DOOR, await saying('policies/oak/list.rego', 'withheld: true', 'withheld: false')))).toEqual(['example.door', 'handbook.oak.example.policies.guests', 'handbook.oak.example.policies.what-we-keep'])
  }, 30_000)

  it('are shown with a page that has who holds an office beside it, and not with one that has a procedure', () => {
    const beside = (path: string, withheld = false) => ({
      ...all,
      packages: [...all.packages, { name: 'handbook.oak.example.positions.host', ...(withheld ? { withheld: true as const } : {}), related: [], decisions: [], sources: [{ path, layer: 'policies', text: 'package handbook["oak.example"].positions.host\n' }] }],
    })
    const pageOf = (disclosure: typeof all) => forAnyone(disclosure, DOOR, { ...ABOUT, tenant: 'oak.example' }).packages.find(({ title }) => title === 'Guests')!.page
    expect(pageOf(beside('policies/oak/guests/host.position.rego'))).toBeDefined()
    expect(pageOf(beside('policies/oak/guests/host.position.rego', true))).toBeUndefined()
    expect(pageOf(beside('policies/oak/guests/hosting.procedure.rego'))).toBeUndefined()
  })

  it('are a parent’s only where they bind those who follow it, whoever it says may read them', () => {
    const from = (more: string) => ({
      ...all,
      layers: [{ path: 'parents/trust', role: 'parent' as const }, ...all.layers],
      packages: [
        ...all.packages,
        { name: 'handbook.trust.policies.privacy', title: 'The trust’s', shownBy: ['example.door'], related: [], decisions: [], sources: [{ path: 'parents/trust/privacy.rego', layer: 'parents/trust', text: `package handbook.trust.policies.privacy\n\n# METADATA\n# custom:\n#   kind: statement${more}\nsays := true\n` }] },
      ],
    })
    expect(namesIn(forAnyone(from(''), DOOR))).not.toContain('handbook.trust.policies.privacy')
    expect(namesIn(forAnyone(from('\n#   binds_followers: true'), DOOR))).toContain('handbook.trust.policies.privacy')
  })
})

describe('the words on a page', () => {
  it('are what is under its heading, and above the line its links are below', () => {
    expect(readPage('# Policy 2.1: Dues\r\n\r\nEach member pays.\r\n\r\n---\r\n\r\n## Policies\r\n\r\n1. [Dues \\[old\\], which\r\n   wrap](./dues/page.md)\r\n2. [More](https://garden.example/a_\\(b\\))\r\n')).toEqual({ title: 'Policy 2.1: Dues', words: 'Each member pays.' })
    expect(readPage('# Budget\n')).toEqual({ title: 'Budget', words: '' })
    expect(readPage('No heading.\n')).toEqual({ words: 'No heading.' })
  })

  it('are all of them, where a line is only between two of their parts', () => {
    expect(readPage('# Rent\n\nIt is due in May.\n\n---\n\nSee [the lease](./lease/page.md) first.\n').words).toBe('It is due in May.\n\n---\n\nSee [the lease](./lease/page.md) first.')
    expect(readPage('# Rent\n\nIn May.\n\n---\n\nOr in June.\n\n---\n\n- [Comments](./comments.md)\n').words).toBe('In May.\n\n---\n\nOr in June.')
  })
})

describe('the pages of an organization’s documents', () => {
  const one = (name: string, more: object = {}, layer = 'policies') => ({ name, title: `The ${name}`, about: true as const, related: [], decisions: [], sources: [{ path: `${layer}/${name}.rego`, layer, text: '' }], ...more })
  const on = (path: string, text: string) => ({ page: { path, text } })

  it('are in the order they are read, each once, with every policy read from it', () => {
    const layers = [{ path: 'parents/trust', role: 'parent' as const }, { path: 'policies', role: 'organization' as const }]
    const packages = [
      one('trust', on('parents/trust/bylaws/a/page.md', '# Section 1.1: The trust\n\nIt is.\n'), 'parents/trust'),
      one('dues', on('policies/membership/dues/page.md', '# Policy 1.1: Dues\n\nEach pays.\n')),
      one('tenth', on('policies/bylaws/b/page.md', '# Section 2.10\n\nLast.\n')),
      one('ninth', on('policies/bylaws/c/page.md', '# Section 2.9\n\nBefore it.\n')),
      one('also-ninth', on('policies/bylaws/c/page.md', '# Section 2.9\n\nBefore it.\n')),
      one('empty', on('policies/bylaws/d/page.md', '# Section 3.1: Nothing yet\n')),
      one('alone'),
      { ...one('not-its'), about: undefined },
    ]
    expect(pagesIn({ packages, layers })).toEqual([
      { id: 'ninth', title: 'The ninth', cited: { in: 'bylaws', number: '2.9' }, words: 'Before it.', packages: ['ninth', 'also-ninth'] },
      { id: 'tenth', title: 'The tenth', cited: { in: 'bylaws', number: '2.10' }, words: 'Last.', packages: ['tenth'] },
      { id: 'empty', title: 'Nothing yet', cited: { in: 'bylaws', number: '3.1' }, packages: ['empty'] },
      { id: 'dues', title: 'Dues', cited: { in: 'procedures', number: '1.1' }, words: 'Each pays.', packages: ['dues'] },
      { id: 'alone', title: 'The alone', packages: ['alone'] },
      { id: 'trust', title: 'The trust', cited: { in: 'bylaws', number: '1.1' }, words: 'It is.', packages: ['trust'] },
    ])
  })
})

describe('whether anybody can read a policy where it is kept', () => {
  const asking = async (files: Record<string, string>, dir: string, { source, env = {}, open = [] as string[] }: { source?: string; env?: Record<string, string>; open?: string[] } = {}) => {
    const root = written({ [`${dir}/a.rego`]: '', ...files })
    if (files.remotes) {
      execFileSync('git', ['init', '-q', root])
      for (const [index, url] of files.remotes.split(' ').entries()) execFileSync('git', ['-C', root, 'remote', 'add', `r${index}`, url])
    }
    for (const [name, value] of Object.entries({ VERCEL_GIT_PROVIDER: '', VERCEL_GIT_REPO_OWNER: '', VERCEL_GIT_REPO_SLUG: '', NODE_ENV: 'development', ...env })) vi.stubEnv(name, value)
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

  it('is no where nothing says where it is', async () => {
    expect(await asking({}, 'policies')).toEqual({ public: false, asked: [] })
  })
})
