import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { buildBundle, findLayers } from '../src/build.ts'
import { asksIn, createPolicy, disclose, forAnyone, pagesIn, readBundle, type DecisionLogEntry, type Disclosure } from '../src/index.ts'
import { hasOpa } from './helpers/bundles.ts'

/** A service that decides by an organization's documents: asks the standards they fill, and shows the words they are read from. */

/** A policy as the documents keep one: beside the page it is read from. */
const rule = (garden: string, id: string, body: string, custom = '') => `# METADATA
# title: ${id}
# related_resources:
#   - ref: "file://./page.md"
# custom:${custom || ' {}'}
package handbook.${garden}.policies["${id}"]

import rego.v1

# METADATA
# title: ${id}
# entrypoint: true
# custom:
#   kind: permission
#   standard: "membership.fairgarden.org/policies/${id}"
${body}
`
const JOINING = `
#   policy:
#     facts:
#       - {id: "came-to-a-meeting", type: "yes-no", label: "they came to a meeting", negative: "they came to none"}
#       - {id: "hours", type: "number", label: "the hours they helped", unit: "hours"}
#       - {id: "expected", type: "number", label: "the hours expected of them"}
#       - {id: "kind", type: "choice", label: "what they are", choices: [{id: "neighbor", label: "a neighbor"}]}
#       - {id: "mood", type: "weather", label: "nothing a service could ask"}
#     requirements:
#       - id: "met"
#         condition: {match: "all", tests: [{fact: "came-to-a-meeting", is: true}]}
#         reason: "They come to a meeting."
#       - id: "helped"
#         condition: {match: "all", tests: [{fact: "hours", compare: "at-least", to: {share: {numerator: 1, denominator: 2, of: "expected"}}}]}
#         unless: {match: "any", tests: [{fact: "kind", among: ["neighbor"]}]}`

const FILES = {
  'gardens/.manifest': JSON.stringify({ roots: ['handbook/maple', 'handbook/oak'], metadata: { tenants: { 'handbook/maple': ['maple'], 'handbook/oak': ['oak'] } } }),
  'gardens/maple/bylaws/membership/joining/joining.rego': rule('maple', 'joining', 'decision := {"allow": input.facts["came-to-a-meeting"] == true, "reasons": {}, "missing": []}', JOINING),
  'gardens/maple/bylaws/membership/joining/page.md': `# Section 3.2: Joining us

Anybody may join who:

1. [Comes to a meeting](./meeting/page.md);
2. [Is no thief](./thief/page.md).

Read [our site](https://maple.example) and [the comments](./comments.md) first.

---

- [Comments on Section 3.2, which are not binding](./comments.md)
`,
  'gardens/maple/bylaws/membership/joining/meeting/meeting.rego': rule('maple', 'meetings', 'decision := {"allow": true, "reasons": {}, "missing": []}'),
  'gardens/maple/bylaws/membership/joining/meeting/page.md': `# Comes to a meeting

<!-- passage: {id: "meeting"} -->

comes to one of our meetings

---

- [Item 1 of Section 3.2: Joining us. The heading here is
  only to find it by, and is not among the words adopted.](../page.md)
`,
  'gardens/maple/bylaws/membership/joining/thief/thief.rego': rule('maple', 'theft', 'decision := {"allow": true, "reasons": {}, "missing": []}', '\n#   withheld: true'),
  'gardens/maple/bylaws/membership/joining/thief/page.md': '# Is no thief\n\nhas taken nothing\n\n---\n\n- [Item 2 of Section 3.2: Joining us. The heading here is only to find it by.](../page.md)\n',
  'gardens/maple/membership/agreement/page.md': '# Chapter 4: AGREEMENT WITH THE CITY\n\n---\n\n1. [(D) GARDEN USE](./use/page.md)\n',
  'gardens/maple/membership/agreement/use/page.md': '# (D) GARDEN USE\n\nNo fires.\n',
  'gardens/maple/membership/agreement/use/use.rego': rule('maple', 'access', 'decision := {"allow": true, "reasons": {}, "missing": []}'),
}

const roots: string[] = []
afterAll(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

const ANY = { standards: ['membership.fairgarden.org/policies/'], tenant: 'maple' }

describe.runIf(hasOpa)('a service that goes by an organization’s documents', () => {
  let archive: Uint8Array
  let all: Disclosure
  beforeAll(async () => {
    const root = mkdtempSync(path.join(tmpdir(), 'fg-policy-documents-'))
    roots.push(root)
    for (const [file, text] of Object.entries(FILES)) {
      mkdirSync(path.dirname(path.join(root, file)), { recursive: true })
      writeFileSync(path.join(root, file), text)
    }
    ;({ archive } = await buildBundle({ layers: findLayers('gardens', [], root), out: path.join(root, 'policies.tar.gz'), revision: 'one' }))
    all = disclose(await readBundle(archive, { allowUnsigned: true }))
  }, 60_000)

  it('says where each page is from, and not in its title, where its number would mean nothing', () => {
    const pages = pagesIn(forAnyone(all, [], ANY))
    expect(pages.map(({ words: _words, packages: _packages, ...page }) => page)).toEqual([
      { id: 'joining', title: 'Joining us', cited: { in: 'bylaws', number: '3.2' }, policy: { id: 'joining' } },
      { id: 'meetings', title: 'Comes to a meeting', cited: { in: 'bylaws', number: '3.2', item: '1' }, policy: { id: 'meetings' } },
      { id: 'access', title: 'GARDEN USE', cited: { in: 'procedures', chapter: 'AGREEMENT WITH THE CITY', number: '(D)' }, policy: { id: 'access' } },
    ])
  })

  it('links one page to another of those it shows, and names nothing it does not', () => {
    const shown = forAnyone(all, [], ANY)
    expect(pagesIn(shown)[0].words).toBe('Anybody may join who:\n\n1. [Comes to a meeting](#meetings);\n2. ….\n\nRead [our site](https://maple.example) and the comments first.')
    expect(JSON.stringify(shown)).not.toMatch(/thief|has taken/i)
    // An item says what it is of, by its number alone where that is not shown itself.
    const alone = { ...ANY, standards: ['membership.fairgarden.org/policies/meetings'] }
    expect(pagesIn(forAnyone(all, [], alone))).toMatchObject([{ title: 'Comes to a meeting', cited: { in: 'bylaws', number: '3.2', item: '1' }, words: 'comes to one of our meetings' }])
    expect(JSON.stringify(forAnyone(all, [], alone))).not.toContain('Joining us')
  })

  it('knows what a policy asks, in its words, for somebody to say what the service cannot', () => {
    expect(asksIn(all, 'membership.fairgarden.org/policies/joining', 'maple')).toEqual([
      {
        package: 'handbook.maple.policies.joining',
        title: 'joining',
        facts: [
          { id: 'came-to-a-meeting', type: 'yes-no', label: 'they came to a meeting', negative: 'they came to none' },
          { id: 'hours', type: 'number', label: 'the hours they helped', unit: 'hours' },
          { id: 'expected', type: 'number', label: 'the hours expected of them' },
          { id: 'kind', type: 'choice', label: 'what they are', choices: [{ id: 'neighbor', label: 'a neighbor' }] },
        ],
        requirements: [
          { id: 'met', reason: 'They come to a meeting.', facts: ['came-to-a-meeting'] },
          { id: 'helped', facts: ['hours', 'expected', 'kind'] },
        ],
      },
    ])
    expect(asksIn(all, 'membership.fairgarden.org/policies/joining', 'oak')).toEqual([])
    expect(asksIn(all, 'membership.fairgarden.org/policies/meetings', 'maple')).toEqual([])
  })

  it('asks them what is theirs to say, and decides by itself what they say nothing of', async () => {
    type Facts = { input: { tenant: string; facts: Record<string, unknown> }; result: { allow: boolean } }
    const log: DecisionLogEntry[] = []
    const policy = createPolicy<{ admit: Facts; confirm: Facts; signIn: { input: { by: string }; result: { allow: boolean } } }>({
      standards: { admit: 'membership.fairgarden.org/policies/joining', confirm: 'membership.fairgarden.org/policies/confirming' },
      source: { engine: 'bundle', source: archive, allowUnsigned: true },
      builtIn: { admit: () => ({ allow: true }), confirm: () => ({ allow: false }), signIn: ({ by }) => ({ allow: by === 'them' }) },
      loggers: [(entry) => void log.push(entry)],
    })
    // Its rule says nothing to somebody it was told nothing of: no is what that is.
    expect(await policy.decide('admit', { tenant: 'maple', facts: {} })).toMatchObject({ allow: false, reasons: { 'no-answer': expect.any(String) } })
    expect(await policy.decide('admit', { tenant: 'maple', facts: { 'came-to-a-meeting': true } })).toMatchObject({ allow: true })
    // Another organization's documents, side by side with these, say nothing of joining; and nobody's say who confirms.
    expect(await policy.decide('admit', { tenant: 'oak', facts: {} })).toEqual({ allow: true })
    expect(await policy.decide('confirm', { tenant: 'maple', facts: {} })).toEqual({ allow: false })
    expect(await policy.decide('signIn', { by: 'them' })).toEqual({ allow: true })
    expect(log.map(({ path: asked, labels }) => [asked, labels.engine, labels.revision])).toEqual([
      ['org/fairgarden/membership/policies/joining/decision', 'bundle', 'one'],
      ['org/fairgarden/membership/policies/joining/decision', 'bundle', 'one'],
      ['org/fairgarden/membership/policies/joining/decision', 'builtin', 'builtin'],
      ['org/fairgarden/membership/policies/confirming/decision', 'builtin', 'builtin'],
      ['signIn', 'builtin', 'builtin'],
    ])
  })

  it('has a rule of its own ask them as it decides, and is as decided by what they said', async () => {
    type Facts = { input: { tenant: string; facts: Record<string, unknown> }; result: { allow: boolean } }
    const log: DecisionLogEntry[] = []
    const policy = createPolicy<{ admit: Facts; join: { input: { tenant: string; came: boolean }; result: { joins: boolean } } }>({
      standards: { admit: 'membership.fairgarden.org/policies/joining' },
      source: { engine: 'bundle', source: archive, allowUnsigned: true },
      builtIn: {
        admit: () => ({ allow: true }),
        join: async ({ tenant, came }, ask) => ({ joins: (await ask('admit', { tenant, facts: { 'came-to-a-meeting': came } })).allow }),
      },
      loggers: [(entry) => void log.push(entry)],
    })
    expect(await policy.decide('join', { tenant: 'maple', came: false })).toEqual({ joins: false })
    expect(await policy.decide('join', { tenant: 'oak', came: false })).toEqual({ joins: true })
    // What the service answered itself is part of what it decided.
    expect(log.map(({ path: asked, labels }) => [asked, labels.revision])).toEqual([
      ['org/fairgarden/membership/policies/joining/decision', 'one'],
      ['join', 'one'],
      ['join', 'builtin'],
    ])
  })
})
