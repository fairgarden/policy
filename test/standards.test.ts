import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { testLayers } from '../src/build.ts'
import { assemble, findLayers } from '../src/layers.ts'
import { annotationsIn, standardPackage } from '../src/standards.ts'
import { hasOpa } from './helpers/bundles.ts'

const opa = process.env.OPA ?? 'opa'
const cli = path.resolve(import.meta.dirname, '../src/cli.ts')

const tree = (files: Record<string, string>) => {
  const root = mkdtempSync(path.join(tmpdir(), 'fg-policy-standards-'))
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(root, name)), { recursive: true })
    writeFileSync(path.join(root, name), text)
  }
  return root
}

/** A decision that answers a standard, as procedure writes one. */
const answering = (pkg: string, kind: string, standard: string, decision: string, extra = '', binds = pkg.startsWith('handbook.trust.')) => `package ${pkg}

# METADATA
# title: "${pkg}"
# entrypoint: true
# custom:
#   kind: ${kind}
#   standard: "${standard}"${binds ? '\n#   binds_followers: true' : ''}
decision := ${decision}
${extra}`

const BUDGET = 'finances.fairgarden.org/policies/budget'

/**
 * A land trust's policy, and a garden's that follows it: each says a budget
 * is allowed only when something holds, and who approves it, and when the
 * fiscal year starts.
 */
const trustAndGarden = (gardenYear = 1) =>
  tree({
    'trust/policies/.manifest': '{"roots":["handbook/trust"]}',
    'trust/policies/budget.rego': answering(
      'handbook.trust.policies.budget',
      'permission',
      BUDGET,
      '{"allow": allow, "reasons": reasons, "missing": []}',
      `
default allow := false

allow if input.facts.balanced == true

reasons := {} if allow

reasons := {"balanced": "It has to balance."} if not allow
`
    ),
    'trust/policies/approval.rego': answering(
      'handbook.trust.policies.approval',
      'choice',
      'finances.fairgarden.org/policies/budget-approval',
      '{"outcome": "finance_committee", "label": "the Finance Committee", "missing": []}'
    ),
    'trust/policies/year.rego': answering('handbook.trust.policies.year', 'statement', 'finances.fairgarden.org/policies/fiscal-year', '{"statement": "It starts in January.", "terms": {"starts_in": 1}}'),
    'trust/policies/budget_test.rego': `package handbook.trust.tests.budget_test

import data.org.fairgarden.finances.policies.budget as standard

# What the trust refuses stays refused, whatever follows it.
test_unbalanced_refused if {
	not standard.decision.allow with input as {"facts": {"balanced": false, "reserve": true}}
}
`,
    'garden/policies/.manifest': '{"roots":["handbook/garden"]}',
    'garden/policies/budget.rego': answering(
      'handbook.garden.policies.budget',
      'permission',
      BUDGET,
      '{"allow": allow, "reasons": reasons, "missing": []}',
      `
default allow := false

allow if input.facts.reserve == true

reasons := {} if allow

reasons := {"reserve": "Keep a reserve."} if not allow
`
    ),
    'garden/policies/approval.rego': answering(
      'handbook.garden.policies.approval',
      'choice',
      'finances.fairgarden.org/policies/budget-approval',
      '{"outcome": "members", "label": "the members", "missing": []}'
    ),
    'garden/policies/year.rego': answering(
      'handbook.garden.policies.year',
      'statement',
      'finances.fairgarden.org/policies/fiscal-year',
      `{"statement": "It starts when the trust's does.", "terms": {"starts_in": ${gardenYear}}}`
    ),
  })

const evaluate = (dir: string, query: string, input: unknown) => {
  writeFileSync(path.join(dir, 'input.json'), JSON.stringify(input))
  return JSON.parse(execFileSync(opa, ['eval', '-b', '.', '-i', 'input.json', '-f', 'raw', query], { cwd: dir, encoding: 'utf8' })) as Record<string, unknown>
}

describe('standards', () => {
  it('are asked at a package named for them', () => {
    expect(standardPackage('finances.fairgarden.org/policies/fiscal-year')).toBe('org.fairgarden.finances.policies["fiscal-year"]')
  })

  it('are read from the METADATA above a decision', () => {
    const { pkg, annotated } = annotationsIn(answering('handbook.trust.policies.year', 'statement', 'finances.fairgarden.org/policies/fiscal-year', '{}', '', false))
    expect(pkg).toBe('handbook.trust.policies.year')
    expect(annotated).toEqual([
      {
        pkg: 'handbook.trust.policies.year',
        rule: 'decision',
        annotation: { title: 'handbook.trust.policies.year', entrypoint: true, custom: { kind: 'statement', standard: 'finances.fairgarden.org/policies/fiscal-year' } },
      },
    ])
  })
})

describe.skipIf(!hasOpa)('standards, as the layers answer them', () => {
  it('are answered as one policy says, where only one does', () => {
    const root = trustAndGarden()
    const into = mkdtempSync(path.join(tmpdir(), 'fg-policy-linked-'))
    assemble(findLayers('trust/policies', [], root), into)
    const written = readFileSync(path.join(into, 'standards/org/fairgarden/finances/policies/budget.rego'), 'utf8')
    expect(written).toContain('import data.handbook.trust.policies.budget as answer_1')
    expect(written).toMatch(/\ndecision := answer if \{\n\tanswer := answer_1\.decision with input as told\n\} else := \{"allow": false, /)
    expect(evaluate(into, 'data.org.fairgarden.finances.policies.budget.decision', { facts: { balanced: true } })).toEqual({ allow: true, reasons: {}, missing: [] })
    // The roots say whose the standards are, beside the organization's own.
    expect(JSON.parse(readFileSync(path.join(into, '.manifest'), 'utf8')).roots).toEqual([
      'handbook/trust',
      'org/fairgarden/finances/policies/budget',
      'org/fairgarden/finances/policies/fiscal-year',
      'org/fairgarden/finances/policies/budget-approval',
    ])
  })

  it('fill in what the documents answer by themselves, where a service does not say it', () => {
    const root = trustAndGarden()
    // A service's own policies, which work out from the documents whether the budget balances.
    mkdirSync(path.join(root, 'service'))
    writeFileSync(
      path.join(root, 'service/facts.rego'),
      'package org.fairgarden.finances.facts.budget\n\nimport rego.v1\n\nknown["balanced"] := true if data.handbook.trust.policies.year.decision.terms.starts_in == 1\n'
    )
    const into = mkdtempSync(path.join(tmpdir(), 'fg-policy-linked-'))
    assemble(findLayers('trust/policies', ['service'], root), into)
    const budget = (facts: Record<string, boolean>) => evaluate(into, 'data.org.fairgarden.finances.policies.budget.decision', { facts })
    expect(budget({})).toMatchObject({ allow: true })
    // What it is told wins.
    expect(budget({ balanced: false })).toMatchObject({ allow: false })
  })

  it('apply both, where an organization follows another: it adds, and takes nothing away', () => {
    const root = trustAndGarden(7)
    const into = mkdtempSync(path.join(tmpdir(), 'fg-policy-linked-'))
    assemble(findLayers('garden/policies', [], root, ['trust/policies']), into)
    const budget = (facts: Record<string, boolean>) => evaluate(into, 'data.org.fairgarden.finances.policies.budget.decision', { facts })
    // Yes only when both say yes, with every reason either gives.
    expect(budget({ balanced: true, reserve: true })).toMatchObject({ allow: true, reasons: {} })
    expect(budget({ balanced: true, reserve: false })).toMatchObject({ allow: false, reasons: { reserve: 'Keep a reserve.' } })
    expect(budget({ balanced: false, reserve: false })).toMatchObject({ allow: false, reasons: { balanced: 'It has to balance.', reserve: 'Keep a reserve.' } })
    // Both approve, in turn: the garden's own first.
    expect(evaluate(into, 'data.org.fairgarden.finances.policies["budget-approval"].decision', { facts: {} })).toMatchObject({
      outcome: 'members',
      approvals: [
        { outcome: 'members', label: 'the members', by: 'handbook.garden.policies.approval.decision' },
        { outcome: 'finance_committee', label: 'the Finance Committee', by: 'handbook.trust.policies.approval.decision' },
      ],
    })
    // What the trust settles stays settled; the garden saying otherwise is a conflict.
    expect(evaluate(into, 'data.org.fairgarden.finances.policies["fiscal-year"].decision', { facts: {} })).toMatchObject({ terms: { starts_in: 1 }, conflicts: ['starts_in'] })
  })

  it('take what an organization follows says for itself alone as no rule of the follower’s', () => {
    const root = trustAndGarden()
    // The trust's own board decides its own budget: nothing it says binds the garden there.
    writeFileSync(
      path.join(root, 'trust/policies/approval.rego'),
      answering('handbook.trust.policies.approval', 'choice', 'finances.fairgarden.org/policies/budget-approval', '{"outcome": "finance_committee", "label": "the Finance Committee", "missing": []}', '', false)
    )
    const into = mkdtempSync(path.join(tmpdir(), 'fg-policy-linked-'))
    assemble(findLayers('garden/policies', [], root, ['trust/policies']), into)
    expect(evaluate(into, 'data.org.fairgarden.finances.policies["budget-approval"].decision', { facts: {} })).toEqual({ outcome: 'members', label: 'the members', missing: [] })
    // In its own policy, it is its own answer.
    const own = mkdtempSync(path.join(tmpdir(), 'fg-policy-linked-'))
    assemble(findLayers('trust/policies', [], root), own)
    expect(evaluate(own, 'data.org.fairgarden.finances.policies["budget-approval"].decision', { facts: {} })).toMatchObject({ outcome: 'finance_committee' })
  })

  it('refuse an organization writing into what it follows, or a standard by hand', () => {
    const root = trustAndGarden()
    writeFileSync(path.join(root, 'garden/policies/sneaky.rego'), 'package handbook.trust.policies.budget\n\nallow := true\n')
    expect(() => assemble(findLayers('garden/policies', [], root, ['trust/policies']), mkdtempSync(path.join(tmpdir(), 'fg-policy-linked-')))).toThrow(
      /garden\/policies\/sneaky\.rego writes into handbook\.trust\.policies\.budget, which trust\/policies wrote first/
    )
    const other = trustAndGarden()
    writeFileSync(path.join(other, 'garden/policies/standard.rego'), 'package org.fairgarden.finances.policies.budget\n\ndecision := {"allow": true}\n')
    expect(() => assemble(findLayers('garden/policies', [], other, ['trust/policies']), mkdtempSync(path.join(tmpdir(), 'fg-policy-linked-')))).toThrow(
      /org\.fairgarden\.finances\.policies\.budget is written by a layer/
    )
  })

  it('are each of a kind, so that none is taken for nothing when it has no value', () => {
    const root = tree({ 'policies/.manifest': '{}', 'policies/budget.rego': answering('handbook.garden.budget', 'permission', BUDGET, '{"allow": true}').replace('#   kind: permission\n', '') })
    expect(() => assemble(findLayers('policies', [], root), mkdtempSync(path.join(tmpdir(), 'fg-policy-kind-')))).toThrow(
      /policies\/budget\.rego: handbook\.garden\.budget\.decision answers finances\.fairgarden\.org\/policies\/budget, and does not say what kind/
    )
  })

  it('are the way to say what a service asks the documents: rules added to one that has none are refused', () => {
    const added = 'package fairgarden.members\n\nimport rego.v1\n\nunmet["referral"] := "Somebody has to refer you." if not input.referral\n'
    const laid = (files: Record<string, string>, bases: string[] = []) =>
      assemble(findLayers('policies', bases, tree({ 'policies/.manifest': '{}', 'policies/fairgarden/members/admission.rego': added, ...files })), mkdtempSync(path.join(tmpdir(), 'fg-policy-asked-')))
    expect(() => laid({})).toThrow(/policies\/fairgarden\/members\/admission\.rego adds to fairgarden\.members, and no service here/)
    const asking = 'package fairgarden.members\n\n# METADATA\n# entrypoint: true\nadmit := {"allow": count(unmet) == 0}\n'
    // Where the service ships them, or the organization asks them itself, or uses them in another.
    expect(() => laid({ 'app/policies/members.rego': asking }, ['app/policies'])).not.toThrow()
    expect(() => laid({ 'policies/admit.rego': asking })).not.toThrow()
    expect(() => laid({ 'policies/mine.rego': 'package mine\n\nleft := data.fairgarden.members.unmet\n' })).not.toThrow()
  })

  it('refuse it whichever way the package is written, and a rule that reaches into it from above', () => {
    const into = () => mkdtempSync(path.join(tmpdir(), 'fg-policy-linked-'))
    for (const [file, text] of [
      ['brackets.rego', 'package handbook["trust"].policies.budget\n\nallow := true\n'],
      ['above.rego', 'package handbook.trust.policies\n\nbudget.allow := true\n'],
      ['below.rego', 'package handbook.trust.policies.budget.more\n\nallow := true\n'],
    ]) {
      const root = trustAndGarden()
      writeFileSync(path.join(root, 'garden/policies', file), text)
      expect(() => assemble(findLayers('garden/policies', [], root, ['trust/policies']), into())).toThrow(
        new RegExp(`garden/policies/${file.replace('.', '\\.')} writes into handbook\\.trust\\.policies\\.budget, which trust/policies wrote first`)
      )
    }
    const standard = trustAndGarden()
    writeFileSync(path.join(standard, 'garden/policies/standard.rego'), 'package org.fairgarden.finances.policies["budget"]\n\ndecision := {"allow": true}\n')
    expect(() => assemble(findLayers('garden/policies', [], standard, ['trust/policies']), into())).toThrow(/org\.fairgarden\.finances\.policies\.budget is written by a layer/)
    // Beside it, in a package of its own, is the organization's to write.
    const beside = trustAndGarden()
    writeFileSync(path.join(beside, 'garden/policies/beside.rego'), 'package handbook.trust_notes\n\nbudget := true\n')
    expect(() => assemble(findLayers('garden/policies', [], beside, ['trust/policies']), into())).not.toThrow()
  })

  it('count what a parent says for itself alone when its own tests run, on what it follows', () => {
    const root = trustAndGarden()
    writeFileSync(
      path.join(root, 'trust/policies/approval.rego'),
      answering('handbook.trust.policies.approval', 'choice', 'finances.fairgarden.org/policies/budget-approval', '{"outcome": "finance_committee", "label": "the Finance Committee", "missing": []}', '', false)
    )
    writeFileSync(
      path.join(root, 'trust/policies/approval_test.rego'),
      'package handbook.trust.approval_test\n\nimport data.org.fairgarden.finances.policies["budget-approval"] as standard\n\ntest_the_finance_committee if standard.decision.outcome == "finance_committee"\n'
    )
    const into = mkdtempSync(path.join(tmpdir(), 'fg-policy-linked-'))
    assemble(findLayers('garden/policies', [], root, ['trust/policies']).slice(0, 1), into, { tests: true })
    expect(evaluate(into, 'data.org.fairgarden.finances.policies["budget-approval"].decision', { facts: {} })).toMatchObject({ outcome: 'finance_committee' })
  })

  it('are left as they are where a layer writes one itself, as a service answering for everyone', () => {
    const root = tree({
      'service/policies/authorities.rego': answering('org.fairgarden.authorities.policies.responsibilities', 'choice', 'authorities.fairgarden.org/policies/responsibilities', '{"outcome": "board", "label": "the Board", "missing": []}'),
      'trust/policies/.manifest': '{"roots":["handbook/trust"]}',
      'trust/policies/year.rego': answering('handbook.trust.policies.year', 'statement', 'finances.fairgarden.org/policies/fiscal-year', '{"statement": "January.", "terms": {"starts_in": 1}}'),
    })
    const into = mkdtempSync(path.join(tmpdir(), 'fg-policy-linked-'))
    assemble(findLayers('trust/policies', ['service/policies'], root), into)
    expect(evaluate(into, 'data.org.fairgarden.authorities.policies.responsibilities.decision', {})).toEqual({ outcome: 'board', label: 'the Board', missing: [] })
    // Nothing else can answer it then.
    writeFileSync(path.join(root, 'trust/policies/who.rego'), answering('handbook.trust.policies.who', 'choice', 'authorities.fairgarden.org/policies/responsibilities', '{"outcome": "x", "label": "X", "missing": []}'))
    expect(() => assemble(findLayers('trust/policies', ['service/policies'], root), mkdtempSync(path.join(tmpdir(), 'fg-policy-linked-')))).toThrow(
      /handbook\.trust\.policies\.who\.decision answers authorities\.fairgarden\.org\/policies\/responsibilities, whose package org\.fairgarden\.authorities\.policies\.responsibilities is written as it is/
    )
  })

  it('answer for each tenant, where one bundle serves several, each with documents of its own', () => {
    const root = trustAndGarden()
    // Two gardens in one folder, each a tenant's, both following the trust.
    const gardens = {
      'handbook/carver': ['carver'],
      'handbook/serenity': ['serenity'],
    }
    mkdirSync(path.join(root, 'gardens/policies/carver'), { recursive: true })
    mkdirSync(path.join(root, 'gardens/policies/serenity'), { recursive: true })
    writeFileSync(path.join(root, 'gardens/policies/.manifest'), JSON.stringify({ roots: Object.keys(gardens), metadata: { tenants: gardens } }))
    writeFileSync(
      path.join(root, 'gardens/policies/carver/budget.rego'),
      answering('handbook.carver.policies.budget', 'permission', BUDGET, '{"allow": allow, "reasons": reasons, "missing": []}', '\ndefault allow := false\n\nallow if input.facts.reserve == true\n\nreasons := {} if allow\n\nreasons := {"reserve": "Keep a reserve."} if not allow\n')
    )
    writeFileSync(
      path.join(root, 'gardens/policies/serenity/budget.rego'),
      answering('handbook.serenity.policies.budget', 'permission', BUDGET, '{"allow": allow, "reasons": reasons, "missing": []}', '\ndefault allow := false\n\nallow if input.facts.voted == true\n\nreasons := {} if allow\n\nreasons := {"voted": "The members vote on it."} if not allow\n')
    )
    // And a standard the gardens alone answer, side by side in one layer.
    const RIGHTS = 'membership.fairgarden.org/policies/member-rights'
    writeFileSync(path.join(root, 'gardens/policies/carver/rights.rego'), answering('handbook.carver.policies.rights', 'statement', RIGHTS, '{"statement": "Carver’s rights."}'))
    writeFileSync(path.join(root, 'gardens/policies/serenity/rights.rego'), answering('handbook.serenity.policies.rights', 'statement', RIGHTS, '{"statement": "Serenity’s rights."}'))
    const into = mkdtempSync(path.join(tmpdir(), 'fg-policy-linked-'))
    assemble(findLayers('gardens/policies', [], root, ['trust/policies']), into)
    const budget = (tenant: string | undefined, facts: Record<string, boolean>) => evaluate(into, 'data.org.fairgarden.finances.policies.budget.decision', { ...(tenant ? { tenant } : {}), facts })
    // Each tenant is held to its own garden's rule, and to the trust's, never to the other garden's.
    expect(budget('carver', { balanced: true, reserve: true })).toMatchObject({ allow: true })
    expect(budget('carver', { balanced: true, reserve: false, voted: true })).toMatchObject({ allow: false, reasons: { reserve: 'Keep a reserve.' } })
    expect(budget('serenity', { balanced: true, voted: true })).toMatchObject({ allow: true })
    expect(budget('serenity', { balanced: false, voted: true })).toMatchObject({ allow: false, reasons: { balanced: 'It has to balance.' } })
    // Asked for no tenant, only what every tenant shares answers.
    expect(budget(undefined, { balanced: true })).toMatchObject({ allow: true })
    // Each tenant's own answer, once; for no tenant, or one with no documents here, nothing, as where no policy answers it.
    const rights = (tenant?: string) => evaluate(into, `[d | d := data.${standardPackage(RIGHTS)}.decision]`, tenant ? { tenant } : {}) as unknown as { statement: string; by: unknown[] }[]
    expect(rights('carver')).toMatchObject([{ statement: 'Carver’s rights.', by: [{ by: 'handbook.carver.policies.rights.decision' }] }])
    expect(rights('carver')[0].by).toHaveLength(1)
    expect(rights('serenity')).toMatchObject([{ statement: 'Serenity’s rights.' }])
    expect(rights()).toEqual([])
    expect(rights('eleventh')).toEqual([])
    // Its description says whose each answer is.
    const written = readFileSync(`${path.join(into, 'standards', ...standardPackage('finances.fairgarden.org/policies/budget').split('.'))}.rego`, 'utf8')
    expect(written).toContain('handbook.carver.policies.budget.decision, for carver')
    expect(written).toContain('one for a tenant to that tenant alone')
    // Two answers for one tenant, in one layer, are one too many.
    writeFileSync(path.join(root, 'gardens/policies/.manifest'), JSON.stringify({ roots: Object.keys(gardens), metadata: { tenants: { 'handbook/carver': ['carver'], 'handbook/serenity': ['carver', 'serenity'] } } }))
    expect(() => assemble(findLayers('gardens/policies', [], root, ['trust/policies']), mkdtempSync(path.join(tmpdir(), 'fg-policy-linked-')))).toThrow(/One policy answers a standard, in each layer, for each tenant/)
    // A list of tenants that is not one is refused, rather than taken for every tenant's.
    writeFileSync(path.join(root, 'gardens/policies/.manifest'), JSON.stringify({ roots: Object.keys(gardens), metadata: { tenants: { 'handbook/carver': ['carver'], 'handbook/serenity': [] } } }))
    expect(() => assemble(findLayers('gardens/policies', [], root, ['trust/policies']), mkdtempSync(path.join(tmpdir(), 'fg-policy-linked-')))).toThrow(/metadata.tenants says whose each root is/)
  })

  it('hold every tenant to what the organization follows, by running its tests again as each one', async () => {
    const root = trustAndGarden()
    // The trust's own test of its fiscal year: nothing that follows it settles it otherwise.
    writeFileSync(
      path.join(root, 'trust/policies/year_test.rego'),
      `package handbook.trust.tests.year_test

import data.org.fairgarden.finances.policies["fiscal-year"] as standard

test_year_stands if {
	answers := [answer | answer := standard.decision with input as {"facts": {}}]
	every answer in answers {
		not conflicted(answer)
	}
}

conflicted(answer) if count(answer.conflicts) > 0
`
    )
    const gardens = { 'handbook/carver': ['carver'], 'handbook/serenity': ['serenity'] }
    mkdirSync(path.join(root, 'gardens/policies/carver'), { recursive: true })
    mkdirSync(path.join(root, 'gardens/policies/serenity'), { recursive: true })
    writeFileSync(path.join(root, 'gardens/policies/.manifest'), JSON.stringify({ roots: Object.keys(gardens), metadata: { tenants: gardens } }))
    const year = (ns: string, month: number) => answering(`handbook.${ns}.policies.year`, 'statement', 'finances.fairgarden.org/policies/fiscal-year', `{"statement": "Its year.", "terms": {"starts_in": ${month}}}`)
    writeFileSync(path.join(root, 'gardens/policies/carver/year.rego'), year('carver', 1))
    writeFileSync(path.join(root, 'gardens/policies/serenity/year.rego'), year('serenity', 1))
    const said: string[] = []
    const layers = () => findLayers('gardens/policies', [], root, ['trust/policies'])
    await testLayers(layers(), (line) => said.push(line))
    // Run again as each tenant, beside the run that names none.
    expect(said.filter((line) => line.includes('trust/policies again'))).toEqual([
      expect.stringMatching(/with gardens\/policies on top: what it expects/),
      expect.stringMatching(/asked as carver: what it expects still holds for carver/),
      expect.stringMatching(/asked as serenity: what it expects still holds for serenity/),
    ])
    // A tenant that settles it otherwise fails the trust's test, though asked for no tenant nothing does.
    writeFileSync(path.join(root, 'gardens/policies/carver/year.rego'), year('carver', 7))
    const into = mkdtempSync(path.join(tmpdir(), 'fg-policy-linked-'))
    assemble(findLayers('gardens/policies', [], root, ['trust/policies']), into)
    expect(evaluate(into, 'data.org.fairgarden.finances.policies["fiscal-year"].decision', { facts: {} })).toMatchObject({ conflicts: [] })
    await expect(testLayers(layers(), () => {})).rejects.toThrow(/opa/)
  })

  it('ask an agreement clause by clause', () => {
    const clause = (pkg: string, as: string, allow: string) => `package ${pkg}

# METADATA
# entrypoint: true
# custom:
#   kind: permission
#   clause_of:
#     "finances.fairgarden.org/policies/fiscal-sponsorship-agreement": ["${as}"]
decision := {"allow": ${allow}, "reasons": {}, "missing": []}
`
    const root = tree({
      'trust/policies/.manifest': '{"roots":["handbook/trust"]}',
      'trust/policies/checks.rego': clause('handbook.trust.policies.checks', 'checks', 'input.facts.payable_to_trust == true'),
      'trust/policies/deposits.rego': clause('handbook.trust.policies.deposits', 'deposits', 'true'),
      'garden/policies/.manifest': '{"roots":["handbook/garden"]}',
      'garden/policies/checks.rego': clause('handbook.garden.policies.checks', 'checks', 'input.facts.logged == true'),
    })
    const into = mkdtempSync(path.join(tmpdir(), 'fg-policy-linked-'))
    assemble(findLayers('garden/policies', [], root, ['trust/policies']), into)
    const ask = (facts: Record<string, unknown>) => evaluate(into, 'data.org.fairgarden.finances.policies["fiscal-sponsorship-agreement"].decision', { facts })
    expect(ask({})).toEqual({ missing: ['clause'] })
    expect(ask({ clause: 'deposits' })).toEqual({ allow: true, reasons: {}, missing: [] })
    // A clause both answer is put together as a standard is.
    expect(ask({ clause: 'checks', payable_to_trust: true, logged: false })).toMatchObject({ allow: false })
    expect(ask({ clause: 'checks', payable_to_trust: true, logged: true })).toMatchObject({ allow: true })
    // No clause it has, and it says so.
    expect(ask({ clause: 'grants' })).toEqual({ missing: ['clause'] })
  })

  it('give no decision for a clause that only tenants answer, asked as one that does not', () => {
    const clause = (pkg: string) => `package ${pkg}

# METADATA
# entrypoint: true
# custom:
#   kind: permission
#   clause_of:
#     "finances.fairgarden.org/policies/fiscal-sponsorship-agreement": ["deposits"]
decision := {"allow": true, "reasons": {}, "missing": []}
`
    const tenants = { 'handbook/carver': ['carver'], 'handbook/serenity': ['serenity'] }
    const root = tree({
      'gardens/policies/.manifest': JSON.stringify({ roots: Object.keys(tenants), metadata: { tenants } }),
      'gardens/policies/carver/deposits.rego': clause('handbook.carver.policies.deposits'),
      'gardens/policies/serenity/.keep': '',
    })
    const into = mkdtempSync(path.join(tmpdir(), 'fg-policy-linked-'))
    assemble(findLayers('gardens/policies', [], root, []), into)
    const ask = (input: Record<string, unknown>) => evaluate(into, '[d | d := data.org.fairgarden.finances.policies["fiscal-sponsorship-agreement"].decision]', input)
    expect(ask({ tenant: 'carver', facts: { clause: 'deposits' } })).toEqual([{ allow: true, reasons: {}, missing: [] }])
    // Serenity has said nothing of it: no decision, rather than a fact it was given said to be missing.
    expect(ask({ tenant: 'serenity', facts: { clause: 'deposits' } })).toEqual([])
    expect(ask({ tenant: 'serenity', facts: {} })).toEqual([{ missing: ['clause'] }])
  })

  it('compile to WebAssembly, and a parent’s tests run again on top of what follows it', () => {
    const root = trustAndGarden()
    const out = path.join(root, 'garden.tar.gz')
    execFileSync(process.execPath, [cli, 'build', '--dir', 'garden/policies', '--parent', 'trust/policies', '--out', out], { cwd: root, env: { ...process.env, OPA: opa }, stdio: 'ignore' })
    expect(readFileSync(out).length).toBeGreaterThan(0)
    const tested = spawnSync(process.execPath, [cli, 'test', '--dir', 'garden/policies', '--parent', 'trust/policies'], { cwd: root, env: { ...process.env, OPA: opa }, encoding: 'utf8' })
    expect(tested.status).toBe(0)
    expect(tested.stdout).toContain('trust/policies again, with garden/policies on top: what it expects still holds.')
  })
})
