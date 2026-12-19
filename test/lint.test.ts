import { spawnSync } from 'node:child_process'
import { cpSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { findLayers } from '../src/layers.ts'
import { describeProblems, lintLayers, regalConfigFor } from '../src/lint.ts'
import { hasOpa } from './helpers/bundles.ts'

const hasRegal = spawnSync(process.env.REGAL ?? 'regal', ['version']).status === 0

const tree = (files: Record<string, string>) => {
  const root = mkdtempSync(path.join(tmpdir(), 'fg-policy-lint-'))
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(root, name)), { recursive: true })
    writeFileSync(path.join(root, name), text)
  }
  return root
}

/** A service's rules, with what Regal would say about them, and an organization's on top. */
const BASE = {
  'apps/id/policies/id.rego': `# METADATA
# title: What is shared
# entrypoint: true
package example.id

release := {"scopes": [scope | some scope in input.scopes; not scope in kept]}

kept := {scope | some scope, _ in withheld}
`,
  'policies/.manifest': '{"roots":["example"]}',
}

const CONFIG = `rules:
  idiomatic:
    directory-package-mismatch:
      level: ignore
`

describe.skipIf(!hasOpa || !hasRegal)('linting', () => {
  it("judges only the organization's own files, reading the layers beneath for what they refer to", async () => {
    const root = tree({
      ...BASE,
      '.regal/config.yaml': CONFIG,
      'policies/example/id.rego': `package example.id

withheld["secret"] := "Nobody gets the secret." if "secret" in input.scopes

secrets := {name | some name, _ in withheld}
`,
    })
    const { problems, config } = await lintLayers(findLayers('policies', ['apps/*/policies'], root), { cwd: root })
    expect(config).toBe(path.join(root, '.regal/config.yaml'))
    // The service's own `kept` is the same shape, but it is the service's to fix.
    expect(problems.map(({ file, row, rule, level }) => ({ file, row, rule, level }))).toEqual([
      { file: 'policies/example/id.rego', row: 5, rule: 'idiomatic/prefer-set-or-object-rule', level: 'error' },
      { file: 'policies/example/id.rego', row: 5, rule: 'idiomatic/use-object-keys', level: 'error' },
    ])
    const described = describeProblems(problems).split('\n')
    expect(described[1]).toMatch(/^policies\/example\/id\.rego:5:\d+ {2}error {2}Prefer to use `object\.keys` {2}idiomatic\/use-object-keys$/)
    expect(described.at(-3)).toMatch(/^idiomatic\/use-object-keys: https:\/\/\S+$/)
    expect(described.at(-1)).toBe('2 errors in 1 file.')
  })

  it("reads the repository's configuration and the rules beside it, as an editor's Regal does", async () => {
    const root = tree({
      ...BASE,
      'policies/example/id.rego': 'package example.id\n\nwithheld["secret"] := "No." if "secret" in input.scopes\n',
    })
    // Without one, Regal's rules as they come: an organization's file adds to the service's package, wherever it is.
    expect(regalConfigFor(path.join(root, 'policies'))).toBeUndefined()
    let { problems } = await lintLayers(findLayers('policies', ['apps/*/policies'], root), { cwd: root })
    expect(problems.map((problem) => problem.rule)).toEqual(['idiomatic/directory-package-mismatch'])

    mkdirSync(path.join(root, '.regal/rules'), { recursive: true })
    writeFileSync(path.join(root, '.regal/config.yaml'), CONFIG)
    writeFileSync(
      path.join(root, '.regal/rules/secrets.rego'),
      `# METADATA
# description: Say what is withheld in a setting, not in the rules
package custom.regal.rules.organization["no-secrets-in-rules"]

import data.regal.result

report contains violation if {
	some rule in input.rules
	rule.head.ref[0].value == "withheld"
	violation := result.fail(rego.metadata.chain(), result.location(rule))
}
`
    )
    ;({ problems } = await lintLayers(findLayers('policies', ['apps/*/policies'], root), { cwd: root }))
    expect(problems.map((problem) => problem.rule)).toEqual(['organization/no-secrets-in-rules'])
  })

  it('holds each decision to saying what it is, by the rule fg-policy ships', async () => {
    const root = tree({
      ...BASE,
      '.regal/config.yaml': CONFIG,
      'policies/example/id.rego': 'package example.id\n\nwithheld["secret"] := "No." if "secret" in input.scopes\n',
      'policies/example/tools.rego': `# METADATA
# title: Tools
package example.tools

# METADATA
# title: Who may borrow a tool
# entrypoint: true
borrow := {"allow": true}
`,
    })
    // As \`fg-dist policy setup\` copies it.
    cpSync(path.resolve(import.meta.dirname, '../regal/rules'), path.join(root, '.regal/rules/policy'), { recursive: true })
    const { problems } = await lintLayers(findLayers('policies', ['apps/*/policies'], root), { cwd: root })
    expect(problems.map(({ file, row, rule, message }) => ({ file, row, rule, message }))).toEqual([
      { file: 'policies/example/tools.rego', row: 8, rule: 'policy/decision-described', message: 'The decision borrow has no description, which members read on the policy page' },
    ])
  })

  it("holds the organization's files to opa's strict mode, but not the services'", async () => {
    const root = tree({
      ...BASE,
      '.regal/config.yaml': CONFIG,
      'apps/id/policies/unused.rego': 'package example.unused\n\nimport data.example.id\n\nx := 1\n',
      'policies/example/id.rego': 'package example.id\n\nimport data.example.unused\n\nwithheld["secret"] := "No." if "secret" in input.scopes\n',
    })
    const { problems } = await lintLayers(findLayers('policies', ['apps/*/policies'], root), { cwd: root })
    expect(problems).toContainEqual(
      expect.objectContaining({ file: 'policies/example/id.rego', row: 3, rule: 'opa/rego_compile_error', message: 'import data.example.unused unused' })
    )
    expect(problems.filter((problem) => problem.file.startsWith('apps/'))).toEqual([])
  })

  it('stops at anything that does not compile, in any layer', async () => {
    const root = tree({
      ...BASE,
      '.regal/config.yaml': CONFIG,
      'apps/id/policies/broken.rego': 'package example.broken\n\nx := y\n',
      'policies/example/id.rego': 'package example.id\n\nwithheld["secret"] := "No." if "secret" in input.scopes\n',
    })
    const { problems } = await lintLayers(findLayers('policies', ['apps/*/policies'], root), { cwd: root })
    expect(problems).toEqual([
      expect.objectContaining({ file: 'apps/id/policies/broken.rego', row: 3, rule: 'opa/rego_unsafe_var_error', level: 'error' }),
    ])
  })
})
