import { parse } from 'yaml'
import { packageNamed, pathOf, segmentsOf } from './packages.ts'

/**
 * Standards: questions every organization's policy answers in the same place,
 * so that a service can ask any of them, as `finances.fairgarden.org/policies/budget`
 * at `data.org.fairgarden.finances.policies.budget.decision`. A policy says
 * which one it answers in its decision's METADATA, beside the rest of what it
 * is, and nowhere else:
 *
 * ```rego
 * # METADATA
 * # entrypoint: true
 * # custom:
 * #   kind: permission
 * #   standard: "finances.fairgarden.org/policies/budget"
 * decision := …
 * ```
 *
 * The build writes each standard's package from what says so, in every layer.
 * One answer is the standard's answer as it is. Where an organization follows
 * another, what that one says binds it only where it says so, beside the
 * standard, as `binds_followers: true`: a land trust's policy on its gardens'
 * budgets binds each garden, and its own board's rules bind nobody else. Each
 * clause of an agreement binds the one it is with. Where both answer, both
 * apply: the organization can add to what the one it follows says, and never
 * take from it.
 *
 * - **A permission** is yes only when every answer is yes. Each answer's
 *   reasons and missing facts are the standard's.
 * - **A choice**, who decides, is everyone's who answers, in turn: the
 *   organization's own first, then each it follows, nearest first, as
 *   `approvals`. Its `outcome` is the first to decide, once nothing is missing.
 * - **What a policy settles**, its `terms`, is settled by the furthest that
 *   settles it. One that says otherwise further down is listed in `conflicts`,
 *   which an organization's tests keep empty.
 *
 * A clause of a standard agreement, as a land trust's license with each
 * garden, says which agreement and what it is asked as, under `clause_of`; the
 * agreement's package asks the clause named by the `clause` fact.
 */

/** `finances.fairgarden.org/policies/budget`: a domain, and what it is there. */
export const STANDARD_NAME = /^[a-z0-9-]+(\.[a-z0-9-]+)+\/policies\/[a-z0-9-]+$/

/** The package a standard is asked at: `finances.fairgarden.org/policies/fiscal-year` is `org.fairgarden.finances.policies["fiscal-year"]`. */
export const standardPackage = (name: string): string => packageNamed(standardSegments(name))

const standardSegments = (name: string): string[] => {
  const [host, ...rest] = name.split('/')
  return [...host.split('.').reverse(), ...rest]
}

/**
 * Where the facts of a standard that an organization's documents answer by
 * themselves are: `known` in `org.fairgarden.finances.facts.budget` for the
 * standard `finances.fairgarden.org/policies/budget`, each by the fact's id. A
 * service's own policies keep them there, worked out from what each
 * organization's documents say; each fills in a fact the service was not
 * told, and what it is told wins.
 */
export const factsPackage = (name: string): string => packageNamed(standardSegments(name).map((segment, index) => (index === 3 && segment === 'policies' ? 'facts' : segment)))

/** The kinds of decision whose answers can be put together. */
const KINDS = ['permission', 'choice', 'statement'] as const
type Kind = (typeof KINDS)[number]

export interface Annotated {
  /** The package it is in. */
  pkg: string
  /** The rule the METADATA is on. */
  rule: string
  annotation: Record<string, unknown>
}

const isRecord = (value: unknown): value is Record<string, unknown> => Boolean(value) && typeof value === 'object' && !Array.isArray(value)

/** A rule's name, from the first line of its head: `default decision := …` is `decision`. */
const RULE_HEAD = /^(?:default\s+)?([A-Za-z_][A-Za-z0-9_]*)/

/** Words that start a line of Rego at its left edge and are no rule. */
const NOT_RULES = new Set(['package', 'import', 'default'])

/**
 * Every rule's METADATA in a Rego file, as YAML, with the package it is in.
 * Read as `opa fmt` writes Rego: each block right above what it describes.
 */
export const annotationsIn = (text: string): { pkg?: string; heads: string[]; annotated: Annotated[] } => {
  const lines = text.replace(/\r\n?/g, '\n').split('\n')
  let pkg: string | undefined
  const heads = new Set<string>()
  const annotated: Annotated[] = []
  for (let at = 0; at < lines.length; at += 1) {
    const line = lines[at]
    // As Rego reads its name, whichever way it is written: `handbook["trust"].policies` is `handbook.trust.policies`.
    const declared = /^package\s+(.+?)\s*(?:#.*)?$/.exec(line)
    if (declared) {
      pkg = packageNamed(segmentsOf(declared[1]))
      continue
    }
    const head = RULE_HEAD.exec(line)?.[1]
    if (head && !NOT_RULES.has(head)) heads.add(head)
    if (line.trim() !== '# METADATA') continue
    const yaml: string[] = []
    let next = at + 1
    for (; next < lines.length && lines[next].startsWith('#'); next += 1) yaml.push(lines[next].startsWith('# ') ? lines[next].slice(2) : lines[next].slice(1))
    at = next - 1
    const target = lines[next] ?? ''
    if (target.startsWith('package ')) continue
    const rule = RULE_HEAD.exec(target)?.[1]
    if (!pkg || !rule) continue
    let annotation: unknown
    try {
      annotation = parse(yaml.join('\n'), { schema: 'core', maxAliasCount: 0, prettyErrors: false })
    } catch {
      // opa says what is wrong with it, when it compiles it.
      continue
    }
    if (isRecord(annotation)) annotated.push({ pkg, rule, annotation })
  }
  return { pkg, heads: [...heads], annotated }
}

export interface Answer {
  /** The standard it answers, or the agreement it is a clause of. */
  name: string
  /** What the clause is asked as, in the agreement. */
  as?: string
  pkg: string
  rule: string
  kind?: string
  title?: string
  /** Which layer it is in: its place among them, bases first. */
  layer: number
  /**
   * The tenants it answers for, where the bundle serves several, each with
   * documents of its own: asked with `tenant` in its input, a standard takes
   * only the answers of that tenant's documents, beside those every tenant
   * shares. None, for every tenant.
   */
  tenants?: readonly string[]
}

/**
 * Which tenants each root of a bundle's packages answers for, as its
 * `.manifest` says under `metadata.tenants`: `{"handbook/carver": ["carver"]}`.
 */
export type Tenancy = Readonly<Record<string, readonly string[]>>

/** The tenants a package answers for, by the root it is under; none, for every tenant. */
export const tenantsOf = (tenancy: Tenancy | undefined, pkg: string): readonly string[] | undefined => {
  if (!tenancy) return undefined
  const at = pathOf(pkg)
  const root = Object.keys(tenancy)
    .filter((candidate) => at === candidate || at.startsWith(`${candidate}/`))
    .sort((a, b) => b.length - a.length)[0]
  return root === undefined ? undefined : tenancy[root]
}

/** Whether a manifest's `metadata.tenants` says whose each root is. */
export const isTenancy = (value: unknown): value is Tenancy =>
  isRecord(value) && Object.values(value).every((tenants) => Array.isArray(tenants) && tenants.length > 0 && tenants.every((tenant) => typeof tenant === 'string' && tenant.length > 0))

/**
 * A manifest's `metadata.tenants`, where it says any: refused where it says
 * something else, rather than passed over, so that no root is taken to be
 * every tenant's by a slip.
 */
export const tenancyIn = (value: unknown): Tenancy | undefined => {
  if (value === undefined) return undefined
  if (!isTenancy(value)) throw new LinkError('The .manifest\'s metadata.tenants says whose each root is: {"handbook/<namespace>": ["<tenant>", …]}, each with at least one tenant.')
  return value
}

/** Whether two answers could both be asked for one tenant: one for every tenant meets any. */
const overlap = (a: readonly string[] | undefined, b: readonly string[] | undefined) => !a || !b || a.some((tenant) => b.includes(tenant))

/** The test that the tenant asking is one an answer is for, where it is for some. */
const forTenants = (tenants: readonly string[] | undefined) => (tenants ? `object.get(given, "tenant", null) in {${tenants.map((tenant) => JSON.stringify(tenant)).join(', ')}}` : undefined)

/** A file of Rego in a layer, as it is laid out. */
export interface RegoText {
  layer: number
  /** A parent's answers bind only where they say so: see above. */
  role?: 'base' | 'parent' | 'organization'
  /** Where it is, for saying so. */
  file: string
  text: string
}

export class LinkError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'LinkError'
  }
}

/** Every answer to a standard, and every clause of an agreement, in the layers' Rego. */
export const answersIn = (files: readonly RegoText[], tenancy?: Tenancy): { standards: Map<string, Answer[]>; agreements: Map<string, Answer[]> } => {
  const standards = new Map<string, Answer[]>()
  const agreements = new Map<string, Answer[]>()
  for (const { layer, role, file, text } of files) {
    for (const { pkg, rule, annotation } of annotationsIn(text).annotated) {
      const custom = isRecord(annotation.custom) ? annotation.custom : {}
      if (annotation.entrypoint !== true) continue
      const tenants = tenantsOf(tenancy, pkg)
      const said = { pkg, rule, layer, ...(typeof custom.kind === 'string' ? { kind: custom.kind } : {}), ...(typeof annotation.title === 'string' ? { title: annotation.title } : {}), ...(tenants ? { tenants } : {}) }
      // What an organization followed says for itself alone is not the follower's standard.
      if (custom.standard !== undefined && !(role === 'parent' && custom.binds_followers !== true)) {
        if (typeof custom.standard !== 'string' || !STANDARD_NAME.test(custom.standard)) {
          throw new LinkError(`${file}: ${pkg}.${rule} answers ${JSON.stringify(custom.standard)}, which is not the name of a standard, as finances.fairgarden.org/policies/budget.`)
        }
        const name = custom.standard
        // Unsaid, a permission whose rule has no value would be taken for a policy that says nothing, and the service's own rule would answer.
        if (!KINDS.includes(custom.kind as Kind)) {
          throw new LinkError(`${file}: ${pkg}.${rule} answers ${name}, and does not say what kind of answer it is: give its custom.kind as one of ${KINDS.join(', ')}.`)
        }
        const others = standards.get(name) ?? []
        // One policy answers a standard in each layer, for each tenant: tenants' own documents, side by side, each answer for theirs.
        const twice = others.find((other) => other.layer === layer && overlap(other.tenants, tenants))
        if (twice) throw new LinkError(`${file}: ${pkg}.${rule} and ${twice.pkg}.${twice.rule} both answer ${name}. One policy answers a standard, in each layer, for each tenant.`)
        standards.set(name, [...others, { name, ...said }])
      }
      if (isRecord(custom.clause_of)) {
        for (const [name, asked] of Object.entries(custom.clause_of)) {
          if (!STANDARD_NAME.test(name) || !Array.isArray(asked)) throw new LinkError(`${file}: ${pkg}.${rule} is a clause of ${JSON.stringify(name)}, which is not the name of an agreement.`)
          for (const as of asked) {
            if (typeof as !== 'string' || as.length === 0) throw new LinkError(`${file}: ${pkg}.${rule} is asked as ${JSON.stringify(as)} in ${name}: give the standard it fills, or its id.`)
            agreements.set(name, [...(agreements.get(name) ?? []), { name, as, ...said }])
          }
        }
      }
    }
  }
  for (const name of standards.keys()) {
    if (agreements.has(name)) throw new LinkError(`${name} is answered both as a standard and as an agreement of clauses: it can only be one.`)
  }
  return { standards, agreements }
}

const regoString = (value: string) => JSON.stringify(value)
const yamlString = (value: string) => JSON.stringify(value)

/** Imports in the order `opa fmt` keeps them: by what is imported, a part at a time, whether after a dot or in brackets. */
const sortedImports = (lines: string[]) =>
  [...lines].sort((a, b) => {
    const [pa, pb] = [a, b].map((line) => segmentsOf(line.split(' ')[1]))
    for (let at = 0; at < Math.min(pa.length, pb.length); at += 1) if (pa[at] !== pb[at]) return pa[at] < pb[at] ? -1 : 1
    return pa.length - pb.length
  })

/** What a permission is where the policy that answers it does not. */
const NO_ANSWER = '{"allow": false, "reasons": {"no-answer": "The policy has no answer to what it was told."}, "missing": []}'

/** Who answers, as a list for its description: "a, b and c". */
const listed = (items: readonly string[]) => (items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')} and ${items.at(-1)}`)

/**
 * A standard's package, answered by `answers`, bases first. One answer is the
 * standard's as it is; several are put together by their kind.
 */
export const standardRego = (pkg: string, name: string, answers: readonly Answer[], about = `The standard ${name}`, asking?: string): string => {
  const ordered = [...answers].sort((a, b) => a.layer - b.layer)
  const kinds = [...new Set(ordered.map((answer) => answer.kind))]
  if (ordered.length > 1 && (kinds.length > 1 || !KINDS.includes(kinds[0] as Kind))) {
    throw new LinkError(
      `${name} is answered by ${listed(ordered.map((answer) => `${answer.pkg}.${answer.rule}${answer.kind ? ` (${answer.kind})` : ''}`))}: answers can only be put together when each says, as its custom.kind, that it is the same one of ${KINDS.join(', ')}.`
    )
  }
  const kind = kinds[0]
  const alias = (index: number) => `answer_${index + 1}`
  const by = (answer: Answer) => `${answer.pkg}.${answer.rule}`
  // Whether some answer for some tenants only. Where their titles differ, each tenant's is named; the furthest answer that is everybody's names it first.
  const tenanted = ordered.some((answer) => answer.tenants)
  const forWhom = (answer: Answer) => (answer.tenants ? `${by(answer)}, for ${listed(answer.tenants)}` : by(answer))
  const titles = [...new Set(ordered.filter((answer) => answer.tenants && answer.title).map((answer) => answer.title))]
  const title =
    ordered.find((answer) => !answer.tenants && answer.title)?.title ??
    (titles.length > 1 ? listed(ordered.filter((answer) => answer.title).map((answer) => `${answer.title} (${listed(answer.tenants ?? [])})`)) : undefined) ??
    ordered.find((answer) => answer.title)?.title ??
    name
  const head = [
    '# METADATA',
    `# title: ${yamlString(title)}`,
    '# description: |-',
    ordered.length === 1
      ? `#   ${about}, as ${forWhom(ordered[0])} answers it. Written by the build, from the METADATA of the policy that says so.`
      : tenanted
        ? `#   ${about}, as each policy that answers it says, the furthest first: ${listed(ordered.map(forWhom))}. Each applies to whom it is for, one for a tenant to that tenant alone; the ones that follow others can add to what those say, and never take from it. Written by the build, from the METADATA of the policies that say so.`
        : `#   ${about}, as each policy that answers it says, the furthest first: ${listed(ordered.map(by))}. Each applies; the ones that follow others can add to what those say, and never take from it. Written by the build, from the METADATA of the policies that say so.`,
    '# custom:',
    `#   standard: ${yamlString(name)}`,
    `#   answered_by: [${ordered.map((answer) => yamlString(by(answer))).join(', ')}]`,
    `package ${pkg}`,
    '',
    ...sortedImports(['import rego.v1', ...ordered.map((answer, index) => `import data.${answer.pkg} as ${alias(index)}`)]),
    '',
  ]
  const entry = ['# METADATA', `# title: ${yamlString(title)}`, '# entrypoint: true', '# custom:', ...(kind ? [`#   kind: ${kind}`] : []), `#   standard: ${yamlString(name)}`]
  // What it is told, with what the documents answer by themselves where it was not told that.
  const told = [
    `# What it is told, and any fact it was not told that the documents answer by themselves: see ${factsPackage(name)}.`,
    'default worked_out := {}',
    '',
    `worked_out := data.${factsPackage(name)}.known`,
    '',
    ...(asking === undefined
      ? ['default given := {}', '', 'given := input if is_object(input)', '']
      : [
          `# Asked as ${asking} where a question names no tenant: a parent's tests, run again as each tenant.`,
          `default given := {"tenant": ${JSON.stringify(asking)}}`,
          '',
          `given := object.union({"tenant": ${JSON.stringify(asking)}}, input) if is_object(input)`,
          '',
        ]),
    'told := object.union(given, {"facts": object.union(worked_out, object.get(given, "facts", {}))})',
    '',
  ]
  const guarded = (answer: Answer, index: number) => {
    const asked = `answer := ${alias(index)}.${answer.rule} with input as told`
    const tenants = forTenants(answer.tenants)
    return tenants ? `{\n\t${tenants}\n\t${asked}\n}` : asked
  }
  if (ordered.length === 1) {
    // A policy whose rule has nothing to say to what it was told has not said yes: nor is that the same as no policy at all.
    const forWhich = forTenants(ordered[0].tenants)
    const otherwise = kind === 'permission' ? [` else := ${NO_ANSWER}${forWhich ? ` if ${forWhich}` : ''}`] : []
    return [...head, ...told, ...entry, `decision := answer if ${tenanted || otherwise.length === 0 ? guarded(ordered[0], 0) : `{\n\t${guarded(ordered[0], 0)}\n}`}${otherwise.join('')}`, ''].join('\n')
  }

  // Each layer once: tenants' answers can share one.
  const layers = [...new Set(ordered.map((answer) => answer.layer + 1))]
  // Where every answer is some tenants' only, a tenant none is for, or none, is answered nothing: as where no policy answers it.
  const forSome = ordered.every((answer) => answer.tenants) ? ' if count(applying) > 0' : ''
  // Where some answer for some tenants only, how many apply depends on the tenant asking.
  const body = [
    ...told,
    ...(tenanted
      ? [
          '# Which answers apply to the tenant asking: those every tenant shares, and its own.',
          ...ordered.flatMap((answer, index) => [`applying contains ${index + 1}${answer.tenants ? ` if ${forTenants(answer.tenants)}` : ''}`, '']),
        ]
      : []),
    '# Each answer, with the layer it is in: the further the policy, the lower its number.',
    ...ordered.flatMap((answer, index) => [
      `answers contains {"layer": ${answer.layer + 1}, "by": ${regoString(by(answer))}, "decision": answer} if ${guarded(answer, index)}`,
      '',
    ]),
    '# Every answer, the furthest first.',
    `by := [a | some layer in [${layers.join(', ')}]; some a in answers; a.layer == layer]`,
    '',
    '# What any answer is missing.',
    'missing := sort({id | some a in answers; some id in object.get(a.decision, "missing", [])})',
    '',
    '# What each settles is settled by the furthest that settles it.',
    'term_layers[id] := min({b.layer | some b in answers; id in object.keys(object.get(b.decision, "terms", {}))}) if {',
    '\tsome a in answers',
    '\tsome id, _ in object.get(a.decision, "terms", {})',
    '}',
    '',
    'terms[id] := value if {',
    '\tsome a in answers',
    '\tsome id, layer in term_layers',
    '\ta.layer == layer',
    '\tvalue := object.get(a.decision, "terms", {})[id]',
    '}',
    '',
    '# What one that follows another settles otherwise: the organization’s tests keep it empty.',
    'conflicts contains id if {',
    '\tsome a in answers',
    '\tsome b in answers',
    '\ta.layer < b.layer',
    '\tsome id, value in object.get(a.decision, "terms", {})',
    '\tobject.get(b.decision, "terms", {})[id] != value',
    '}',
    '',
  ]
  if (kind === 'permission') {
    body.push(
      '# Yes only when every one answers, and every answer is yes.',
      'default allow := false',
      '',
      'allow if {',
      `\tcount(answers) == ${tenanted ? 'count(applying)' : ordered.length}`,
      '\tevery a in answers {',
      '\t\ta.decision.allow == true',
      '\t}',
      '}',
      '',
      '# Each reason anything stands in the way, as the furthest that gives it says it.',
      'reason_layers[id] := min({b.layer | some b in answers; id in object.keys(object.get(b.decision, "reasons", {}))}) if {',
      '\tsome a in answers',
      '\tsome id, _ in object.get(a.decision, "reasons", {})',
      '}',
      '',
      'reasons[id] := words if {',
      '\tsome a in answers',
      '\tsome id, layer in reason_layers',
      '\ta.layer == layer',
      '\twords := object.get(a.decision, "reasons", {})[id]',
      '}',
      '',
      ...entry,
      `decision := {"allow": allow, "reasons": reasons, "missing": missing, "terms": terms, "conflicts": conflicts, "by": by}${forSome}`,
      ''
    )
  } else if (kind === 'choice') {
    body.push(
      '# Everyone who decides, in turn: the organization’s own first, then each it follows, the nearest first.',
      'approvals := [approval |',
      `\tsome layer in [${[...layers].reverse().join(', ')}]`,
      '\tsome a in answers',
      '\ta.layer == layer',
      '\ta.decision.outcome != null',
      '\tapproval := object.union(object.filter(a.decision, ["outcome", "label", "authority"]), {"by": a.by})',
      ']',
      '',
      '# The first to decide, once nothing is missing.',
      'default first := {"outcome": null, "label": null}',
      '',
      'first := approvals[0] if count(missing) == 0',
      '',
      ...entry,
      `decision := {"outcome": first.outcome, "label": first.label, "authority": object.get(first, "authority", null), "missing": missing, "approvals": approvals, "terms": terms, "conflicts": conflicts, "by": by}${forSome}`,
      ''
    )
  } else {
    body.push(
      '# What each says, the furthest first.',
      `statements := [a.decision.statement | some layer in [${layers.join(', ')}]; some a in answers; a.layer == layer]`,
      '',
      ...entry,
      `decision := {"statement": concat("\\n\\n", statements), "statements": statements, "terms": terms, "conflicts": conflicts, "by": by}${forSome}`,
      ''
    )
  }
  return [...head, ...body].join('\n')
}

/**
 * A standard agreement's package: asked with `clause` among the facts, what
 * the clause is asked as, it answers as that clause does. A clause more than
 * one layer answers is put together as a standard is, in a package of its own
 * under the agreement's.
 */
export const agreementRego = (name: string, clauses: readonly Answer[], asking?: string): Array<{ pkg: string; text: string }> => {
  const pkg = standardPackage(name)
  const byAs = new Map<string, Answer[]>()
  for (const clause of clauses) byAs.set(clause.as!, [...(byAs.get(clause.as!) ?? []), clause])
  const files: Array<{ pkg: string; text: string }> = []
  // What each clause is asked as is answered by one package and rule: the clause's own, or one put together here.
  const asked = [...byAs].map(([as, answers], index) => {
    if (answers.length === 1) return { as, pkg: answers[0].pkg, rule: answers[0].rule, tenants: answers[0].tenants }
    const own = `${pkg}.combined.clause_${index + 1}`
    files.push({ pkg: own, text: standardRego(own, name, answers, `The clause ${as} of the agreement ${name}`, asking) })
    return { as, pkg: own, rule: 'decision', tenants: undefined as readonly string[] | undefined }
  })
  const packages = [...new Set(asked.map((clause) => clause.pkg))]
  const alias = new Map(packages.map((clausePkg, index) => [clausePkg, `clause_${index + 1}`]))
  const title = clauses.find((clause) => clause.title)?.title
  files.push({
    pkg,
    text: [
      '# METADATA',
      `# title: ${yamlString(`The agreement ${name}`)}`,
      '# description: |-',
      `#   The standard agreement ${name}, clause by clause. Ask it with clause among the facts: what the clause is asked as. Written by the build, from the METADATA of the clauses.`,
      '# custom:',
      `#   agreement: ${yamlString(name)}`,
      `package ${pkg}`,
      '',
      ...sortedImports(['import rego.v1', ...packages.map((clausePkg) => `import data.${clausePkg} as ${alias.get(clausePkg)}`)]),
      '',
      '# What each clause is asked as, and the package that answers it.',
      'clauses := {',
      ...asked.map((clause) => `\t${regoString(clause.as)}: ${regoString(clause.pkg)},`),
      '}',
      '',
      '# METADATA',
      `# title: ${yamlString(title ? `The agreement ${name}` : name)}`,
      '# entrypoint: true',
      '# custom:',
      '#   kind: agreement',
      `#   standard: ${yamlString(name)}`,
      // Asked for no clause it has, it says so; asked for one a tenant here has not answered, it gives no decision, as a standard does.
      'decision := {"missing": ["clause"]} if not known_clause',
      '',
      '# Whether it was asked for a clause it has.',
      'known_clause if clauses[input.facts.clause]',
      '',
      ...asked.flatMap((clause) => {
        const tenants = clause.tenants && `object.get(input, "tenant", ${asking === undefined ? 'null' : JSON.stringify(asking)}) in {${clause.tenants.map((tenant) => JSON.stringify(tenant)).join(', ')}}`
        const when = `input.facts.clause == ${regoString(clause.as)}`
        return [tenants ? `decision := ${alias.get(clause.pkg)}.${clause.rule} if {\n\t${when}\n\t${tenants}\n}` : `decision := ${alias.get(clause.pkg)}.${clause.rule} if ${when}`, '']
      }),
    ].join('\n'),
  })
  return files
}

/** Every standard's and agreement's package, for the layers' answers: where to put each, by its package, and its text. */
/**
 * Each standard's and agreement's package, from what `files` say they answer.
 * `asking` is for tests alone: the tenant a question that names none is asked
 * as, so a parent's tests can be run again as each tenant.
 */
export const linkedRego = (files: readonly RegoText[], tenancy?: Tenancy, asking?: string): Array<{ pkg: string; text: string }> => {
  const { standards, agreements } = answersIn(files, tenancy)
  // A standard whose own package says it answers it is written by hand, as a service writes one it answers for every organization: the build leaves it as it is.
  for (const [name, answers] of [...standards, ...agreements]) {
    const own = answers.find((answer) => answer.pkg === standardPackage(name))
    if (!own) continue
    const others = answers.filter((answer) => answer !== own)
    if (others.length > 0) {
      throw new LinkError(`${others.map((answer) => `${answer.pkg}.${answer.rule}`).join(' and ')} answers ${name}, whose package ${own.pkg} is written as it is: it cannot be put together with anything else.`)
    }
    standards.delete(name)
    agreements.delete(name)
  }
  return [
    ...[...standards].sort(([a], [b]) => (a < b ? -1 : 1)).map(([name, answers]) => ({ pkg: standardPackage(name), text: standardRego(standardPackage(name), name, answers, undefined, asking) })),
    ...[...agreements].sort(([a], [b]) => (a < b ? -1 : 1)).flatMap(([name, clauses]) => agreementRego(name, clauses, asking)),
  ]
}
