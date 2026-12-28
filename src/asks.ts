import { answering, customOf, isTheirs, metadataBlocks, type Disclosure } from './disclose.ts'
import { atOf } from './packages.ts'

/**
 * What a policy has to be told before it can answer, in the words of whoever
 * wrote it: for a service that cannot know all of it by itself, and has
 * somebody say the rest, as whether an applicant came to a meeting.
 */

/** One thing it goes by. */
export interface AskedFact {
  id: string
  type: 'yes-no' | 'number' | 'money' | 'choice'
  /** What is so when the answer is yes, or what is counted: "they attended a garden meeting". */
  label: string
  /** What is so when the answer is no. */
  negative?: string
  help?: string
  /** What a number is of, in the plural: "hours". */
  unit?: string
  /** What a choice is between. */
  choices?: { id: string; label: string }[]
}

/** One of the things that have to be so, and which facts say whether it is. */
export interface AskedRequirement {
  id: string
  /** What it asks, as somebody who falls short of it is told. */
  reason?: string
  facts: string[]
}

export interface Asks {
  /** The package that answers: `handbook.garden.policies["becoming-a-member"]`. */
  package: string
  title?: string
  facts: AskedFact[]
  requirements: AskedRequirement[]
}

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value)
const listOf = (value: unknown): Record<string, unknown>[] => (Array.isArray(value) ? value.filter(isObject) : [])
const said = (value: unknown) => (typeof value === 'string' && value.trim() !== '' ? value.trim() : undefined)

const TYPES: readonly unknown[] = ['yes-no', 'number', 'money', 'choice']

const factIn = ({ id, type, label, negative, help, unit, choices }: Record<string, unknown>): AskedFact[] => {
  if (typeof id !== 'string' || !TYPES.includes(type)) return []
  return [
    {
      id,
      type: type as AskedFact['type'],
      label: said(label) ?? id,
      ...(said(negative) ? { negative: said(negative) } : {}),
      ...(said(help) ? { help: said(help) } : {}),
      ...(said(unit) ? { unit: said(unit) } : {}),
      ...(type === 'choice' ? { choices: listOf(choices).flatMap((one) => (typeof one.id === 'string' ? [{ id: one.id, label: said(one.label) ?? one.id }] : [])) } : {}),
    },
  ]
}

/** Every string in a condition, wherever it keeps it: which facts it reads are among them. */
const stringsIn = (value: unknown): string[] =>
  typeof value === 'string' ? [value] : Array.isArray(value) ? value.flatMap(stringsIn) : isObject(value) ? Object.values(value).flatMap(stringsIn) : []

/**
 * What each policy that answers a standard asks, as its METADATA has it under
 * `custom.policy`: for one tenant, where the bundle has several. None, where
 * no policy answers it, or those that do say it in no METADATA.
 */
export const asksIn = (disclosure: Disclosure, standard: string, tenant?: string): Asks[] => {
  const there = disclosure.packages.filter(isTheirs(disclosure, tenant))
  const answers = answering(there, [standard])
  return there.flatMap((one): Asks[] => {
    if (!answers.has(atOf(one))) return []
    const policy = one.sources.flatMap(({ text }) => metadataBlocks(text)).flatMap(({ annotations, target }) => (target.startsWith('package ') ? [customOf(annotations).policy] : [])).find(isObject)
    if (!policy) return []
    const facts = listOf(policy.facts).flatMap(factIn)
    const known = new Set(facts.map(({ id }) => id))
    return [
      {
        package: one.name,
        ...(one.title ? { title: one.title } : {}),
        facts,
        requirements: listOf(policy.requirements).flatMap(({ id, reason, condition, unless }) =>
          typeof id === 'string' ? [{ id, ...(said(reason) ? { reason: said(reason) } : {}), facts: [...new Set(stringsIn([condition, unless]))].filter((name) => known.has(name)) }] : []
        ),
      },
    ]
  })
}
