/**
 * Package names as Rego writes them, and the paths of the data they are at.
 * A part of a name that is no name of Rego's own, as an id in kebab-case is,
 * is written in brackets: `org.fairgarden.finances.policies["budget-spending"]`
 * is at `org/fairgarden/finances/policies/budget-spending`.
 */

/** Words Rego keeps for itself, which a part of a name after a dot cannot be. */
const KEYWORDS = new Set(['as', 'contains', 'data', 'default', 'else', 'every', 'false', 'if', 'import', 'in', 'input', 'not', 'null', 'package', 'some', 'true', 'with'])

const PART = /(?:^|\.)([A-Za-z_][A-Za-z0-9_]*)|\[\s*"((?:[^"\\]|\\.)*)"\s*\]/gy

/** A package line's name: `package org.fairgarden.finances.policies["budget-spending"]`. */
export const PACKAGE_LINE = /^\s*package\s+(\S+)/m

/** The parts of a package's name, as Rego writes it. */
export const segmentsOf = (pkg: string): string[] => {
  const segments: string[] = []
  PART.lastIndex = 0
  for (let match = PART.exec(pkg); match; match = PART.exec(pkg)) {
    segments.push(match[1] ?? JSON.parse(`"${match[2]}"`))
    if (PART.lastIndex >= pkg.length) break
  }
  return segments
}

/** A package as a path of the data: `org.fairgarden.finances` is `org/fairgarden/finances`. */
export const pathOf = (pkg: string): string => segmentsOf(pkg).join('/')

/** A package's name from its parts, as Rego writes it: the parts no dot can reach in brackets. */
export const packageNamed = (segments: readonly string[]): string =>
  segments.map((segment, index) => (/^[A-Za-z_][A-Za-z0-9_]*$/.test(segment) && !KEYWORDS.has(segment) ? `${index === 0 ? '' : '.'}${segment}` : `[${JSON.stringify(segment)}]`)).join('')

/** Where a package is in the data: "handbook/11th.garden/policies/dues", which its name alone, with its dots, cannot say. */
export const atOf = ({ name, sources }: { name: string; sources: ReadonlyArray<{ text: string }> }): string => segmentsOf(PACKAGE_LINE.exec(sources[0]?.text ?? '')?.[1] ?? name).join('/')
