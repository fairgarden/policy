import type { Disclosure, DisclosedPackage } from './disclose.ts'

/**
 * The words a policy is read from: `page.md`, in the folder its Rego is in,
 * as an organization's documents are kept. Its heading as it is printed, the
 * words that were adopted, which are what is binding, and below a line, only
 * where to go next.
 */

export interface PageWords {
  /** Its heading, as the document prints it: "Section 2.5: Who may join". */
  title?: string
  /** What is under it, in Markdown. Empty, where that is only links. */
  words: string
}

const COMMENT = /<!--[\s\S]*?-->/g
const LINE = /^-{3,}[ \t]*$/gm
const LINK = /\[(?:\\.|[^\]\\])*\]\((?:\\.|[^)\\])*\)/g

/** A page's words, without what is there for a program, or to go somewhere else. What is after a line and says anything is words as well. */
export const readPage = (text: string): PageWords => {
  const page = text.replace(/\r\n?/g, '\n').replace(COMMENT, '').trim()
  const [, heading, under = ''] = /^# +(.*)(?:\n([\s\S]*))?$/.exec(page) ?? [undefined, undefined, page]
  const line = [...under.matchAll(LINE)].at(-1)
  const after = line && under.slice(line.index + line[0].length)
  const words = after !== undefined && isOnlyLinks(after) ? under.slice(0, line!.index) : under
  return { ...(heading ? { title: heading.trim() } : {}), words: words.trim() }
}

/** A list of links, under headings or none. */
const isOnlyLinks = (text: string) =>
  text
    .replace(LINK, '')
    .split('\n')
    .every((line) => /^\s*(?:#{1,6}\s.*|(?:[-*]|\d+[.)])?[\s.,;:]*)$/.test(line))

/** One of an organization's policies as it is read, or several that are on the same page of its documents. */
export interface DocumentPage {
  /** "Section 2.5: Who may join", as the document prints it; or the policy's own title. */
  title: string
  /** What was adopted, in Markdown: what is binding. Absent for a policy with no page, or none that may be shown: its METADATA says it in words. */
  words?: string
  /** What is read from it, by the packages' names. */
  packages: string[]
}

/** "Section 2.5", and no more. */
const ONLY_NUMBERED = /^[^:]*\d$/

const isBylaws = (file: string | undefined) => file !== undefined && /(?:^|\/)bylaws\//.test(file)

/**
 * The organization's policies a service is about, of those it shows, as a
 * document has them: its own before those of whoever it follows, the bylaws
 * before the rest, and each in the order it is numbered.
 */
export const pagesIn = ({ packages, layers }: Pick<Disclosure, 'packages' | 'layers'>): DocumentPage[] => {
  const groups = new Map<string, DisclosedPackage[]>()
  for (const one of packages) {
    if (!one.about) continue
    const at = one.page?.path ?? one.name
    groups.set(at, [...(groups.get(at) ?? []), one])
  }
  const own = layers.at(-1)?.path
  return [...groups.values()]
    .map((group) => {
      const [{ name, title: named = name, page, sources }] = group
      const { title: heading, words } = page ? readPage(page.text) : { words: '' }
      const title = !heading ? named : ONLY_NUMBERED.test(heading) ? `${heading}: ${named}` : heading
      return { page: { title, ...(words ? { words } : {}), packages: group.map((one) => one.name) }, rank: [sources[0]?.layer === own ? 0 : 1, isBylaws(page?.path) ? 0 : 1, page ? 0 : 1] }
    })
    .sort((a, b) => a.rank.map((rank, index) => rank - b.rank[index]).find((by) => by !== 0) ?? a.page.title.localeCompare(b.page.title, 'en', { numeric: true }))
    .map(({ page }) => page)
}
