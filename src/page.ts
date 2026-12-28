import path from 'node:path'
import type { Disclosure, DisclosedPackage } from './disclose.ts'
import { atOf } from './packages.ts'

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
  /** The heading it is an item of, where the page has one rule out of what is under another: "Section 10.1: Garden rules", its item 2. */
  item?: { number?: string; of: string }
}

const COMMENT = /<!--[\s\S]*?-->/g
const LINE = /^-{3,}[ \t]*$/gm
const LINK = /\[((?:\\.|[^\]\\])*)\]\(((?:\\.|[^)\\])*)\)/g

/** Markdown's text as it reads, on one line. */
const plain = (text: string) => text.replace(/\\([!-/:-@[-`{-~])/g, '$1').replace(/\s+/g, ' ').trim()

/** The way back that an item's page has below its line: "Item 2 of Section 10.1: Garden rules. The heading here is only…". */
const ITEM = /^(?<which>Item (?<number>\S+) of|From) (?<of>.+?)(?<rest>\. The heading here is only to find it by.*)$/

/** A page's words, without what is there for a program, or to go somewhere else. What is after a line and says anything is words as well. */
export const readPage = (text: string): PageWords => {
  const page = text.replace(/\r\n?/g, '\n').replace(COMMENT, '').trim()
  const [, heading, under = ''] = /^# +(.*)(?:\n([\s\S]*))?$/.exec(page) ?? [undefined, undefined, page]
  const line = [...under.matchAll(LINE)].at(-1)
  const after = line && under.slice(line.index + line[0].length)
  const isOver = after !== undefined && isOnlyLinks(after)
  const { number, of } = (isOver ? [...after.matchAll(LINK)] : []).map(([, said]) => ITEM.exec(plain(said))?.groups).find(Boolean) ?? {}
  return {
    ...(heading ? { title: plain(heading) } : {}),
    words: (isOver ? under.slice(0, line!.index) : under).trim(),
    ...(of ? { item: { ...(number ? { number } : {}), of } } : {}),
  }
}

/** A list of links, under headings or none. */
const isOnlyLinks = (text: string) =>
  text
    .replace(LINK, '')
    .split('\n')
    .every((line) => /^\s*(?:#{1,6}\s.*|(?:[-*]|\d+[.)])?[\s.,;:…]*)$/.test(line))

/** Where a page's words are in the organization's documents, for whoever says where something is written. */
export interface Citation {
  in: 'bylaws' | 'procedures'
  /** The chapter of the policies and procedures it is in: "Personal information". */
  chapter?: string
  /** As it is numbered there: "2.5" of the bylaws, or "(D)" where a document numbers its own. */
  number?: string
  /** Which item of that, where the page has only one: "2". */
  item?: string
}

/** One of an organization's policies as it is read, or several that are on the same page of its documents. */
export interface DocumentPage {
  /** What to find it by on a page of several, and to link to it: its policy, "who-may-join". */
  id: string
  /** Its heading without its number, which is only right in the document it is from: "Who may join"; or the policy's own title. */
  title: string
  /** Where that is. Absent for a policy that is on no page. */
  cited?: Citation
  /** The policy it is, by its id, and the namespace of whoever wrote it where that is an organization this one follows: where the documents are kept has a page for it. */
  policy?: { id: string; of?: string }
  /** What was adopted, in Markdown: what is binding. Absent for a policy with no page, or none that may be shown: its METADATA says it in words. A link in it goes to another page here, by its `id`, or out to the web. */
  words?: string
  /** What is read from it, by the packages' names. */
  packages: string[]
}

/** The numbers a heading can start with: ours, and those of a document that has its own. */
const NUMBERED = [
  /^(?:Section|Policy|Procedure) (?<number>\d+(?:\.\d+)*)(?:: *(?<title>.*))?$/,
  /^(?:Chapter|Article) \d+: *(?<title>.*)$/,
  /^(?<number>§ ?[\dIVXLC]+(?:\.\d+)*[.:]?|\([A-Za-z\d]{1,4}\)|\d+(?:\.\d+)*[.)]|[IVXLC]+\.)(?:\s+(?<title>.*))?$/,
]

const headingOf = (heading: string): { number?: string; title: string } => {
  for (const numbered of NUMBERED) {
    const found = numbered.exec(heading)?.groups
    if (found) return { ...(found.number ? { number: found.number } : {}), title: found.title ?? '' }
  }
  return { title: heading }
}

const isBylaws = (file: string | undefined) => file !== undefined && /(?:^|\/)bylaws\//.test(file)

const citationOf = ({ path: file, chapter }: NonNullable<DisclosedPackage['page']>, { title = '', item }: PageWords): Citation => {
  const { number } = headingOf(item?.of ?? title)
  return {
    in: isBylaws(file) ? 'bylaws' : 'procedures',
    ...(chapter ? { chapter } : {}),
    ...(number ? { number } : {}),
    ...(item?.number ? { item: item.number } : {}),
  }
}

/** The words, with each link to something else kept beside them as `instead` has it, by where that is. */
export const relink = (file: string, words: string, instead: (link: { at: string; said: string; link: string }) => string): string =>
  words.replace(LINK, (link, said: string, to: string) =>
    /^(?:[a-z][a-z\d+.-]*:|#|\/)/i.test(to) ? link : instead({ at: path.posix.join(path.posix.dirname(file), to.replace(/[?#].*$/, '')), said, link })
  )

/** What is said in place of a link's words, where what it goes to is not for whoever is reading: only what an item is of, by its number. */
export const unnamed = (said: string): string => {
  const { which, of = '', rest } = ITEM.exec(plain(said))?.groups ?? {}
  const { title } = headingOf(of)
  const numbered = of.slice(0, of.length - title.length).replace(/[:\s]+$/, '')
  return numbered ? `[${which} ${numbered.replace(/[[\]\\]/g, '\\$&')}${rest}](.)` : '…'
}

/** "handbook/garden/policies/dues": what the documents have it as. */
const policyIn = (one: DisclosedPackage): { of: string; id: string } | undefined => {
  const [root, of, kind, id, ...more] = atOf(one).split('/')
  return root === 'handbook' && kind === 'policies' && id && more.length === 0 ? { of, id } : undefined
}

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
  const taken = new Set<string>()
  const found = [...groups.values()].map((group) => {
    const [first] = group
    const { page } = first
    const isOwn = first.sources[0]?.layer === own
    const read = page && readPage(page.text)
    const policy = policyIn(first)
    const id = [policy?.id ?? first.name.replace(/[^\w-]+/g, '-'), ...(policy ? [`${policy.of.replace(/[^\w-]+/g, '-')}-${policy.id}`] : []), `page-${taken.size + 1}`].find((one) => !taken.has(one))!
    taken.add(id)
    return { group, page, read, policy, isOwn, id, heading: read?.item?.of ?? read?.title ?? '' }
  })
  const anchors = new Map(found.flatMap(({ page, id }) => (page ? [[page.path, `#${id}`] as const] : [])))
  return found
    .map(({ group, page, read, policy, isOwn, id, heading }) => {
      const [{ name, title: named = name }] = group
      const title = headingOf(read?.title ?? '').title || named
      const words = page && read && relink(page.path, read.words, ({ at, said }) => (anchors.has(at) ? `[${said}](${anchors.get(at)})` : said))
      return {
        page: {
          id,
          title,
          ...(page && read ? { cited: citationOf(page, read) } : {}),
          ...(policy ? { policy: { id: policy.id, ...(isOwn ? {} : { of: policy.of }) } } : {}),
          ...(words ? { words } : {}),
          packages: group.map((one) => one.name),
        },
        rank: [isOwn ? 0 : 1, isBylaws(page?.path) ? 0 : 1, page ? 0 : 1],
        by: [heading, read?.item ? (read.item.number ?? '0') : '', title],
      }
    })
    .sort(
      (a, b) =>
        a.rank.map((rank, index) => rank - b.rank[index]).find((by) => by !== 0) ??
        a.by.map((by, index) => by.localeCompare(b.by[index], 'en', { numeric: true })).find((by) => by !== 0) ??
        0
    )
    .map(({ page }) => page)
}
