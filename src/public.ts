import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync, realpathSync } from 'node:fs'
import path from 'node:path'

/**
 * Whether anybody can read a folder of a policy where it is kept, found out
 * as a policy is built, by opening its repository as somebody who has signed
 * in to nothing. A service never asks. Not known is no: nothing is shown to
 * whoever comes by that might be kept from them.
 */

/** What git says of a folder; undefined where there is no git, or it is nobody's repository. */
const git = (dir: string, ...args: string[]): string | undefined => {
  try {
    return execFileSync('git', ['-C', dir, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim() || undefined
  } catch {
    return undefined
  }
}

/** A repository's page, from any way git writes its address: `git@github.com:fairgarden/id.git` is at `https://github.com/fairgarden/id`. */
const pageOf = (address: string): string | undefined => {
  const [, host, at] = /^(?:git\+)?(?:https?:\/\/|ssh:\/\/|git:\/\/)?(?:[^@/]+@)?([^/:]+\.[^/:]+)(?::\d+)?[/:](.+)$/.exec(address.trim()) ?? []
  return host && at ? `https://${host}/${at.replace(/\.git$/, '').replace(/\/+$/, '')}` : undefined
}

const isWithin = (dir: string, folder: string) => dir === folder || dir.startsWith(`${folder}${path.sep}`)

/** Of the submodule a folder is in, or the package it was installed with; undefined where it is in neither. */
const comesFrom = (dir: string): string | undefined | null => {
  if (dir.split(path.sep).includes('node_modules')) {
    for (let at = dir; path.basename(at) !== 'node_modules'; at = path.dirname(at)) {
      const file = path.join(at, 'package.json')
      if (!existsSync(file)) continue
      const { repository } = JSON.parse(readFileSync(file, 'utf8')) as { repository?: string | { url?: string } }
      const address = typeof repository === 'string' ? repository : repository?.url
      return (address && pageOf(address)) || null
    }
    return null
  }
  for (let at = path.dirname(dir); ; at = path.dirname(at)) {
    const file = path.join(at, '.gitmodules')
    if (existsSync(file)) {
      for (const section of readFileSync(file, 'utf8').split(/^\s*\[submodule /m).slice(1)) {
        const said = (key: string) => new RegExp(`^\\s*${key}\\s*=\\s*(\\S+)\\s*$`, 'm').exec(section)?.[1]
        const [folder, address] = [said('path'), said('url')]
        if (folder && isWithin(dir, path.join(at, folder))) return (address && pageOf(address)) || null
      }
    }
    if (path.dirname(at) === at) return undefined
  }
}

const HOSTS: Readonly<Record<string, string>> = { github: 'github.com', gitlab: 'gitlab.com', bitbucket: 'bitbucket.org' }

/**
 * Where a folder is kept. Vercel says which repository it builds; anywhere
 * else git does, and a copy of one that is public may be sent somewhere that
 * is not, so every place it is sent to counts. Otherwise it is `source`, what
 * the policy says of itself.
 */
const keptAt = (dir: string, source?: string): string[] => {
  const from = comesFrom(dir)
  if (from !== undefined) return from ? [from] : []
  const { VERCEL_GIT_PROVIDER: provider, VERCEL_GIT_REPO_OWNER: owner, VERCEL_GIT_REPO_SLUG: slug } = process.env
  if (provider && owner && slug) return Object.hasOwn(HOSTS, provider) ? [`https://${HOSTS[provider]}/${owner}/${slug}`] : []
  const remotes = git(dir, 'config', '--get-regexp', '^remote\\..*\\.url$')
  if (remotes) {
    const pages = remotes.split('\n').map((line) => pageOf(line.slice(line.indexOf(' ') + 1)))
    return pages.every((page) => page !== undefined) ? [...new Set(pages)] : []
  }
  return source && /^https?:\/\//.test(source) ? [source] : []
}

const reached = new Map<string, Promise<boolean | undefined>>()
const TRIES = 3

/** Whether a page opens for somebody who has signed in to nothing; undefined where nobody can say. */
const opens = async (url: string): Promise<boolean | undefined> => {
  // While developing there may be no network, and nobody waits for it.
  const tries = process.env.NODE_ENV === 'development' ? 1 : TRIES
  for (let tried = 1; ; tried += 1) {
    const status = await fetch(url, { method: 'HEAD', redirect: 'manual', signal: AbortSignal.timeout(5_000) }).then(
      (response) => response.status,
      () => undefined
    )
    if (status === 200) return true
    // Not there for them, or only once they sign in. Anything else is about the moment, and not about the page.
    if (status !== undefined && status !== 429 && status < 500) return false
    if (tried === tries) return undefined
    await new Promise((resolve) => setTimeout(resolve, 300 * tried))
  }
}

const isOpen = async (url: string): Promise<boolean> => {
  const known = reached.has(url)
  const asking = reached.get(url) ?? opens(url)
  reached.set(url, asking)
  const open = await asking
  if (open === undefined && !known) console.warn(`Whether ${url} is public could not be found out, so what is kept there is taken as private until the next build.`)
  return open === true
}

/**
 * Whether anybody can read what is in `dir` where it is kept. `source` is
 * where the policy there says it is, for where nothing else says.
 * `FG_POLICY_PUBLIC` says it instead, `true` or `false`, of everything built.
 */
export const isPublic = async (dir: string, source?: string): Promise<boolean> => {
  const said = process.env.FG_POLICY_PUBLIC?.trim()
  if (said) {
    if (said !== 'true' && said !== 'false') throw new Error('FG_POLICY_PUBLIC is true or false.')
    return said === 'true'
  }
  const places = keptAt(existsSync(dir) ? realpathSync(dir) : path.resolve(dir), source)
  return places.length > 0 && (await Promise.all(places.map(isOpen))).every(Boolean)
}
