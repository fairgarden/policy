import { isPagePath, isSourcePath } from './bundle.ts'
import { tarBrotli, untar } from './tar.ts'

/** Whether a file of a bundle is one that a policy is built of, rather than what was built. */
export const isBuiltOf = (name: string): boolean => name === '.manifest' || isSourcePath(name) || isPagePath(name) || name === 'data.json' || name.endsWith('/data.json')

/** Only what a policy is built of, out of the bundle built: what `rebuild` reads, a fraction of the size. */
export const sourcesOf = (whole: Uint8Array): Promise<Uint8Array> => tarBrotli(new Map([...untar(whole)].filter(([name]) => isBuiltOf(name))))
