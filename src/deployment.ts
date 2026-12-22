import { readFileSync } from 'node:fs'
import path from 'node:path'

/**
 * The policy a deployment was built with: the organization's, compiled from
 * the repository it was deployed from, and put beside the service by
 * `fg-dist policy use` during its build. Built from the same commit as the
 * code, so it needs no signature: the repository's history is its record.
 */
export const DEPLOYMENT_BUNDLE = path.join('.policy', 'policies.tar.gz')
/** What the service runs of it, where that is a minified bundle: put beside the whole one, which is then only read to show. */
export const DEPLOYMENT_MINIFIED = path.join('.policy', 'policies.min.tar.br')

// Each path is written out, not built from the names above, so a build can
// trace the file into the deployment.

export const deploymentBundle = (): Uint8Array | undefined => {
  try {
    return readFileSync(path.join(process.cwd(), '.policy', 'policies.tar.gz'))
  } catch {
    return undefined
  }
}

export const deploymentMinified = (): Uint8Array | undefined => {
  try {
    return readFileSync(path.join(process.cwd(), '.policy', 'policies.min.tar.br'))
  } catch {
    return undefined
  }
}
