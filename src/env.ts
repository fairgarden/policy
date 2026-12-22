import { DEPLOYMENT_BUNDLE, deploymentBundle, deploymentMinified } from './deployment.ts'
import type { PolicySource } from './types.ts'

/**
 * The organization's policy, for a service to run:
 *
 * - The one its deployment was built with (`.policy/policies.tar.gz`, which
 *   `fg-dist policy use` puts there), unless one of these says otherwise.
 *   Where a minified one is beside it (`.policy/policies.min.tar.br`), that
 *   is what decides, and the whole one is read only to show it.
 * - `FG_POLICY_BUNDLE` — a bundle from elsewhere, as a path or an https URL,
 *   which must be signed; or `none`, for the built-in rules whatever the
 *   deployment was built with.
 * - `FG_POLICY_WHOLE_BUNDLE` — where the whole bundle is, as a path or an https
 *   URL, when `FG_POLICY_BUNDLE` is minified: read only to show the policy,
 *   or keep it.
 * - `FG_POLICY_PUBLIC_KEY` — the organization's public key: PEM, a JWK, or a
 *   JWK Set while one key replaces another; as text or base64. Required
 *   with `FG_POLICY_BUNDLE`, and checked against the deployment's own
 *   bundle too when that is signed.
 * - `FG_POLICY_ALLOW_UNSIGNED` — `true` to run an unsigned `FG_POLICY_BUNDLE`,
 *   for writing policy locally.
 * - `FG_POLICY_OPA_URL` — an OPA server to ask instead, which loads and
 *   checks the bundle itself.
 *
 * With none of them, and no bundle from the deployment, the service's
 * built-in rules decide.
 */
export const policySourceFromEnv = (env: Record<string, string | undefined> = process.env): PolicySource | undefined => {
  const setting = (name: string) => env[name]?.trim() || undefined
  const bundle = setting('FG_POLICY_BUNDLE')
  const url = setting('FG_POLICY_OPA_URL')
  const whole = setting('FG_POLICY_WHOLE_BUNDLE')
  if (bundle && url) throw new Error('Set FG_POLICY_BUNDLE or FG_POLICY_OPA_URL, not both.')
  if (whole && (!bundle || bundle === 'none')) throw new Error('FG_POLICY_WHOLE_BUNDLE is where the whole of FG_POLICY_BUNDLE is: set that too.')
  if (url) return { engine: 'server', url }
  if (bundle === 'none') return undefined
  const publicKey = setting('FG_POLICY_PUBLIC_KEY')
  if (!bundle) {
    const trusted = { allowUnsigned: true, ...(publicKey ? { publicKey } : {}) }
    const minified = deploymentMinified()
    if (minified) {
      const whole = () => {
        const built = deploymentBundle()
        if (!built) throw new Error(`There is no ${DEPLOYMENT_BUNDLE} beside the minified policy this service runs.`)
        return built
      }
      return { engine: 'bundle', source: minified, whole, ...trusted }
    }
    const built = deploymentBundle()
    return built ? { engine: 'bundle', source: built, ...trusted } : undefined
  }

  const allowUnsigned = setting('FG_POLICY_ALLOW_UNSIGNED') === 'true'
  if (!publicKey && !allowUnsigned) {
    throw new Error(
      "FG_POLICY_BUNDLE is set without FG_POLICY_PUBLIC_KEY. Set it to the organization's public key, " +
        'so that only policy the organization signed is run (or FG_POLICY_ALLOW_UNSIGNED=true, locally).'
    )
  }
  return { engine: 'bundle', source: bundle, ...(whole ? { whole } : {}), ...(publicKey ? { publicKey } : {}), ...(allowUnsigned ? { allowUnsigned } : {}) }
}
