import type { Tool } from './tools.ts'

/**
 * Regal, the linter for Rego, which `fg-policy lint` asks. Taken from
 * `REGAL`, or the PATH, or else the pinned release below: see `tools.ts`.
 */
export const REGAL_VERSION = '0.45.0'

export const REGAL: Tool = {
  name: 'regal',
  variable: 'REGAL',
  version: REGAL_VERSION,
  // Regal publishes no build for Intel Macs: there, install it (Homebrew builds it), or name one as REGAL.
  releases: {
    'linux-x64': {
      file: 'regal_Linux_x86_64',
      sha256: '1fcefefe6d0e038dfa129914d96a7e3b3341b149c7d33a964b6db4bf1e8ef732',
    },
    'linux-arm64': {
      file: 'regal_Linux_arm64',
      sha256: '329e515b2f3d9a12ae708224bfb109e679c1edbc0d91f2f95c763a7df111a549',
    },
    'darwin-arm64': {
      file: 'regal_Darwin_arm64',
      sha256: '31bd6653c97509c5d2d8c63d373d1f1c1c64aa774abad63d32cc5c51dfc77f87',
    },
    'win32-x64': {
      file: 'regal_Windows_x86_64.exe',
      sha256: '1021572199874f36e1d2aa4d2f2d52eab2dbab398430bac73bb85a6b06cff1d6',
    },
    'win32-arm64': {
      file: 'regal_Windows_arm64.exe',
      sha256: 'c3bcee1b2ecea2d9064115ed3e57aaf2bb3bea1beaf253791887a94cffd9e90a',
    },
  },
  url: (file) => `https://github.com/open-policy-agent/regal/releases/download/v${REGAL_VERSION}/${file}`,
  install: 'https://www.openpolicyagent.org/projects/regal#getting-started',
}
