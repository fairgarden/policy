import { findTool, runTool, ToolFailed, type Tool } from './tools.ts'

/**
 * The opa CLI, which compiles and tests Rego. A service never needs it; a
 * build does. Taken from `OPA`, or the PATH, or else the pinned release
 * below: see `tools.ts`.
 */
export const OPA_VERSION = '1.21.0'

const RELEASES: Record<string, { file: string; sha256: string }> = {
  'linux-x64': {
    file: 'opa_linux_amd64_static',
    sha256: '5eef70644868bb04d0556bcc795ee42f2ab379e73f51d1bfa30f83e1305bc9b9',
  },
  'linux-arm64': {
    file: 'opa_linux_arm64_static',
    sha256: '0ec34027c15b4d969c21d01ed570fe14fbebd508a08157043ab09f9a0dccbee6',
  },
  'darwin-x64': {
    file: 'opa_darwin_amd64',
    sha256: '0ceb96979d259b3ee31711a6b316a592b8ffcfdd4209cc37600ed85a6cd4a55c',
  },
  'darwin-arm64': {
    file: 'opa_darwin_arm64_static',
    sha256: 'f1e4da6467a2adb2846bb23eec6ea00d8c3a04786f9270bb11003d22dfd827a5',
  },
  'win32-x64': {
    file: 'opa_windows_amd64.exe',
    sha256: '1e0e9639673615fa3a6d4974b07e335e44827e377ce7c7bffbb1a6605a26479b',
  },
}

export const OPA: Tool = {
  name: 'opa',
  variable: 'OPA',
  version: OPA_VERSION,
  releases: RELEASES,
  url: (file) => `https://github.com/open-policy-agent/opa/releases/download/v${OPA_VERSION}/${file}`,
  install: 'https://www.openpolicyagent.org/docs/#1-download-opa',
}

export const findOpa = (): Promise<string> => findTool(OPA)

/** opa has already said what went wrong; only its exit status is left to pass on. */
export class OpaFailed extends ToolFailed {
  constructor(status: number) {
    super('opa', status)
    this.name = 'OpaFailed'
  }
}

/** Run opa, its output going to this process's. */
export const opa = async (args: string[], cwd?: string) => {
  try {
    await runTool(OPA, args, cwd)
  } catch (error) {
    throw error instanceof ToolFailed ? new OpaFailed(error.status) : error
  }
}
