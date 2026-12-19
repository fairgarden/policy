/** The part of markdownlint-cli2 fg-policy uses: see `lint.ts`. It ships JavaScript with no declarations. */
declare module 'markdownlint-cli2' {
  export interface Parameters {
    directory?: string
    argv?: string[]
    optionsOverride?: { outputFormatters?: Array<[(options: { results: never[] }) => void, ...unknown[]]> }
    logMessage?: (message: string) => void
    logError?: (message: string) => void
  }
  export const main: (params: Parameters) => Promise<number>
}
