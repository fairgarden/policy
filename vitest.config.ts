import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    include: ['test/**/*.test.ts'],
    environment: 'node',
    testTimeout: 30_000,
    // Nothing is asked of the network about where these are kept, but where a test is about that.
    env: { FG_POLICY_PUBLIC: 'true' },
  },
})
