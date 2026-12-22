import { getTableConfig } from 'drizzle-orm/pg-core'
import { describe, expect, it, vi } from 'vitest'
import { decisionLogTable, drizzleRevisions, revisionTable, toEntry, toRow, type DecisionLogRow } from '../src/drizzle.ts'
import type { DecisionLogEntry } from '../src/index.ts'

const entry: DecisionLogEntry = {
  decision_id: '6f1c7e2a-0000-4000-8000-000000000000',
  path: 'fairgarden/id/release',
  input: { user: { name: 'person-1' }, scopes: ['openid'] },
  result: { scopes: ['openid'] },
  timestamp: '2026-09-24T12:00:00.000Z',
  labels: { service: 'id', engine: 'builtin', revision: 'builtin' },
  erased: ['/input/claims'],
  metrics: { timer_rego_query_eval_ns: 1234 },
}

describe('a decision log in Postgres', () => {
  it('is one table per service, all the same shape', () => {
    const config = getTableConfig(decisionLogTable('acme_policy_decisions'))
    expect(config.name).toBe('acme_policy_decisions')
    expect(config.columns.map((column) => column.name).sort()).toEqual(
      ['decided_at', 'erased', 'error', 'evaluation_ns', 'id', 'input', 'labels', 'path', 'result', 'subject'].sort()
    )
    expect(config.indexes.map((index) => index.config.name).sort()).toEqual([
      'acme_policy_decisions_decided_at',
      'acme_policy_decisions_subject',
    ])
  })

  it('files each entry under whose it is, and gives it back as OPA logged it', () => {
    const row = toRow(entry)
    expect(row.subject).toBe('person-1')
    expect(toEntry({ ...row, subject: row.subject ?? null } as DecisionLogRow)).toEqual(entry)
    expect(toRow({ ...entry, input: { anonymous: true } }).subject).toBeNull()
  })

  it('keeps a failed decision as a failure', () => {
    const { result: _result, ...failed } = entry
    const back = toEntry(toRow({ ...failed, error: 'OPA answered 500' }) as DecisionLogRow)
    expect(back).toMatchObject({ error: 'OPA answered 500' })
    expect(back).not.toHaveProperty('result')
  })
})

describe('the revisions a service has run, in Postgres', () => {
  it('are asked for by name alone, before what one says is read to keep it', async () => {
    const found: Array<Array<{ revision: string }>> = [[], [{ revision: 'r1' }]]
    const select = vi.fn((_columns: Record<string, unknown>) => ({ from: () => ({ where: () => ({ limit: async () => found.shift()! }) }) }))
    const { record } = drizzleRevisions(() => ({ select }) as never, revisionTable('acme_policy_revisions'))
    expect(await record.has('r1')).toBe(false)
    expect(await record.has('r1')).toBe(true)
    expect(Object.keys(select.mock.calls[0][0])).toEqual(['revision'])
  })
})
