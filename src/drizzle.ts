import { and, desc, eq, lt, lte, ne } from 'drizzle-orm'
import { bigint, customType, index, integer, jsonb, pgTable, primaryKey, text, timestamp, type PgDatabase, type PgQueryResultHKT } from 'drizzle-orm/pg-core'
import type { DeliveredPolicy, DeliveryStore } from './delivery.ts'
import type { Disclosure } from './disclose.ts'
import type { KeepRevision } from './index.ts'
import type { DecisionLogEntry, DecisionLogger } from './types.ts'

/**
 * A decision log kept in Postgres, through Drizzle: one table per service,
 * all the same shape, so an audit reads every service's decisions the same
 * way.
 *
 * ```ts
 * // lib/schema.ts
 * export const policyDecisions = decisionLogTable('id_policy_decisions')
 * ```
 */
export const decisionLogTable = (name: string) =>
  pgTable(
    name,
    {
      /** The entry's `decision_id`. */
      id: text('id').primaryKey(),
      path: text('path').notNull(),
      /** Whose decision it was — `input.user.name`, unless told otherwise — to find it by. */
      subject: text('subject'),
      input: jsonb('input'),
      result: jsonb('result'),
      error: text('error'),
      labels: jsonb('labels').$type<Record<string, string>>().notNull(),
      erased: jsonb('erased').$type<string[]>(),
      evaluationNs: bigint('evaluation_ns', { mode: 'number' }).notNull(),
      decidedAt: timestamp('decided_at', { withTimezone: true }).notNull(),
    },
    (table) => [
      index(`${name}_subject`).on(table.subject, table.decidedAt.desc()),
      index(`${name}_decided_at`).on(table.decidedAt),
    ]
  )

export type DecisionLogTable = ReturnType<typeof decisionLogTable>
export type DecisionLogRow = DecisionLogTable['$inferSelect']

// Any Drizzle Postgres database, whatever its driver and schema.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type AnyDatabase = PgDatabase<PgQueryResultHKT, any, any>

/** Who a decision was about, by default: the input's `user.name`. */
const defaultSubject = (entry: DecisionLogEntry): string | null => {
  const user = (entry.input as { user?: { name?: unknown } } | undefined)?.user
  return typeof user?.name === 'string' ? user.name : null
}

export const toRow = (
  entry: DecisionLogEntry,
  subject: string | null = defaultSubject(entry)
): DecisionLogTable['$inferInsert'] => ({
  id: entry.decision_id,
  path: entry.path,
  subject,
  input: entry.input ?? null,
  result: entry.result ?? null,
  error: entry.error ?? null,
  labels: entry.labels,
  erased: entry.erased ?? null,
  evaluationNs: entry.metrics.timer_rego_query_eval_ns,
  decidedAt: new Date(entry.timestamp),
})

/** A row back into the entry OPA would have logged, for exporting. */
export const toEntry = (row: DecisionLogRow): DecisionLogEntry => ({
  decision_id: row.id,
  path: row.path,
  ...(row.input !== null ? { input: row.input } : {}),
  ...(row.result !== null ? { result: row.result } : {}),
  ...(row.error !== null ? { error: row.error } : {}),
  timestamp: row.decidedAt.toISOString(),
  labels: row.labels,
  ...(row.erased ? { erased: row.erased } : {}),
  metrics: { timer_rego_query_eval_ns: row.evaluationNs },
})

/**
 * Record decisions in `table`. `database` is called for each, so it can be
 * the service's lazily opened connection.
 */
export const drizzleLogger = (
  database: () => AnyDatabase | Promise<AnyDatabase>,
  table: DecisionLogTable,
  { subject = defaultSubject }: { subject?: (entry: DecisionLogEntry) => string | null } = {}
): DecisionLogger =>
  async (entry) => {
    await (await database()).insert(table).values(toRow(entry, subject(entry)))
  }

/** Newest first, for reading a log back. */
export const newestFirst = (table: DecisionLogTable) => [desc(table.decidedAt), desc(table.id)]

/**
 * Every revision of the policy a service has run, kept whole, so a decision
 * logged under a revision can be read beside the rules that made it —
 * however long ago, and however many deploys since.
 *
 * ```ts
 * // lib/schema.ts
 * export const policyRevisions = revisionTable('id_policy_revisions')
 * ```
 */
export const revisionTable = (name: string) =>
  pgTable(name, {
    /** The bundle's revision, as decisions are labelled with it. */
    revision: text('revision').primaryKey(),
    disclosure: jsonb('disclosure').$type<Disclosure>().notNull(),
    /** When this service first ran it. */
    firstUsedAt: timestamp('first_used_at', { withTimezone: true }).notNull().defaultNow(),
  })

export type RevisionTable = ReturnType<typeof revisionTable>

/**
 * Keep revisions in `table`: pass `record` as `createPolicy`'s `onRevision`,
 * and read one back with `find`.
 */
export const drizzleRevisions = (database: () => AnyDatabase | Promise<AnyDatabase>, table: RevisionTable) => ({
  record: Object.assign(
    async (disclosure: Disclosure) => {
      await (await database())
        .insert(table)
        .values({ revision: disclosure.revision, disclosure })
        .onConflictDoNothing()
    },
    {
      // Its name alone: what a policy says can be megabytes, and is there already for all but the first to run it.
      has: async (revision: string) => {
        const found = await (await database()).select({ revision: table.revision }).from(table).where(eq(table.revision, revision)).limit(1)
        return found.length > 0
      },
    }
  ) satisfies KeepRevision,
  async find(revision: string): Promise<(Disclosure & { firstUsedAt: Date }) | undefined> {
    const [row] = await (await database()).select().from(table).where(eq(table.revision, revision))
    return row ? { ...row.disclosure, firstUsedAt: row.firstUsedAt } : undefined
  },
})

const bytes = customType<{ data: Uint8Array; driverData: Buffer | string }>({
  dataType: () => 'bytea',
  toDriver: (value) => Buffer.from(value.buffer, value.byteOffset, value.byteLength),
  // Some drivers have it as Postgres writes it.
  fromDriver: (value) => new Uint8Array(typeof value === 'string' ? Buffer.from(value.replace(/^\\x/, ''), 'hex') : value),
})

/**
 * The organization's policy as a service was last given it, for each site and
 * each deployment it was built for: see `delivery.ts`.
 *
 * ```ts
 * // lib/schema.ts
 * export const deliveredPolicies = deliveredPolicyTable('id_delivered_policies')
 * ```
 */
export const deliveredPolicyTable = (name: string) =>
  pgTable(
    name,
    {
      /** The site's hostname. */
      tenant: text('tenant').notNull(),
      /** The revision the service was deployed with, that this one was built on. */
      base: text('base').notNull(),
      /** The version of the documents it has. */
      version: integer('version').notNull(),
      adoptedAt: timestamp('adopted_at', { withTimezone: true }).notNull(),
      revision: text('revision').notNull(),
      /** What decides, and the whole of it. Null where that is what the service was deployed with. */
      minified: bytes('minified'),
      whole: bytes('whole'),
      receivedAt: timestamp('received_at', { withTimezone: true }).notNull().defaultNow(),
    },
    (table) => [primaryKey({ name: `${name}_pk`, columns: [table.tenant, table.base] })]
  )

export type DeliveredPolicyTable = ReturnType<typeof deliveredPolicyTable>

/** How long what another deployment was given is kept, in case that one is brought back. */
const KEEP_DAYS = 60

/** Keep deliveries in `table`, for `receivePolicy` and `deliveredPolicies`. */
export const drizzleDeliveries = (database: () => AnyDatabase | Promise<AnyDatabase>, table: DeliveredPolicyTable): DeliveryStore => ({
  async find(tenant, base) {
    const [row] = await (await database())
      .select()
      .from(table)
      .where(and(eq(table.tenant, tenant), eq(table.base, base)))
    if (!row) return undefined
    const { receivedAt: _receivedAt, ...delivered } = row
    return delivered satisfies DeliveredPolicy
  },
  async peek(tenant, base) {
    const [row] = await (await database())
      .select({ version: table.version, revision: table.revision, adoptedAt: table.adoptedAt })
      .from(table)
      .where(and(eq(table.tenant, tenant), eq(table.base, base)))
    return row
  },
  async last(tenant) {
    const [row] = await (await database())
      .select({ base: table.base, version: table.version, revision: table.revision, adoptedAt: table.adoptedAt })
      .from(table)
      .where(eq(table.tenant, tenant))
      .orderBy(desc(table.adoptedAt), desc(table.receivedAt))
      .limit(1)
    return row
  },
  async keep(delivered) {
    const using = await database()
    const { tenant: _tenant, base: _base, ...said } = delivered
    const receivedAt = new Date()
    await using
      .insert(table)
      .values({ ...delivered, receivedAt })
      // Two can come at once, and not in order: what was adopted last stays.
      .onConflictDoUpdate({ target: [table.tenant, table.base], set: { ...said, receivedAt }, setWhere: lte(table.adoptedAt, delivered.adoptedAt) })
    await using.delete(table).where(and(eq(table.tenant, delivered.tenant), ne(table.base, delivered.base), lt(table.receivedAt, new Date(receivedAt.getTime() - KEEP_DAYS * 24 * 60 * 60 * 1000))))
  },
})
