import type { SessionStore } from './store.js'

export type { SessionStore } from './store.js'

/**
 * Structural type for a PostgreSQL client: the `pg` package's Pool and Client and a
 * PGlite instance all fit, and none of them is a dependency.
 */
export interface PostgresLike {
  query(text: string, values?: unknown[]): Promise<{ rows: unknown[] }>
}

export interface PostgresStoreOptions {
  /** Default 'logto_sessions'. */
  table?: string
  /** Schema that holds the table. Without it the connection's search_path decides. */
  schema?: string
  /**
   * Create the table and its two indexes when missing, once, before the first query.
   * Without it the app's migrations own the table and the store issues no DDL.
   * The schema itself is never created.
   */
  createTable?: boolean
}

const IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/

/** SQLSTATE undefined_table. */
const UNDEFINED_TABLE = '42P01'

/**
 * SessionStore on a PostgreSQL table: id TEXT PK, data TEXT (sealed blob),
 * created_at / expires_at BIGINT (ms), user_key TEXT; user_key and expires_at indexed.
 */
export function postgresSessionStore(client: PostgresLike, options: PostgresStoreOptions = {}): SessionStore {
  const table = options.table ?? 'logto_sessions'
  const schema = options.schema
  for (const name of schema === undefined ? [table] : [schema, table]) {
    // Identifiers cannot be bound as parameters, so they are validated, then quoted.
    if (!IDENT.test(name)) throw new Error(`postgresSessionStore: invalid identifier "${name}"`)
  }
  const target = schema === undefined ? `"${table}"` : `"${schema}"."${table}"`

  const ddl = [
    `CREATE TABLE IF NOT EXISTS ${target} (id TEXT PRIMARY KEY, data TEXT NOT NULL, ` +
      `created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, user_key TEXT)`,
    // CREATE INDEX puts the index in the table's schema, so its name is not qualified.
    `CREATE INDEX IF NOT EXISTS "${table}_user_key" ON ${target} (user_key)`,
    `CREATE INDEX IF NOT EXISTS "${table}_expires_at" ON ${target} (expires_at)`,
  ]
  let ready: Promise<void> | undefined
  const ensureTable = async (): Promise<void> => {
    // One statement per query: the extended protocol (bound parameters) takes one at a time.
    for (const statement of ddl) await client.query(statement)
  }

  const run = async (text: string, values: unknown[]): Promise<unknown[]> => {
    if (options.createTable) {
      // Every caller waits on the same promise; a failed attempt is forgotten so the next query retries.
      ready ??= ensureTable().catch((error: unknown) => {
        ready = undefined
        throw error
      })
      await ready
    }
    try {
      return (await client.query(text, values)).rows
    } catch (error) {
      if ((error as { code?: unknown } | null)?.code === UNDEFINED_TABLE) {
        throw new Error(
          `postgresSessionStore: table ${target} does not exist (pass createTable: true, or create it in a migration)`,
          { cause: error },
        )
      }
      throw error
    }
  }

  const sql = {
    get: `SELECT data, expires_at FROM ${target} WHERE id = $1`,
    upsert:
      `INSERT INTO ${target} (id, data, created_at, expires_at, user_key) VALUES ($1, $2, $3, $4, $5) ` +
      `ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data, expires_at = EXCLUDED.expires_at, user_key = EXCLUDED.user_key`,
    del: `DELETE FROM ${target} WHERE id = $1`,
    delUser: `DELETE FROM ${target} WHERE user_key = $1`,
    prune: `DELETE FROM ${target} WHERE expires_at < $1`,
  }

  return {
    async load(id) {
      const [row] = (await run(sql.get, [id])) as Array<{ data?: unknown; expires_at?: unknown } | undefined>
      if (!row) return null
      // BIGINT arrives as a string from `pg` and as a number from PGlite. A row whose expiry or blob
      // cannot be read (a client that renames or re-types result columns) counts as expired.
      const expiresAt = Number(row.expires_at)
      if (typeof row.data !== 'string' || !Number.isFinite(expiresAt) || expiresAt < Date.now()) return null
      return row.data
    },
    async save(id, blob, expiresAt, userKey) {
      await run(sql.upsert, [id, blob, Date.now(), expiresAt, userKey])
    },
    async drop(id) {
      await run(sql.del, [id])
    },
    async dropUser(userKey) {
      await run(sql.delUser, [userKey])
    },
    async prune(now) {
      await run(sql.prune, [now])
    },
  }
}
