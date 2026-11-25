import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { PGlite } from '@electric-sql/pglite'
import { postgresSessionStore, type PostgresLike } from './postgres-store.js'

// The statement the README gives for a consumer's migration.
const MIGRATION = `
CREATE TABLE logto_sessions (
  id         TEXT PRIMARY KEY,
  data       TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  user_key   TEXT
);
CREATE INDEX logto_sessions_user_key ON logto_sessions (user_key);
CREATE INDEX logto_sessions_expires_at ON logto_sessions (expires_at);
`

/** Passes every query through to PGlite and keeps its text. */
function recording(engine: PGlite): { client: PostgresLike; statements: string[] } {
  const statements: string[] = []
  return {
    statements,
    client: {
      query: (text, values) => {
        statements.push(text)
        return engine.query(text, values)
      },
    },
  }
}

async function count(table: string): Promise<number> {
  const { rows } = await db.query<{ n: number }>(`SELECT COUNT(*)::int AS n FROM ${table}`)
  return rows[0]!.n
}

async function indexes(schema: string, table: string): Promise<string[]> {
  const { rows } = await db.query<{ indexname: string }>(
    'SELECT indexname FROM pg_indexes WHERE schemaname = $1 AND tablename = $2 ORDER BY indexname',
    [schema, table],
  )
  return rows.map((row) => row.indexname)
}

// One engine for the file: starting PGlite takes seconds. Each test gets empty schemas.
let db: PGlite

beforeAll(async () => {
  db = await PGlite.create()
}, 60_000)

beforeEach(async () => {
  await db.exec('DROP SCHEMA IF EXISTS auth CASCADE; DROP SCHEMA public CASCADE; CREATE SCHEMA public;')
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe('postgresSessionStore on PGlite', () => {
  it('saves, loads, expires, prunes and drops per user', async () => {
    const store = postgresSessionStore(db, { createTable: true })
    const now = Date.now()
    await store.save('a', 'blob-a', now + 60_000, 'user-1')
    await store.save('b', 'blob-b', now + 60_000, 'user-1')
    await store.save('c', 'blob-c', now + 60_000, 'user-2')
    await store.save('old', 'blob-old', now - 1, null)
    expect(await store.load('a')).toBe('blob-a')
    expect(await store.load('old')).toBeNull()
    expect(await store.load('unknown')).toBeNull()
    await store.prune!(now)
    expect(await count('logto_sessions')).toBe(3)
    await store.dropUser('user-1')
    expect(await store.load('a')).toBeNull()
    expect(await store.load('b')).toBeNull()
    expect(await store.load('c')).toBe('blob-c')
    await store.drop('c')
    expect(await store.load('c')).toBeNull()
    expect(await count('logto_sessions')).toBe(0)
  })

  it('upserts on the id and keeps the original created_at', async () => {
    const store = postgresSessionStore(db, { createTable: true })
    const now = vi.spyOn(Date, 'now').mockReturnValue(1_000)
    await store.save('a', 'blob-1', 50_000, null)
    now.mockReturnValue(2_000)
    await store.save('a', 'blob-2', 90_000, 'user-1')
    const { rows } = await db.query<Record<string, unknown>>('SELECT * FROM logto_sessions')
    expect(rows).toHaveLength(1)
    expect(rows[0]!.data).toBe('blob-2')
    expect(Number(rows[0]!.created_at)).toBe(1_000)
    expect(Number(rows[0]!.expires_at)).toBe(90_000)
    expect(rows[0]!.user_key).toBe('user-1')
    expect(await store.load('a')).toBe('blob-2')
  })

  it('creates the table and its indexes once, before the first query', async () => {
    const { client, statements } = recording(db)
    const store = postgresSessionStore(client, { createTable: true })
    expect(statements).toHaveLength(0)
    const expiresAt = Date.now() + 60_000
    await Promise.all([store.load('a'), store.save('b', 'blob-b', expiresAt, null), store.dropUser('user-1'), store.prune!(0)])
    await store.load('b')
    expect(statements.filter((text) => /^CREATE TABLE/.test(text))).toHaveLength(1)
    expect(statements.filter((text) => /^CREATE INDEX/.test(text))).toHaveLength(2)
    expect(statements.slice(0, 3).every((text) => text.startsWith('CREATE'))).toBe(true)
    expect(await indexes('public', 'logto_sessions')).toEqual([
      'logto_sessions_expires_at',
      'logto_sessions_pkey',
      'logto_sessions_user_key',
    ])
  })

  it('uses a table the consumer created and issues no DDL', async () => {
    await db.exec(MIGRATION)
    const { client, statements } = recording(db)
    const store = postgresSessionStore(client)
    const now = Date.now()
    await store.save('a', 'blob-a', now + 60_000, 'user-1')
    await store.save('old', 'blob-old', now - 1, 'user-2')
    expect(await store.load('a')).toBe('blob-a')
    await store.prune!(now)
    await store.dropUser('user-1')
    await store.drop('a')
    expect(await count('logto_sessions')).toBe(0)
    expect(statements.length).toBeGreaterThan(0)
    expect(statements.filter((text) => /^\s*(CREATE|ALTER|DROP)\b/i.test(text))).toEqual([])
  })

  it('keeps its rows in a schema-qualified table', async () => {
    await db.exec('CREATE SCHEMA auth')
    const store = postgresSessionStore(db, { schema: 'auth', table: 'web_sessions', createTable: true })
    await store.save('a', 'blob-a', Date.now() + 60_000, 'user-1')
    expect(await store.load('a')).toBe('blob-a')
    expect(await count('auth.web_sessions')).toBe(1)
    expect(await indexes('auth', 'web_sessions')).toEqual(['web_sessions_expires_at', 'web_sessions_pkey', 'web_sessions_user_key'])
    const { rows } = await db.query("SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tablename = 'web_sessions'")
    expect(rows).toHaveLength(0)
  })

  it('shares one table between two stores', async () => {
    const first = postgresSessionStore(db, { createTable: true })
    const second = postgresSessionStore(db, { createTable: true })
    const expiresAt = Date.now() + 60_000
    await first.save('a', 'blob-a', expiresAt, 'user-1')
    await second.save('b', 'blob-b', expiresAt, 'user-1')
    await second.save('c', 'blob-c', expiresAt, 'user-2')
    expect(await second.load('a')).toBe('blob-a')
    expect(await first.load('b')).toBe('blob-b')
    await second.dropUser('user-1')
    expect(await first.load('a')).toBeNull()
    expect(await first.load('c')).toBe('blob-c')
    await first.drop('c')
    expect(await second.load('c')).toBeNull()
  })

  it('drops one row and leaves the others', async () => {
    const store = postgresSessionStore(db, { createTable: true })
    const later = Date.now() + 60_000
    await store.save('a', 'blob-a', later, 'user-1')
    await store.save('c', 'blob-c', later, 'user-1')
    await store.drop('c')
    expect(await store.load('c')).toBeNull()
    expect(await store.load('a')).toBe('blob-a')
    expect(await count('logto_sessions')).toBe(1)
  })

  it('binds every value: text that would end a statement is stored and matched as data', async () => {
    const { client, statements } = recording(db)
    const store = postgresSessionStore(client, { createTable: true })
    const id = `x'; DROP TABLE logto_sessions; --`
    const blob = `blob' OR '1'='1`
    const userKey = `user"; DELETE FROM logto_sessions; --`
    const later = Date.now() + 60_000
    await store.save(id, blob, later, userKey)
    await store.save('other', 'blob-other', later, 'user-2')
    expect(await store.load(id)).toBe(blob)
    await store.dropUser(userKey)
    expect(await store.load(id)).toBeNull()
    expect(await store.load('other')).toBe('blob-other')
    await store.save(id, blob, later, userKey)
    await store.drop(id)
    expect(await count('logto_sessions')).toBe(1)
    for (const text of statements) {
      expect(text).not.toContain(id)
      expect(text).not.toContain(blob)
      expect(text).not.toContain(userKey)
    }
  })

  it('treats a row whose expiry or blob cannot be read as expired', async () => {
    const store = postgresSessionStore(db, { createTable: true })
    await store.save('a', 'blob-a', Date.now() + 60_000, null)
    // A client that renames result columns, as a camel-case transform does.
    const renaming: PostgresLike = {
      query: async (text, values) => {
        const { rows } = await db.query<{ data: string; expires_at: number }>(text, values)
        return { rows: rows.map((row) => ({ data: row.data, expiresAt: row.expires_at })) }
      },
    }
    expect(await postgresSessionStore(renaming).load('a')).toBeNull()
    const untyped: PostgresLike = {
      query: async (text, values) => {
        const { rows } = await db.query<{ data: string; expires_at: number }>(text, values)
        return { rows: rows.map((row) => ({ data: { sealed: row.data }, expires_at: row.expires_at })) }
      },
    }
    expect(await postgresSessionStore(untyped).load('a')).toBeNull()
    expect(await store.load('a')).toBe('blob-a')
  })

  it('tries the DDL again after an attempt that failed', async () => {
    const { client, statements } = recording(db)
    const store = postgresSessionStore(client, { schema: 'auth', createTable: true })
    // The schema does not exist yet, so CREATE TABLE fails.
    await expect(store.save('a', 'blob-a', Date.now() + 60_000, null)).rejects.toThrow()
    const attempts = statements.filter((text) => text.startsWith('CREATE TABLE')).length
    await db.exec('CREATE SCHEMA auth')
    await store.save('a', 'blob-a', Date.now() + 60_000, null)
    expect(await store.load('a')).toBe('blob-a')
    expect(statements.filter((text) => text.startsWith('CREATE TABLE')).length).toBe(attempts + 1)
    expect(await count('auth.logto_sessions')).toBe(1)
  })

  it('refuses unsafe identifiers before any query', () => {
    const { client, statements } = recording(db)
    expect(() => postgresSessionStore(client, { table: 'x; DROP TABLE y' })).toThrow(/invalid identifier/)
    expect(() => postgresSessionStore(client, { table: 'x"y' })).toThrow(/invalid identifier/)
    expect(() => postgresSessionStore(client, { schema: 'auth.other' })).toThrow(/invalid identifier/)
    expect(() => postgresSessionStore(client, { schema: '' })).toThrow(/invalid identifier/)
    expect(statements).toHaveLength(0)
  })

  it('names a missing table and how to create it', async () => {
    const store = postgresSessionStore(db)
    await expect(store.load('a')).rejects.toThrow(/table "logto_sessions" does not exist \(pass createTable: true/)
    await expect(store.save('a', 'blob-a', Date.now() + 60_000, null)).rejects.toThrow(/does not exist/)
    const qualified = postgresSessionStore(db, { schema: 'public', table: 'other' })
    await expect(qualified.drop('a')).rejects.toThrow(/table "public"."other" does not exist/)
  })
})
