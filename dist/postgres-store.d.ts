import type { SessionStore } from './store.js';
export type { SessionStore } from './store.js';
/**
 * Structural type for a PostgreSQL client: the `pg` package's Pool and Client and a
 * PGlite instance all fit, and none of them is a dependency.
 */
export interface PostgresLike {
    query(text: string, values?: unknown[]): Promise<{
        rows: unknown[];
    }>;
}
export interface PostgresStoreOptions {
    /** Default 'logto_sessions'. */
    table?: string;
    /** Schema that holds the table. Without it the connection's search_path decides. */
    schema?: string;
    /**
     * Create the table and its two indexes when missing, once, before the first query.
     * Without it the app's migrations own the table and the store issues no DDL.
     * The schema itself is never created.
     */
    createTable?: boolean;
}
/**
 * SessionStore on a PostgreSQL table: id TEXT PK, data TEXT (sealed blob),
 * created_at / expires_at BIGINT (ms), user_key TEXT; user_key and expires_at indexed.
 */
export declare function postgresSessionStore(client: PostgresLike, options?: PostgresStoreOptions): SessionStore;
