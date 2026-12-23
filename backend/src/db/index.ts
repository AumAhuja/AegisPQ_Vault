import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import { Pool } from 'pg';
import { ensureMigrationsSql, type AppConfig } from '../config.js';

export type SqlParam = string | number | null | Uint8Array;

export interface DatabaseAdapter {
  readonly driver: 'sqlite' | 'postgres';
  migrate(): Promise<void>;
  execute(sql: string, params?: SqlParam[]): Promise<{ changes: number }>;
  queryOne<T = Record<string, unknown>>(sql: string, params?: SqlParam[]): Promise<T | null>;
  queryAll<T = Record<string, unknown>>(sql: string, params?: SqlParam[]): Promise<T[]>;
  transaction<T>(fn: (tx: DatabaseAdapter) => Promise<T>): Promise<T>;
  close(): Promise<void>;
}

class SqliteDatabaseAdapter implements DatabaseAdapter {
  readonly driver = 'sqlite' as const;
  private readonly db: DatabaseSync;

  constructor(sqlitePath: string) {
    fs.mkdirSync(path.dirname(sqlitePath), { recursive: true });
    this.db = new DatabaseSync(sqlitePath);
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec('PRAGMA journal_mode = WAL;');
  }

  async migrate(): Promise<void> {
    const sql = ensureMigrationsSql();
    this.db.exec(sql);
  }

  async execute(sql: string, params: SqlParam[] = []): Promise<{ changes: number }> {
    const stmt = this.db.prepare(sql);
    const res = stmt.run(...(params as SQLInputValue[]));
    return { changes: Number(res.changes ?? 0) };
  }

  async queryOne<T = Record<string, unknown>>(
    sql: string,
    params: SqlParam[] = []
  ): Promise<T | null> {
    const stmt = this.db.prepare(sql);
    const row = stmt.get(...(params as SQLInputValue[]));
    return (row as T | undefined) ?? null;
  }

  async queryAll<T = Record<string, unknown>>(
    sql: string,
    params: SqlParam[] = []
  ): Promise<T[]> {
    const stmt = this.db.prepare(sql);
    return stmt.all(...(params as SQLInputValue[])) as T[];
  }

  async transaction<T>(fn: (tx: DatabaseAdapter) => Promise<T>): Promise<T> {
    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const result = await fn(this);
      this.db.exec('COMMIT;');
      return result;
    } catch (err) {
      this.db.exec('ROLLBACK;');
      throw err;
    }
  }

  async close(): Promise<void> {
    this.db.close();
  }
}

function toPgPlaceholders(sql: string): string {
  let idx = 0;
  return sql.replace(/\?/g, () => `$${++idx}`);
}

class PostgresDatabaseAdapter implements DatabaseAdapter {
  readonly driver = 'postgres' as const;
  private readonly pool: Pool;

  constructor(connectionString: string) {
    this.pool = new Pool({ connectionString });
  }

  async migrate(): Promise<void> {
    const sql = ensureMigrationsSql();
    await this.pool.query(sql);
  }

  async execute(sql: string, params: SqlParam[] = []): Promise<{ changes: number }> {
    const res = await this.pool.query(toPgPlaceholders(sql), params);
    return { changes: res.rowCount ?? 0 };
  }

  async queryOne<T = Record<string, unknown>>(
    sql: string,
    params: SqlParam[] = []
  ): Promise<T | null> {
    const res = await this.pool.query(toPgPlaceholders(sql), params);
    return (res.rows[0] as T | undefined) ?? null;
  }

  async queryAll<T = Record<string, unknown>>(
    sql: string,
    params: SqlParam[] = []
  ): Promise<T[]> {
    const res = await this.pool.query(toPgPlaceholders(sql), params);
    return res.rows as T[];
  }

  async transaction<T>(fn: (tx: DatabaseAdapter) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    const txAdapter: DatabaseAdapter = {
      driver: 'postgres',
      migrate: async () => {},
      execute: async (sql, params = []) => {
        const res = await client.query(toPgPlaceholders(sql), params);
        return { changes: res.rowCount ?? 0 };
      },
      queryOne: async <R>(sql: string, params: SqlParam[] = []) => {
        const res = await client.query(toPgPlaceholders(sql), params);
        return (res.rows[0] as R | undefined) ?? null;
      },
      queryAll: async <R>(sql: string, params: SqlParam[] = []) => {
        const res = await client.query(toPgPlaceholders(sql), params);
        return res.rows as R[];
      },
      transaction: async <R>(inner: (t: DatabaseAdapter) => Promise<R>) => inner(txAdapter),
      close: async () => {},
    };

    try {
      await client.query('BEGIN');
      const result = await fn(txAdapter);
      await client.query('COMMIT');
      return result;
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}

export async function createDatabase(config: AppConfig): Promise<DatabaseAdapter> {
  const adapter =
    config.dbDriver === 'postgres'
      ? new PostgresDatabaseAdapter(config.databaseUrl)
      : new SqliteDatabaseAdapter(config.sqlitePath);
  await adapter.migrate();
  return adapter;
}
