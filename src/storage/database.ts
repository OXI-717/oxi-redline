// The subset of better-sqlite3 the store uses. In BB the database comes from
// bb.storage.database(); tests open one with openTestDatabase().

export interface SqlStatement {
  run(...params: unknown[]): { changes: number | bigint };
  get(...params: unknown[]): unknown;
  all(...params: unknown[]): unknown[];
}

export interface SqlDatabase {
  readonly inTransaction: boolean;
  prepare(sql: string): SqlStatement;
  exec(sql: string): unknown;
  pragma(source: string): unknown;
}

/** Applies append-only migrations, like bb.storage.migrate(db, statements). */
export type Migrate<Db extends SqlDatabase = SqlDatabase> = (db: Db, statements: string[]) => void;

/** Runs `work` in one write transaction. Nested calls join the outer one. */
export function inTransaction<T>(db: SqlDatabase, work: () => T): T {
  if (db.inTransaction) return work();
  db.exec("BEGIN IMMEDIATE");
  try {
    const result = work();
    db.exec("COMMIT");
    return result;
  } catch (error) {
    if (db.inTransaction) db.exec("ROLLBACK");
    throw error;
  }
}
