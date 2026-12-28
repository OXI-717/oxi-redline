import Database from "better-sqlite3";
import type { Migrate } from "./database";

/** File-backed test database, configured like the one BB hands out. */
export function openTestDatabase(path: string): Database.Database {
  const db = new Database(path);
  db.pragma("busy_timeout = 5000");
  return db;
}

/** Mirrors bb.storage.migrate: applies only new statements, in order. */
export const migrateTestDatabase: Migrate<Database.Database> = (db, statements) => {
  const applied = Number(db.pragma("user_version", { simple: true }));
  db.transaction(() => {
    for (const statement of statements.slice(applied)) db.exec(statement);
    db.pragma(`user_version = ${statements.length}`);
  })();
};
