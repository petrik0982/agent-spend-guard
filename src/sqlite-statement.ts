import type { DatabaseSync, StatementSync } from "node:sqlite";

/** An empty statement is a programming error. Reject it before the native SQLite boundary (older Node
 * versions can crash when binding or iterating a prepared empty query instead of throwing normally). */
export function prepareSql(db: DatabaseSync, sql: string): StatementSync {
  if (!sql.trim()) throw new Error("empty SQLite statement");
  return db.prepare(sql);
}
