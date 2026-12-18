/**
 * Child process for the "simultaneous opens" test: waits for a common start time, then opens (and closes) the shared
 * database and prints "ok" or the error. The busy-wait is deliberate; a timer would blur the very instant we test.
 */
import { SqliteStore } from "../../src/store-sqlite.js";

const [db, startAt] = process.argv.slice(2) as [string, string];
while (Date.now() < Number(startAt)) {
  /* spin */
}
try {
  new SqliteStore(db).close();
  console.log("ok");
} catch (e) {
  console.log(`error: ${String(e).slice(0, 120)}`);
}
